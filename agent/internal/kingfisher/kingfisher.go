// Package kingfisher wraps the Kingfisher CLI: it runs scans, parses the JSONL
// output, and maps each finding into Sandwalk's normalized Finding schema.
package kingfisher

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"sandwalk/internal/patterns"
	"sandwalk/internal/types"
)

// gitBlameTimeout caps how long a single git log -S call may run. On large repos
// with many commits, pickaxe can scan the full history and block for minutes.
const gitBlameTimeout = 30 * time.Second

// sshKeyPathRe matches private keys that are a machine owner's OWN ssh keys —
// those living under a user's ~/.ssh (or root's). Random "BEGIN PRIVATE KEY"
// blobs in caches, app bundles, or test fixtures are NOT owner credentials and
// are dropped. /etc/ssh host keys are intentionally excluded.
var sshKeyPathRe = regexp.MustCompile(`(?:/Users/[^/]+|/home/[^/]+|/var/root|/root)/\.ssh/`)

// Bin is the path to the bundled Kingfisher binary.
// Hardcoded — allowing an env var override would let any local user redirect
// execution to an arbitrary binary running as root under the daemon.
const Bin = "/opt/sandwalk/bin/kingfisher"

// kfFinding mirrors one Kingfisher JSONL record.
type kfFinding struct {
	Rule struct {
		Name string `json:"name"`
		ID   string `json:"id"`
	} `json:"rule"`
	Finding struct {
		Snippet     string `json:"snippet"`
		Fingerprint string `json:"fingerprint"`
		Confidence  string `json:"confidence"`
		Entropy     string `json:"entropy"`
		Validation  struct {
			Status   string `json:"status"`
			Response string `json:"response"`
		} `json:"validation"`
		Language    string `json:"language"`
		Line        int    `json:"line"`
		ColumnStart int    `json:"column_start"`
		ColumnEnd   int    `json:"column_end"`
		Path        string `json:"path"`
		// Git commit context — emitted by Kingfisher when --commit-metadata=true
		// (the default). Populated only for source_type=git findings.
		GitMetadata *struct {
			Commit struct {
				ID        string `json:"id"`
				Date      string `json:"date"`
				Committer struct {
					Name  string `json:"name"`
					Email string `json:"email"`
				} `json:"committer"`
				Author struct {
					Name  string `json:"name"`
					Email string `json:"email"`
				} `json:"author"`
			} `json:"commit"`
		} `json:"git_metadata"`
	} `json:"finding"`
}

// Options controls a scan invocation.
type Options struct {
	RuleIDs        []string // Kingfisher rule IDs to enable (--rule)
	Validate       bool     // run live validation; false → --no-validate
	OnlyValid      bool     // emit only active secrets (--only-valid)
	Confidence     string   // low | medium | high (default "low")
	MaxFileMB      int      // --max-file-size
	SourceType     string   // finding source_type: "machine" (default) or "git"
	CommitMetadata bool     // pass --commit-metadata=true for git history scans
	// SkipAWSAccounts: AWS account IDs never validated (canary tokens). Keys
	// from them are reported as "Canary Token (Skipped)" with no AWS call.
	SkipAWSAccounts []string
}

// gitBlameForSecret finds who originally introduced a secret into a file using
// git log -S (pickaxe) — finds the commit that first added the secret value,
// not merely who last touched the file (which would be wrong for merge commits).
// Falls back to git log -1 on the file if the snippet is empty.
// Used when Kingfisher finds a secret in a file that still exists on disk and
// therefore returns no git_metadata.
// findGitRoot walks up the directory tree from dir looking for a .git entry,
// returning the repo root. Falls back to `git rev-parse` for worktrees/submodules.
func findGitRoot(dir string) string {
	// Walk up looking for .git
	d := dir
	for {
		if _, err := os.Stat(d + "/.git"); err == nil {
			return d
		}
		parent := d[:strings.LastIndex(d, "/")]
		if parent == d || parent == "" || parent == "/" {
			break
		}
		d = parent
	}
	// Fallback: ask git (handles worktrees, submodules)
	out, err := exec.Command("git", "-C", dir, "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func gitBlameForSecret(filePath, snippet string) (author, hash, date string) {
	// Find the git repo root — walk up the directory tree manually (more robust
	// than relying solely on git binary, which can fail when the daemon runs as
	// root and PATH/HOME differ from the interactive user environment).
	dir := "."
	if i := strings.LastIndex(filePath, "/"); i >= 0 {
		dir = filePath[:i]
	}
	root := findGitRoot(dir)
	if root == "" {
		return // not inside a git repo
	}

	// Compute the path relative to the repo root for git log.
	relPath := filePath
	if strings.HasPrefix(filePath, root+"/") {
		relPath = filePath[len(root)+1:]
	}

	// 1. Pickaxe: find the commit that introduced this exact secret string.
	//    -S searches for commits that add/remove the string; the oldest non-merge
	//    commit in the result is who originally introduced it.
	//    Bounded by gitBlameTimeout — large repos with many commits can scan
	//    the full history and block for minutes without a deadline.
	if snippet != "" {
		ctx, cancel := context.WithTimeout(context.Background(), gitBlameTimeout)
		out, err := exec.CommandContext(ctx, "git", "-C", root, "log", "--follow",
			"--no-merges",
			"--format=%H|%an|%ad", "--date=short",
			"-S", snippet, "--", relPath).Output()
		cancel()
		if err == nil && len(out) > 0 {
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			last := strings.TrimSpace(lines[len(lines)-1])
			parts := strings.SplitN(last, "|", 3)
			if len(parts) == 3 && parts[1] != "" {
				hash, author, date = parts[0], parts[1], parts[2]
				return
			}
		}
	}

	// 2. Fallback: most recent non-merge commit touching the file.
	ctx2, cancel2 := context.WithTimeout(context.Background(), gitBlameTimeout)
	out, err2 := exec.CommandContext(ctx2, "git", "-C", root, "log", "--follow",
		"--no-merges", "--format=%H|%an|%ad", "--date=short", "-1", "--", relPath).Output()
	cancel2()
	if err2 != nil || len(out) == 0 {
		return
	}
	parts := strings.SplitN(strings.TrimSpace(string(out)), "|", 3)
	if len(parts) == 3 {
		hash, author, date = parts[0], parts[1], parts[2]
	}
	return
}

// HashValue returns the SHA-256 hex digest of v (64 chars, no prefix).
// The "sha256:" prefix was dropped because VARCHAR(64) silently truncated the
// 71-char prefixed form, causing every DROP_HASH UPDATE to match zero rows.
func HashValue(v string) string {
	sum := sha256.Sum256([]byte(v))
	return fmt.Sprintf("%x", sum)
}

func normalize(v string) string {
	return strings.Trim(strings.TrimSpace(v), "\"'`")
}

// maskValue redacts a secret to a prefix + last-4 hint so plaintext never leaves
// the endpoint while the provider is still recognizable:
//
//	"sk-ant-api03-…long…ABCD" -> "sk-ant-…ABCD".
//
// Short values reveal less. Must match the consumer + scans.py _mask().
func maskValue(v string) string {
	switch {
	case len(v) <= 4:
		return "…"
	case len(v) < 14: // too short to show a prefix without leaking most of it
		return "…" + v[len(v)-4:]
	default:
		return v[:7] + "…" + v[len(v)-4:]
	}
}

// statusToVerified maps Kingfisher's validation.status to our tri-state.
func statusToVerified(status string) *bool {
	s := strings.ToLower(status)
	t, f := true, false
	switch {
	case strings.Contains(s, "inactive"):
		return &f
	case strings.Contains(s, "active"):
		return &t
	default:
		// "Not Attempted", "Canary Token (Skipped)", empty → cannot determine
		return nil
	}
}

const chunkSize = 256 // bound argv length when scanning many changed files

// Scan runs Kingfisher over the given targets (files or directories) and returns
// normalized findings. Large target lists are scanned in chunks to keep argv
// within OS limits. Targets are passed explicitly so the caller (incremental
// sweep) controls exactly which files are scanned.
func Scan(targets []string, opts Options) ([]types.Finding, error) {
	if len(targets) == 0 {
		return nil, nil
	}
	if len(targets) > chunkSize {
		var all []types.Finding
		for i := 0; i < len(targets); i += chunkSize {
			end := i + chunkSize
			if end > len(targets) {
				end = len(targets)
			}
			fs, err := scanChunk(targets[i:end], opts)
			if err != nil {
				return all, err
			}
			all = append(all, fs...)
		}
		return all, nil
	}
	return scanChunk(targets, opts)
}

func scanChunk(targets []string, opts Options) ([]types.Finding, error) {
	// --jobs 2: Kingfisher defaults to one scan thread per core (12 on an M4 Pro)
	// and would take over the Mac on every sweep. See daemon.Run.
	args := scanArgs(targets, opts)

	cmd := exec.Command(Bin, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	// Keep the tail of stderr: without it a crash, an OOM kill or a renamed flag
	// after an upgrade left no trace at all (see exitError).
	stderr := &tailBuffer{max: 2048}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	var findings []types.Finding
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var kf kfFinding
		if err := json.Unmarshal([]byte(line), &kf); err != nil {
			continue
		}
		if kf.Rule.ID == "" { // summary line, not a finding
			continue
		}
		patternID, ok := patterns.PatternForRule(kf.Rule.ID)
		if !ok {
			continue // not a detector we report on
		}
		meta, _ := patterns.Meta(patternID)

		srcType := opts.SourceType
		if srcType == "" {
			srcType = "machine"
		}
		value := normalize(kf.Finding.Snippet)
		f := types.Finding{
			PatternID:      patternID,
			PatternName:    meta.Name,
			Severity:       meta.Severity,
			Category:       meta.Category,
			SourceType:     srcType,
			FilePath:       kf.Finding.Path,
			LineNumber:     kf.Finding.Line,
			ValueHash:      HashValue(value),
			ValuePreview:   maskValue(value), // redact: only a last-4 hint leaves the endpoint
			ContextLine:    "",               // never upload the surrounding line (leaks the secret)
			VerifiedActive: statusToVerified(kf.Finding.Validation.Status),
			Value:          value, // internal only (json:"-") — used for on-device validation
		}
		// Git commit provenance — populated when Kingfisher scans history.
		if gm := kf.Finding.GitMetadata; gm != nil {
			f.CommitHash = gm.Commit.ID
			f.CommitDate = gm.Commit.Date
			// Prefer author name, fall back to committer, then email
			f.CommitAuthor = gm.Commit.Author.Name
			if f.CommitAuthor == "" {
				f.CommitAuthor = gm.Commit.Committer.Name
			}
			if f.CommitAuthor == "" {
				f.CommitAuthor = gm.Commit.Author.Email
			}
			if f.CommitAuthor == "" {
				f.CommitAuthor = gm.Commit.Committer.Email
			}
		} else if opts.SourceType == "git" && kf.Finding.Path != "" {
			// Kingfisher found this file via git history but it still exists on disk,
			// so it returns it as a filesystem finding without git_metadata.
			// Use git log -S (pickaxe) to find who introduced the exact secret value.
			gitAuthor, gitHash, gitDate := gitBlameForSecret(kf.Finding.Path, kf.Finding.Snippet)
			f.CommitAuthor = gitAuthor
			f.CommitHash = gitHash
			f.CommitDate = gitDate
		}

		// SSH/TLS: only flag the machine owner's OWN ssh keys (under ~/.ssh/).
		// Drop private-key blobs found anywhere else (caches, bundles, fixtures).
		if patternID == "ssh_private_key" {
			if !sshKeyPathRe.MatchString(kf.Finding.Path) {
				continue
			}
			has := patterns.EncryptedSSHRules[kf.Rule.ID]
			f.SSHHasPassphrase = &has
			// SSH/TLS keys have no network validator — treat presence as active.
			if f.VerifiedActive == nil {
				t := true
				f.VerifiedActive = &t
			}
		}

		findings = append(findings, f)
	}
	if err := exitError(cmd.Wait(), stderr.String()); err != nil {
		// A failed run returns NO findings. Returning the partial set would let
		// callers reconcile against it and report live secrets as removed.
		return nil, err
	}
	return findings, sc.Err()
}

// okExitCodes are the Kingfisher exit statuses that mean "the scan completed".
// Measured on the pinned 1.113.0: clean scan 0, findings present 0, missing
// path 1, unknown flag 2. Upstream documents 200 / 205 for "findings present"
// in some builds, so those are accepted too. Anything else — including a
// signal — is a failed scan. It used to be discarded (`_ = cmd.Wait()`), so a
// crash read as "no secrets here" and reconcile closed live findings.
var okExitCodes = map[int]bool{0: true, 200: true, 205: true}

// exitError turns the result of cmd.Wait into an error unless the exit status
// is one of okExitCodes.
func exitError(waitErr error, stderr string) error {
	if waitErr == nil {
		return nil
	}
	var ee *exec.ExitError
	if errors.As(waitErr, &ee) {
		if code := ee.ExitCode(); code >= 0 && okExitCodes[code] {
			return nil
		}
	}
	if s := strings.TrimSpace(stderr); s != "" {
		return fmt.Errorf("kingfisher failed: %v: %s", waitErr, s)
	}
	return fmt.Errorf("kingfisher failed: %v", waitErr)
}

// tailBuffer keeps only the last max bytes written to it.
type tailBuffer struct {
	max int
	b   []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = t.b[len(t.b)-t.max:]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string { return string(t.b) }

// scanArgs builds the Kingfisher command line for one scan.
func scanArgs(targets []string, opts Options) []string {
	conf := opts.Confidence
	if conf == "" {
		conf = "low"
	}
	args := []string{"scan", "--format", "jsonl", "--confidence", conf, "--no-update-check", "--jobs", "2"}
	if !opts.Validate {
		args = append(args, "--no-validate")
	}
	if opts.OnlyValid {
		args = append(args, "--only-valid")
	}
	if opts.MaxFileMB > 0 {
		args = append(args, "--max-file-size", fmt.Sprintf("%d", opts.MaxFileMB))
	}
	if opts.CommitMetadata {
		args = append(args, "--commit-metadata=true")
	}
	for _, r := range opts.RuleIDs {
		args = append(args, "--rule", r)
	}
	for _, a := range opts.SkipAWSAccounts {
		args = append(args, "--skip-aws-account", a)
	}
	args = append(args, targets...)
	return args
}
