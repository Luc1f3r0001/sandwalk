// Package uploader handles machine identity and all HTTP communication with the
// dashboard / API Gateway.
package uploader

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"sandwalk/internal/types"
)

// namespaceDNS is RFC 4122's DNS namespace, matching Python's uuid.NAMESPACE_DNS.
var namespaceDNS = [16]byte{
	0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1,
	0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
}

// uuid5 reproduces Python's uuid.uuid5(NAMESPACE_DNS, name).
func uuid5(name string) string {
	h := sha1.New()
	h.Write(namespaceDNS[:])
	h.Write([]byte(name))
	sum := h.Sum(nil)[:16]
	sum[6] = (sum[6] & 0x0f) | 0x50 // version 5
	sum[8] = (sum[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

var (
	cachedUserMu sync.Mutex
	cachedUser   string
)

func isSystemUser(u string) bool {
	switch u {
	case "", "root", "loginwindow", "_mbsetupuser", "_windowserver":
		return true
	}
	return strings.HasPrefix(u, "_")
}

// scutilConsoleUser queries macOS SystemConfiguration for the current GUI
// session owner. This is more reliable than /dev/console ownership because:
//   - It reflects who macOS considers the active session owner
//   - It works during FileVault pre-boot and fast-user-switching transitions
//   - It is not confused by stale archived home directories under /Users/
//
// scutil reads State:/Users/ConsoleUser from the System Configuration
// dynamic store — the same source the OS uses internally for login tracking.
func scutilConsoleUser() string {
	cmd := exec.Command("/usr/sbin/scutil")
	cmd.Stdin = strings.NewReader("show State:/Users/ConsoleUser\n")
	data, err := cmd.Output()
	if err != nil {
		return ""
	}
	// Output format:
	//   <dictionary> {
	//     Name : username
	//     SessionInfo : <array> { ... }
	//   }
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Name : ") {
			u := strings.TrimPrefix(line, "Name : ")
			if !isSystemUser(u) {
				return u
			}
		}
	}
	return ""
}

// humanUnderUsers guesses the owner from /Users, but ONLY when the answer is
// unambiguous.
//
// It used to return the first directory os.ReadDir handed back — and ReadDir
// returns entries sorted, so it returned whichever home directory sorted first
// alphabetically, not whoever actually owns the machine. On any laptop carrying
// a leftover or imaged home directory that sorted early, every boot before
// login resolved to that stranger's name. Since MachineID is
// uuid5(hostname + ":" + user), that minted a SECOND machine record for the
// same laptop. It produced 15 duplicate machines in production: 12 attributed
// to one user and 4 to another, purely because their names sort near the top.
//
// Returning "" when there is more than one candidate is the point. A wrong
// identity is far worse than no identity: no identity makes the caller retry,
// a wrong one is cached and silently forks the machine's history.
func humanUnderUsers() string { return humanUnderUsersIn("/Users") }

func humanUnderUsersIn(root string) string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return ""
	}
	var candidates []string
	for _, e := range entries {
		n := e.Name()
		// "Deleted Users" is macOS's archive directory for removed accounts.
		// "Shared" is a system-managed shared folder. Both must be skipped.
		if e.IsDir() && n != "Shared" && n != "Deleted Users" && !strings.HasPrefix(n, ".") {
			candidates = append(candidates, n)
		}
	}
	if len(candidates) == 1 {
		return candidates[0]
	}
	if len(candidates) > 1 {
		log.Printf("console user: %d home directories under /Users (%v) — ambiguous, refusing to guess",
			len(candidates), candidates)
	}
	return ""
}

// consoleUser returns the human owner of the machine, NOT the daemon's euid
// (root). It caches the first real user so the machine identity is stable for
// the daemon's lifetime, immune to transient root ownership of /dev/console.
//
// Resolution order (each step only runs if the previous returns a system user):
//  1. /dev/console owner — who has the GUI session right now
//  2. scutil State:/Users/ConsoleUser — macOS session state (survives FileVault
//     pre-boot and fast-user-switching; not fooled by stale /Users/ dirs)
//  3. humanUnderUsers() — /Users/ scan, only when exactly one candidate exists
//  4. user.Current() — process owner (always root for the daemon; rarely useful)
//
// Only 1 and 2 are cached. 3 and 4 are inference and must stay re-evaluatable.
func consoleUser() string {
	cachedUserMu.Lock()
	defer cachedUserMu.Unlock()
	if cachedUser != "" {
		return cachedUser
	}
	// 1. Owner of the GUI console (absolute path — daemon env may lack PATH).
	if out, err := exec.Command("/usr/bin/stat", "-f", "%Su", "/dev/console").Output(); err == nil {
		if u := string(bytes.TrimSpace(out)); !isSystemUser(u) {
			cachedUser = u
			return u
		}
	}
	// 2. macOS SystemConfiguration session state — more reliable than /dev/console
	// during boot transitions and not fooled by stale archived home directories.
	if u := scutilConsoleUser(); u != "" {
		cachedUser = u
		return u
	}
	// 3 and 4 are GUESSES, and are deliberately not cached.
	//
	// Steps 1 and 2 ask the OS who is actually at the console; those answers are
	// authoritative and safe to cache. What follows is inference, and caching an
	// inference is how a single bad boot permanently forked a machine's identity:
	// cachedUser is never revisited, so the wrong MachineID persisted for the
	// life of the process and every upload after it created a duplicate record.
	//
	// Leaving these uncached means MachineIDResolved() stays false, so the
	// startup loop in daemon.go keeps retrying until a real console session
	// appears — which is exactly what that loop was written for.
	if u := humanUnderUsers(); u != "" {
		return u
	}
	if u, err := user.Current(); err == nil && !isSystemUser(u.Username) {
		return u.Username
	}
	return "unknown" // not cached — keep trying next time
}

// resolvedHostname returns the machine hostname, waiting up to 30s if it is
// blank at daemon startup (race condition with OS network stack initialization,
// common right after a .pkg installer restarts the daemon).
func resolvedHostname() string {
	if host, err := os.Hostname(); err == nil && host != "" {
		return host
	}
	for i := 0; i < 6; i++ {
		time.Sleep(5 * time.Second)
		if host, err := os.Hostname(); err == nil && host != "" {
			return host
		}
	}
	return "unknown-host"
}

// MachineID returns the stable UUID5(hostname:consoleUser) used by the dashboard.
func MachineID() string {
	host, _ := os.Hostname()
	if host == "" {
		host = resolvedHostname()
	}
	return uuid5(host + ":" + consoleUser())
}

// MachineIDResolved reports whether the console user has been identified and
// cached. Returns false when consoleUser() fell back to "unknown" due to
// transient conditions at daemon startup (login window, FileVault unlock).
func MachineIDResolved() bool {
	cachedUserMu.Lock()
	defer cachedUserMu.Unlock()
	return cachedUser != ""
}

// Machine builds the MachineInfo block sent with every scan.
func Machine(agentVersion string) types.MachineInfo {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = resolvedHostname()
	}
	username := consoleUser()
	// One probe, both fields. See fdaStatus.
	granted, detail := fdaStatus()
	return types.MachineInfo{
		MachineID:    MachineID(),
		Hostname:     host,
		Username:     username,
		OS:           runtime.GOOS,
		OSVersion:    osVersion(),
		AgentVersion: agentVersion,
		FDAGranted:   granted,
		FDADetail:    detail,
	}
}

// The FDA verdict reports whether the grant is actually PROVISIONED
// (our PPPC profile is installed), not merely whether this long-running daemon
// still holds cached TCC access. macOS keeps a running process's authorization
// even after the MDM PPPC profile is removed, so probing os.Open(TCC.db) alone
// yields a false "granted" until the daemon restarts — which silently hides a
// fleet-wide profile removal. So we check the installed-profile list FIRST (the
// live MDM state, readable without FDA), and fall back to the runtime probe only
// when that can't be determined. Returns true / false / nil.
// fdaStatus reports Full Disk Access as a single consistent pair: the overall
// verdict, and the per-binary detail behind it.
//
// Both are derived from ONE pppcGrants() call. They used to be computed
// independently — fdaDetail() re-probed on every upload while fdaGranted()
// memoised behind a sync.Once — so fda_granted froze at whatever the daemon
// observed at startup and never re-evaluated. system_profiler is slow and often
// not ready at boot, so that first probe frequently returned nothing, cached
// DENIED, and stuck there for the life of the daemon. On 2026-08-31 that made 9
// of hundreds of machines report "no FDA" in the fleet list while every module showed
// granted on the machine page, burying the one machine that genuinely had no
// access under nine false alarms.
//
// The sync.Once was also pointless: fdaDetail() already ran system_profiler on
// every upload, so memoising the other caller saved no work at all.
// fdaCacheTTL bounds how often the FDA verdict is recomputed. fdaStatus runs
// system_profiler, a heavy macOS tool, and Machine() — which calls it — runs for
// every file the watcher scans. Uncached, a busy dev Mac spawned system_profiler
// about twice a second (measured 121 launches/minute, 2026-11-27): constant CPU,
// gigabytes of memory over days, and one "MallocStackLogging" log line per
// launch. 1.4.43 removed a sync.Once because it froze a stale verdict for the
// life of the process; a TTL keeps the verdict live without the cost.
const fdaCacheTTL = 10 * time.Minute

var (
	fdaMu      sync.Mutex
	fdaAt      time.Time
	fdaGranted *bool
	fdaDetail  map[string]bool
	fdaProbe   = fdaStatusUncached // replaced in tests
	fdaNow     = time.Now          // replaced in tests
)

// fdaStatus returns the FDA verdict, recomputed at most once per fdaCacheTTL.
func fdaStatus() (*bool, map[string]bool) {
	fdaMu.Lock()
	defer fdaMu.Unlock()
	if !fdaAt.IsZero() && fdaNow().Sub(fdaAt) < fdaCacheTTL {
		return fdaGranted, fdaDetail
	}
	fdaGranted, fdaDetail = fdaProbe()
	fdaAt = fdaNow()
	return fdaGranted, fdaDetail
}

func fdaStatusUncached() (*bool, map[string]bool) {
	g := pppcGrants()
	if g == nil {
		// Could not read the profile list. Fall back to a live access check;
		// the detail can only attest to what that probe covers.
		p := fdaLiveProbe()
		if p == nil {
			return nil, nil
		}
		return p, map[string]bool{"sandwalk": *p}
	}
	for _, bin := range pppcBinaries {
		if !g[bin] {
			// Profile is gone or incomplete. If the daemon can still read a
			// protected location it is living on cached TCC access that dies on
			// the next restart — log it, but report DENIED (the authoritative
			// truth) while still returning the detail so the gap is visible.
			if p := fdaLiveProbe(); p != nil && *p {
				log.Printf("FDA: Sandwalk PPPC profile incomplete (%s not granted) but daemon still reads via cached access — reporting DENIED (grant will break on restart)", bin)
			}
			f := false
			return &f, g
		}
	}
	t := true
	return &t, g
}

// pppcBinaries are the binaries our PPPC profile grants, by basename.
var pppcBinaries = []string{"sandwalk", "kingfisher", "osqueryi"}

// pppcGrants reports, per binary, whether the installed configuration profile
// grants it Full Disk Access.
//
// The previous implementation asked only whether the string "/opt/sandwalk/bin/"
// appeared anywhere in the profile dump. That matched if ANY ONE of the three
// paths was present, so a profile granting just the daemon reported "installed"
// and fda_granted stayed true while osquery-derived inventory quietly fell back
// to whatever is readable without FDA. Matching each full path fixes that.
//
// The profile list is readable WITHOUT FDA — unlike the TCC override store,
// which lives in a TCC-protected directory and would be a chicken-and-egg for
// this very check — so this works whether or not the daemon has access, and
// reflects live MDM state rather than cached grants.
func pppcGrants() map[string]bool {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/system_profiler", "SPConfigurationProfileDataType").Output()
	if err != nil || len(out) == 0 {
		return nil
	}
	g := make(map[string]bool, len(pppcBinaries))
	for _, bin := range pppcBinaries {
		g[bin] = bytes.Contains(out, []byte("/opt/sandwalk/bin/"+bin))
	}
	return g
}

// fdaLiveProbe is the runtime access check: can this (possibly long-running)
// process read a location gated by SystemPolicyAllFiles right now. NOTE it
// yields a false "granted" for a daemon holding cached access after the profile
// is removed — which is why fdaStatus() consults the installed-profile list
// first and only uses this as a fallback. Returns true (readable) / false (EPERM) / nil.
func fdaLiveProbe() *bool {
	t, f := true, false
	// Primary: opening the system TCC database for read is gated by Full Disk
	// Access and returns EPERM when denied. It always exists on macOS.
	if fh, err := os.Open("/Library/Application Support/com.apple.TCC/TCC.db"); err == nil {
		fh.Close()
		return &t
	} else if isPermErr(err) {
		return &f
	}
	// Fallback (only if the primary was inconclusive, e.g. path moved): LIST the
	// console user's ~/Downloads. TCC gates the directory READ (readdir), NOT a
	// bare open() of the directory node — so os.ReadDir is required; a plain
	// os.Open would falsely succeed regardless of FDA and report a wrong "granted".
	if u := consoleUser(); u != "" && u != "unknown" {
		if _, err := os.ReadDir("/Users/" + u + "/Downloads"); err == nil {
			return &t
		} else if isPermErr(err) {
			return &f
		}
	}
	return nil // inconclusive
}

// isPermErr reports whether err is a permission denial — macOS TCC surfaces
// denials as EPERM (also accept EACCES / os.ErrPermission defensively).
func isPermErr(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, os.ErrPermission)
}

// Client posts to the API Gateway / dashboard.
type Client struct {
	ServerURL    string
	DashboardURL string
	AgentKey     string
	http         *http.Client
	queue        *Queue
}

func New(serverURL, dashboardURL, agentKey string) *Client {
	cl := &Client{
		ServerURL:    serverURL,
		DashboardURL: dashboardURL,
		AgentKey:     agentKey,
		http:         &http.Client{Timeout: 60 * time.Second},
	}
	cl.queue = NewQueue(cl)
	go cl.queue.Start()
	return cl
}

func (c *Client) headers(req *http.Request) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.AgentKey)
	req.Header.Set("X-Agent-Key", c.AgentKey)
}

// maxFindingsPerMsg keeps each /sandwalk/findings body well under SQS's 256 KB message
// limit. A single payload of hundreds of findings was silently rejected by the
// API Gateway, losing the whole scan.
const maxFindingsPerMsg = 20

// Upload posts findings (and drop hashes) to /sandwalk/findings. If the upload
// fails (network error, DNS flap, etc.) the payload is queued locally and
// retried every 30s until it succeeds — findings are never silently dropped.
func (c *Client) Upload(payload types.ScanPayload) error {
	return c.upload(payload, true)
}

// UploadNoEnqueue sends a payload WITHOUT adding it back to the retry queue on
// failure. The retry queue itself must use this.
//
// Upload() re-enqueues on failure, which is correct for a first attempt but
// catastrophic when the caller IS the retry queue: flush() keeps the failed
// payload in `remaining` AND Upload() appends a second copy via queue.Add(), so
// every failed flush cycle DOUBLES the queue. Sustained upload failure grew one
// payload into 47 copies in minutes, which were then posted in an 18-second
// burst — 47 concurrent Lambdas upserting the same rows, deadlocking each other
// with "Lock wait timeout exceeded" and landing in the DLQ. The duplicates
// caused the contention that caused the failures that made more duplicates.
func (c *Client) UploadNoEnqueue(payload types.ScanPayload) error {
	return c.upload(payload, false)
}

func (c *Client) upload(payload types.ScanPayload, enqueueOnFailure bool) error {
	findings := payload.Findings
	drops := payload.DropHashes

	if len(findings) <= maxFindingsPerMsg {
		if err := c.send(payload); err != nil {
			if enqueueOnFailure {
				c.queue.Add(payload)
			}
			return err
		}
		return nil
	}
	for i := 0; i < len(findings); i += maxFindingsPerMsg {
		end := min(i+maxFindingsPerMsg, len(findings))
		p := payload
		p.Findings = findings[i:end]
		if i == 0 {
			p.DropHashes = drops
		} else {
			p.DropHashes = nil
		}
		if err := c.send(p); err != nil {
			// Queue this chunk and all remaining chunks
			if enqueueOnFailure {
				for j := i; j < len(findings); j += maxFindingsPerMsg {
					e := min(j+maxFindingsPerMsg, len(findings))
					chunk := payload
					chunk.Findings = findings[j:e]
					if j == 0 {
						chunk.DropHashes = drops
					} else {
						chunk.DropHashes = nil
					}
					c.queue.Add(chunk)
				}
			}
			return err
		}
	}
	return nil
}

// send posts one scan message and verifies the HTTP status (the previous code
// ignored it, so a rejected upload looked successful).
func (c *Client) send(payload types.ScanPayload) error {
	if payload.Findings == nil {
		payload.Findings = []types.Finding{}
	}
	if payload.DropHashes == nil {
		payload.DropHashes = []string{}
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequest("POST", c.ServerURL+"/sandwalk/findings", bytes.NewReader(body))
	if err != nil {
		return err
	}
	c.headers(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("upload rejected: HTTP %d (body %d bytes)", resp.StatusCode, len(body))
	}
	return nil
}

// osVersionCached holds the kernel version string. It cannot change without a
// reboot, which restarts the daemon, so it is read once per process. Before
// 1.4.46 every Machine() call forked /usr/bin/uname.
var (
	osVersionOnce   sync.Once
	osVersionCached string
	osVersionRuns   int // number of uname lookups; for tests
)

func osVersion() string {
	osVersionOnce.Do(func() {
		osVersionRuns++
		osVersionCached = runtime.GOOS
		if out, err := exec.Command("/usr/bin/uname", "-v").Output(); err == nil {
			osVersionCached = string(bytes.TrimSpace(out))
		}
	})
	return osVersionCached
}
