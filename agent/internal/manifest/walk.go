// Package manifest implements the SQLite-backed file manifest and the safe,
// incremental filesystem walk that drives Sandwalk's daily sweep.
package manifest

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// skipDirNames are directory basenames never worth scanning (noise or hazards).
var skipDirNames = map[string]bool{
	// "bin", "sbin" and "dev" are NOT here: names match anywhere in a path, so
	// they hid every user ~/dev/<project> and project bin/ from the scan. The
	// system copies are skipped by prefix in skipPathPrefixes instead.
	"System":          true,
	".Spotlight-V100": true, ".fseventsd": true, ".DocumentRevisions-V100": true,
	".TemporaryItems": true, ".Trashes": true, ".vol": true,
	"Caches": true, "Developer": true, "Volumes": true, "CoreSimulator": true,
	"Xcode": true, "DerivedData": true, "Archives": true, "Applications": true,
	"node_modules": true, "__pycache__": true, ".mypy_cache": true, ".pytest_cache": true,
	"dist": true, "build": true, "target": true, ".next": true, ".nuxt": true, ".cache": true,
	"site-packages": true, "venv": true, ".venv": true, ".npm": true, "_cacache": true,
	"Photos Library.photoslibrary": true, "Mail": true,
	"sandwalk": true,
	// Language/build caches — high file counts, no real credentials.
	".gradle": true, ".m2": true, ".cargo": true, ".rustup": true, ".pub-cache": true,
	".cocoapods": true, "Pods": true, ".terraform": true,
	".pyenv": true, ".rbenv": true, ".nvm": true, "Logs": true,
	// Dart analysis server cache (~/.dartServer) and each Flutter project's
	// build cache (.dart_tool): generated, rewritten constantly while an IDE is
	// open, no user-written secrets. One ~/.dartServer held ~530k files (5.3 GB).
	".dartServer": true, ".dart_tool": true,
}

// skipPathPrefixes are absolute path prefixes always skipped. /System/Volumes is
// excluded to avoid double-walking firmlinked user data (we reach it via / paths).
var skipPathPrefixes = []string{
	"/System/Volumes", "/private/var/db", "/private/var/folders",
	"/private/var/vm", "/private/var/run", "/private/tmp", "/tmp",
	"/net", "/home", "/dev",
	// System binary folders (previously skipped by the bare names "bin"/"sbin").
	"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/",
	"/opt/homebrew/bin/", "/opt/homebrew/sbin/",
	"/opt/sandwalk", "/opt/homebrew/Cellar", "/opt/homebrew/lib",
	// the MDM agent directory — binary keychain DB, XPC-protected, not user secrets.
	// Kingfisher probing it generates ACL denial noise in the MDM logs with no findings.
	"/opt/mdm-agent",
	// Spotlight internal index — binary journal files, not readable credentials.
	// Finding a secret here means Spotlight indexed a file that had it; the fix
	// is to rotate the secret and run `sudo mdutil -E /`, not to flag the journal.
	"/Library/Metadata/CoreSpotlight",
}

// skipExtensions are binary/media files never worth reading.
var skipExtensions = map[string]bool{
	".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".bmp": true, ".ico": true,
	".webp": true, ".mp4": true, ".mov": true, ".avi": true, ".mkv": true, ".mp3": true,
	".wav": true, ".zip": true, ".tar": true, ".gz": true, ".bz2": true, ".7z": true,
	".rar": true, ".dylib": true, ".so": true, ".app": true, ".dmg": true,
	".pdf": true, ".docx": true, ".xlsx": true, ".pptx": true,
	".sqlite": true, ".sqlite3": true, ".class": true, ".jar": true, ".wasm": true,
}

const maxFileBytes = 2 * 1024 * 1024 // skip files larger than 2MB

// FileKey is the change-detection tuple for a regular file. ctime is
// kernel-controlled (cannot be forged with `touch -m`), so it's the primary
// tamper signal; inode catches file swaps.
type FileKey struct {
	Size    int64
	CtimeNs int64
	Inode   uint64
}

// PackageManagerSignal reports whether a path is a signal file written last by
// a package manager to mark an install complete. These are always watchable
// regardless of directory skip rules — the directories they live in are excluded
// for full-sweep performance but these specific files are safe and low-volume.
func PackageManagerSignal(path string) bool {
	base := filepath.Base(path)
	dir := filepath.Dir(path)
	parent := filepath.Base(dir)

	switch base {
	case "package-lock.json", "npm-shrinkwrap.json", ".package-lock.json",
		"yarn.lock", "pnpm-lock.yaml",
		"bun.lockb", "bun.lock":
		// npm/yarn/pnpm/bun local project install signal.
		// .package-lock.json is the npm v7+ global lockfile written to
		// /opt/homebrew/lib/node_modules/ on `npm install -g`. It must bypass
		// the /opt/homebrew/lib skipPathPrefix so global npm installs are caught.
		// Must NOT be inside node_modules itself (that's an internal lockfile).
		return parent != "node_modules"

	case "Package.resolved":
		// Swift Package Manager install signal — updated by xcodebuild / swift package resolve.
		return true

	case "skills-lock.json", ".skill-lock.json":
		// AI agent skill manager lock files.
		return true

	case "go.sum":
		// Go module signal: go.sum is updated when go get/mod tidy/download runs.
		// Every entry in go.sum was actually downloaded — it's a verified receipt.
		// Parent must not be a vendor or testdata directory.
		return parent != "vendor" && parent != "testdata"

	case "RECORD":
		// pip/uv install signal: written last inside <pkg>.dist-info/
		// Parent directory must end with .dist-info.
		// Works for any Python installation path including Homebrew Python
		// (/opt/homebrew/lib/python*/site-packages/) which is otherwise blocked.
		return strings.HasSuffix(parent, ".dist-info")

	case "INSTALL_RECEIPT.json":
		// Homebrew formula install signal — last file written into the keg.
		// Cask receipts land at /opt/homebrew/Caskroom/<name>/.metadata/INSTALL_RECEIPT.json.
		return strings.HasPrefix(path, "/opt/homebrew/Cellar/") ||
			strings.HasPrefix(path, "/usr/local/Cellar/") ||
			strings.HasPrefix(path, "/opt/homebrew/Caskroom/")

	case "Gemfile.lock":
		// Ruby bundler — `bundle install` writes this last.
		return true

	case "composer.lock":
		// PHP Composer — `composer install` writes this last.
		return true

	case "Podfile.lock":
		// CocoaPods — `pod install` writes this last.
		return true

	case "pubspec.lock":
		// Dart/Flutter pub — `flutter pub get` writes this last.
		return true

	case "flake.lock":
		// Nix flakes — `nix flake update` writes this last.
		return true

	case "go.mod":
		// Go module declaration — `go get` or `go mod tidy` updates this.
		// go.sum is the higher-confidence signal (hash-verified downloads),
		// but go.mod-only changes (e.g. `replace` directives, new requires
		// before tidy) are missed without this. Both are now signals.
		return parent != "vendor" && parent != "testdata"

	case ".crates.toml":
		// cargo install / cargo uninstall rewrites ~/.cargo/.crates.toml atomically.
		// Only globally installed crates appear here (not transitive deps) — it's
		// a clean, low-volume signal: at most a handful of events per year per machine.
		return strings.Contains(dir, ".cargo")

	case "package.json":
		// VS Code, Cursor, Windsurf, VSCodium extension installs.
		// Each extension is extracted to <extensions-dir>/<publisher.name-version>/
		// as an atomic directory rename, so package.json is always complete when
		// this event fires. We match only direct children of known extensions dirs
		// (depth 1) to avoid matching bundled node_modules inside extensions.
		for _, extDir := range []string{
			"/.vscode/extensions/",
			"/.cursor/extensions/",
			"/.windsurf/extensions/",
			"/.vscodium/extensions/",
			"/.vscode-server/extensions/",
		} {
			if strings.Contains(dir, extDir) {
				// Depth check: dir must be exactly one level below the extensions dir.
				// e.g.  /Users/x/.vscode/extensions/ms-python.python-2026.x/  ← match
				//        /Users/x/.vscode/extensions/ms-python.python-2026.x/node_modules/pkg/  ← skip
				idx := strings.Index(dir, extDir)
				after := dir[idx+len(extDir):]
				// after should be a single path component (no slashes) for depth-1
				if !strings.Contains(after, "/") {
					return true
				}
			}
		}
		return false
	}
	return false
}

// Watchable reports whether a path changed in real time is worth scanning. It
// filters obvious noise (excluded prefixes, skip dirs, binary extensions);
// Kingfisher decides whether the file actually contains a secret.
// Package manager signal files are always watchable regardless of skip rules.
func Watchable(path string, extraExcludes []string) bool {
	// Package manager signal files bypass all skip logic — they are the
	// "install complete" markers we watch to detect new package installations.
	if PackageManagerSignal(path) {
		return true
	}
	if excluded(path, extraExcludes) {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if skipDirNames[part] {
			return false
		}
	}
	for _, sub := range skipSubstrings {
		if strings.Contains(path, sub) {
			return false
		}
	}
	return !skipExtensions[strings.ToLower(filepath.Ext(path))]
}

// skipSubstrings match anywhere in a path — language module caches that aren't
// anchored to a fixed prefix.
var skipSubstrings = []string{
	"/go/pkg/",
	"/Library/Caches/",
	"/Library/Logs/",
	// Spotlight index — binary journal blobs. A secret found here means Spotlight
	// indexed the real source file; fix: rotate the secret + `sudo mdutil -E /`.
	// The prefix-based skipPathPrefixes covers /Library/Metadata/CoreSpotlight but
	// misses the user-level path /Users/*/Library/Metadata/CoreSpotlight — this
	// substring catches both.
	"/Library/Metadata/CoreSpotlight",
	// Slack IndexedDB blob cache — fires hundreds of watcher events per hour,
	// always 0 findings. Binary blob files, not human-readable credentials.
	"/Slack/IndexedDB/",
	// Other Electron/browser app data stores with same characteristics.
	"/Application Support/Slack/",
	"/Application Support/Google/Chrome/",
	"/Application Support/Microsoft Edge/",
	"/Application Support/Firefox/",
	"/Application Support/Code/User/globalStorage/",
}

// IsExcluded reports whether path hits any of the global skip lists — used by
// the local db to avoid storing findings from paths the walk never revisits.
func IsExcluded(path string) bool { return excluded(path, nil) }

func excluded(path string, extraExcludes []string) bool {
	for _, p := range skipPathPrefixes {
		// An entry ending in "/" is a folder: it matches the folder itself and
		// everything inside, but not a sibling that merely starts with the same
		// name ("/usr/bin/" does not match "/usr/binutils").
		if strings.HasPrefix(path, p) || (strings.HasSuffix(p, "/") && path == p[:len(p)-1]) {
			return true
		}
	}
	for _, s := range skipSubstrings {
		if strings.Contains(path, s) {
			return true
		}
	}
	for _, p := range extraExcludes {
		if p != "" && strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// gitStateKey returns a change-detection key for a repo's history: the reflog
// (.git/logs/HEAD) advances on every commit; fall back to the .git dir itself.
func gitStateKey(gitDir string) FileKey {
	for _, p := range []string{filepath.Join(gitDir, "logs", "HEAD"), gitDir} {
		if info, err := os.Lstat(p); err == nil {
			if st, ok := info.Sys().(*syscall.Stat_t); ok {
				return FileKey{Size: info.Size(), CtimeNs: st.Ctimespec.Sec*1e9 + st.Ctimespec.Nsec, Inode: st.Ino}
			}
		}
	}
	return FileKey{}
}

// walkRegularFiles traverses roots, invoking onFile for every readable regular
// file and onGitRoot for every git repository root discovered (so the caller can
// scan its history). onGitRoot may be nil.
func walkRegularFiles(roots, extraExcludes []string, fn func(path string, key FileKey), onGitRoot func(repo string, key FileKey)) {
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				// Permission denied / transient error — skip this entry, keep going.
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				base := filepath.Base(path)
				if base == ".git" {
					// Parent is a git repo root — record it for history scanning,
					// then skip .git internals (compressed blobs aren't useful as files).
					if onGitRoot != nil {
						repo := filepath.Dir(path)
						if !excluded(repo, extraExcludes) {
							onGitRoot(repo, gitStateKey(path))
						}
					}
					return filepath.SkipDir
				}
				if skipDirNames[base] || excluded(path, extraExcludes) {
					return filepath.SkipDir
				}
				return nil
			}
			// Only regular files. d.Type() reflects lstat — symlinks/FIFOs/
			// sockets/devices are NOT regular and are skipped without opening.
			if !d.Type().IsRegular() {
				return nil
			}
			if skipExtensions[strings.ToLower(filepath.Ext(path))] {
				return nil
			}
			if excluded(path, extraExcludes) {
				return nil
			}
			info, ierr := d.Info()
			if ierr != nil || info.Size() > maxFileBytes {
				return nil
			}
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				return nil
			}
			fn(path, FileKey{
				Size:    info.Size(),
				CtimeNs: st.Ctimespec.Sec*1e9 + st.Ctimespec.Nsec,
				Inode:   st.Ino,
			})
			return nil
		})
	}
}
