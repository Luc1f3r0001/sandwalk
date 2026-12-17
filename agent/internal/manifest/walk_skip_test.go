package manifest

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// The Dart analysis server cache (~/.dartServer) and each Flutter project's
// .dart_tool are generated, rewritten constantly while an IDE is open, and
// hold no user-written secrets. One developer's ~/.dartServer held ~530k files
// (5.3 GB); scanning it made full scans slow and kept the watcher busy.

func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("AKIAEXAMPLEEXAMPLE00 placeholder\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestWalkSkipsDartCaches(t *testing.T) {
	home := t.TempDir()
	keep := []string{
		filepath.Join(home, "app", "lib", "main.dart"),
		filepath.Join(home, "app", ".env"),
		filepath.Join(home, ".android", "debug.keystore"), // keystores stay scanned
	}
	skip := []string{
		filepath.Join(home, ".dartServer", ".analysis-driver", "0a1b2c3d.resolved2"),
		filepath.Join(home, ".dartServer", ".analysis-driver", "ff00.linked"),
		filepath.Join(home, "app", ".dart_tool", "package_config.json"),
		filepath.Join(home, "app", ".dart_tool", "build", "generated", "x.dart"),
	}
	for _, p := range append(append([]string{}, keep...), skip...) {
		writeFile(t, p)
	}

	var got []string
	walkRegularFiles([]string{home}, nil, func(path string, _ FileKey) {
		got = append(got, path)
	}, nil)
	sort.Strings(got)
	want := append([]string{}, keep...)
	sort.Strings(want)

	if len(got) != len(want) {
		t.Fatalf("walk visited %d files, want %d\n got: %v\nwant: %v", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("walk visited %v, want %v", got, want)
		}
	}
}

func TestWatchableIgnoresDartCaches(t *testing.T) {
	cases := map[string]bool{
		"/Users/alice/.dartServer/.analysis-driver/0a1b2c3d.resolved2": false,
		"/Users/alice/.dartServer/.analysis-driver/ff00.digest":        false,
		"/Users/alice/app/.dart_tool/package_config.json":              false,
		"/Users/alice/app/.dart_tool/flutter_build/abc/app.dill":       false,
		"/Users/alice/app/lib/main.dart":                               true,
		"/Users/alice/app/.env":                                        true,
		"/Users/alice/.android/debug.keystore":                         true,
		// Package-manager signals keep bypassing the skip list.
		"/Users/alice/app/pubspec.lock": true,
	}
	for path, want := range cases {
		if got := Watchable(path, nil); got != want {
			t.Errorf("Watchable(%q) = %v, want %v", path, got, want)
		}
	}
}

// "dev", "bin" and "sbin" were matched as folder names anywhere in a path, so a
// user's ~/dev/<project> or a project's bin/ was never scanned. They are
// system folders only at fixed locations, so they are skipped by prefix now.

func TestWalkScansUserDevAndBinFolders(t *testing.T) {
	home := t.TempDir()
	want := []string{
		filepath.Join(home, "dev", "payments", ".env"),
		filepath.Join(home, "bin", "deploy.sh"),
		filepath.Join(home, "work", "api", "bin", "setup"),
		filepath.Join(home, "work", "api", "sbin", "rotate"),
	}
	for _, p := range want {
		writeFile(t, p)
	}
	var got []string
	walkRegularFiles([]string{home}, nil, func(path string, _ FileKey) {
		got = append(got, path)
	}, nil)
	sort.Strings(got)
	sort.Strings(want)
	if len(got) != len(want) {
		t.Fatalf("walk visited %d files, want %d\n got: %v\nwant: %v", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("walk visited %v, want %v", got, want)
		}
	}
}

func TestDevAndBinSkippedOnlyAtSystemLocations(t *testing.T) {
	cases := map[string]bool{
		// User folders: scanned.
		"/Users/alice/dev/payments/.env":     true,
		"/Users/alice/bin/deploy.sh":         true,
		"/Users/alice/work/api/bin/setup":    true,
		"/Users/alice/work/api/sbin/rotate":  true,
		"/Users/alice/dev/bin/tool/config.y": true,
		// System folders: still skipped, as before.
		"/dev/null":                  false,
		"/bin/ls":                    false,
		"/sbin/mount":                false,
		"/usr/bin/ssh":               false,
		"/usr/sbin/sshd":             false,
		"/usr/local/bin/terraform":   false,
		"/usr/local/sbin/dnsmasq":    false,
		"/opt/homebrew/bin/kubectl":  false,
		"/opt/homebrew/sbin/unbound": false,
	}
	for path, want := range cases {
		if got := Watchable(path, nil); got != want {
			t.Errorf("Watchable(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestSystemBinFolderItselfIsExcluded(t *testing.T) {
	for _, dir := range []string{"/usr/bin", "/bin", "/opt/homebrew/bin", "/usr/local/sbin"} {
		if !IsExcluded(dir) {
			t.Errorf("IsExcluded(%q) = false, want true (walk must not enter it)", dir)
		}
	}
	for _, p := range []string{"/usr/binutils/x", "/Users/alice/bin", "/Users/alice/dev"} {
		if IsExcluded(p) {
			t.Errorf("IsExcluded(%q) = true, want false", p)
		}
	}
}
