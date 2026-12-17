package logrotate

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Runs the rotator in a child process, because it dup2s over fds 1 and 2.
func TestHelperRotate(t *testing.T) {
	dir := os.Getenv("LR_DIR")
	if dir == "" {
		return
	}
	r := New(filepath.Join(dir, "daemon.log"))
	r.MaxBytes = 1000
	if err := r.Start(); err != nil {
		os.Exit(3)
	}
	os.Stderr.WriteString(strings.Repeat("x", 2000) + "\n") // > MaxBytes
	r.MaybeRotate()
	os.Stderr.WriteString("after-rotation\n")
	time.Sleep(300 * time.Millisecond) // let compression finish
	os.Exit(0)
}

func TestRotateBySizeAndCompress(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperRotate$")
	cmd.Env = append(os.Environ(), "LR_DIR="+dir)
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	cur, _ := os.ReadFile(filepath.Join(dir, "daemon.log"))
	if strings.TrimSpace(string(cur)) != "after-rotation" {
		t.Fatalf("current log = %q, want only the post-rotation line", cur)
	}
	gz, _ := filepath.Glob(filepath.Join(dir, "daemon.log.*.gz"))
	if len(gz) != 1 {
		t.Fatalf("compressed rotated logs = %v, want 1", gz)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "daemon.log")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("log mode %v, want 0600", fi.Mode().Perm())
	}
}

func TestPruneKeeps30Days(t *testing.T) {
	dir := t.TempDir()
	r := New(filepath.Join(dir, "daemon.log"))
	old := filepath.Join(dir, "daemon.log.20261001-000000.gz")
	recent := filepath.Join(dir, "daemon.log.20261120-000000.gz")
	for _, p := range []string{old, recent} {
		os.WriteFile(p, []byte("x"), 0o600)
	}
	os.Chtimes(old, time.Now().AddDate(0, 0, -31), time.Now().AddDate(0, 0, -31))
	os.Chtimes(recent, time.Now().AddDate(0, 0, -7), time.Now().AddDate(0, 0, -7))
	r.Prune()
	if _, err := os.Stat(old); err == nil {
		t.Fatal("31-day-old log was kept")
	}
	if _, err := os.Stat(recent); err != nil {
		t.Fatal("7-day-old log was deleted")
	}
}
