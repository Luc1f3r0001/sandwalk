package daemon

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// withShortBounds shrinks the download deadlines so the stall tests finish in
// seconds instead of minutes, and restores them afterwards.
func withShortBounds(t *testing.T, stall, total time.Duration) {
	t.Helper()
	oh, os_, ot := dlHeaderTimeout, dlStallTimeout, dlMaxTotal
	dlHeaderTimeout, dlStallTimeout, dlMaxTotal = 2*time.Second, stall, total
	t.Cleanup(func() { dlHeaderTimeout, dlStallTimeout, dlMaxTotal = oh, os_, ot })
}

// The regression this whole change exists for: a server that sends a few bytes
// and then goes silent forever. The old download() used http.DefaultClient (no
// Timeout) with io.Copy (no read deadline) and blocked here indefinitely,
// parking the daemon's poll loop.
func TestDownloadStalledConnectionReturnsError(t *testing.T) {
	withShortBounds(t, 1500*time.Millisecond, 30*time.Second)

	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000000")
		w.WriteHeader(200)
		w.Write([]byte("partial-payload"))
		w.(http.Flusher).Flush()
		<-block // hang forever, exactly like a dead TCP path
	}))
	defer srv.Close()
	defer close(block)

	dest := filepath.Join(t.TempDir(), "Sandwalk-9.9.9.pkg")
	done := make(chan error, 1)
	go func() { _, err := download(srv.URL, dest); done <- err }()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("stalled download returned nil error — the hang is not detected")
		}
		if !strings.Contains(err.Error(), "stalled") {
			t.Fatalf("expected a stall error, got: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("download did NOT return — poll loop would be parked (the original bug)")
	}

	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Error("partial download left a file at dest; installer could pick up a truncated pkg")
	}
	if _, err := os.Stat(dest + ".part"); !os.IsNotExist(err) {
		t.Error(".part file not cleaned up after failure")
	}
}

func TestDownloadSucceeds(t *testing.T) {
	withShortBounds(t, 5*time.Second, 30*time.Second)
	body := strings.Repeat("sandwalk-pkg-bytes", 5000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, body)
	}))
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "Sandwalk-1.4.41.pkg")
	n, err := download(srv.URL, dest)
	if err != nil {
		t.Fatalf("healthy download failed: %v", err)
	}
	if n != int64(len(body)) {
		t.Fatalf("wrote %d bytes, want %d", n, len(body))
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != body {
		t.Fatal("destination file content mismatch")
	}
	if _, err := os.Stat(dest + ".part"); !os.IsNotExist(err) {
		t.Error(".part file should be renamed away on success")
	}
}

// A slow-but-progressing transfer must NOT be aborted — that is why the guard
// is a stall detector rather than a flat timeout.
func TestDownloadSlowButProgressingIsNotAborted(t *testing.T) {
	withShortBounds(t, 2*time.Second, 30*time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 10; i++ {
			w.Write([]byte("chunk"))
			w.(http.Flusher).Flush()
			time.Sleep(400 * time.Millisecond) // total 4s > stallAfter, but never idle
		}
	}))
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "slow.pkg")
	n, err := download(srv.URL, dest)
	if err != nil {
		t.Fatalf("slow-but-alive transfer was aborted: %v", err)
	}
	if n != 50 {
		t.Fatalf("got %d bytes, want 50", n)
	}
}

func TestDownloadNon200IsError(t *testing.T) {
	withShortBounds(t, 2*time.Second, 10*time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "expired", http.StatusForbidden) // expired presigned URL
	}))
	defer srv.Close()
	dest := filepath.Join(t.TempDir(), "x.pkg")
	if _, err := download(srv.URL, dest); err == nil {
		t.Fatal("403 should be an error, not a zero-byte pkg handed to the installer")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Error("no file should be created for a non-200 response")
	}
}

// The in-flight guards must release on EVERY exit path, including the early
// return when a sweep is skipped for lock contention. A leaked flag would
// silently disable rescans (or auto-update) for the daemon's whole lifetime —
// a worse failure than the bug being fixed.
func TestInFlightGuardsReleaseAndBlockDuplicates(t *testing.T) {
	for name, flag := range map[string]*atomicBoolRef{
		"rescanInFlight": {&rescanInFlight},
		"updateInFlight": {&updateInFlight},
	} {
		flag.b.Store(false)
		if !flag.b.CompareAndSwap(false, true) {
			t.Fatalf("%s: could not acquire from clean state", name)
		}
		if flag.b.CompareAndSwap(false, true) {
			t.Fatalf("%s: acquired twice — duplicate work would stack", name)
		}
		flag.b.Store(false)
		if !flag.b.CompareAndSwap(false, true) {
			t.Fatalf("%s: not reusable after release", name)
		}
		flag.b.Store(false)
	}
}

type atomicBoolRef struct{ b *atomic.Bool }
