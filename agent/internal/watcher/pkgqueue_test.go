package watcher

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type runRecorder struct {
	mu            sync.Mutex
	runs          map[string]int
	concurrent    int
	maxConcurrent int
	hold          time.Duration
}

func (r *runRecorder) run(path string) {
	r.mu.Lock()
	r.concurrent++
	if r.concurrent > r.maxConcurrent {
		r.maxConcurrent = r.concurrent
	}
	r.mu.Unlock()
	time.Sleep(r.hold)
	r.mu.Lock()
	r.concurrent--
	r.runs[path]++
	r.mu.Unlock()
}

func (r *runRecorder) total() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.runs {
		n += c
	}
	return n
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// 20 signals for distinct paths are all handled, never more than 2 at a time.
func TestPkgQueueHandlesEverySignal(t *testing.T) {
	r := &runRecorder{runs: map[string]int{}, hold: 20 * time.Millisecond}
	q := newPkgQueue(2, maxPendingPkgSignals, r.run)
	for i := 0; i < 20; i++ {
		q.Push(fmt.Sprintf("/Users/u/p%d/node_modules/.package-lock.json", i))
	}
	waitFor(t, func() bool { return r.total() == 20 })
	time.Sleep(50 * time.Millisecond) // nothing extra runs afterwards
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.runs) != 20 {
		t.Fatalf("%d distinct paths handled, want 20", len(r.runs))
	}
	for p, c := range r.runs {
		if c != 1 {
			t.Errorf("%s ran %d times, want 1", p, c)
		}
	}
	if r.maxConcurrent > 2 {
		t.Fatalf("max concurrent %d, want <= 2", r.maxConcurrent)
	}
}

// 20 signals for the same path while it is busy: one run in progress plus one
// queued — at most 2 runs.
func TestPkgQueueCoalescesSamePath(t *testing.T) {
	r := &runRecorder{runs: map[string]int{}, hold: 50 * time.Millisecond}
	q := newPkgQueue(2, maxPendingPkgSignals, r.run)
	const p = "/opt/homebrew/Cellar/jq/1.7/INSTALL_RECEIPT.json"
	for i := 0; i < 20; i++ {
		q.Push(p)
	}
	waitFor(t, func() bool { return r.total() >= 1 })
	time.Sleep(200 * time.Millisecond)
	if got := r.total(); got < 1 || got > 2 {
		t.Fatalf("same path ran %d times, want 1 or 2", got)
	}
	if r.maxConcurrent > 2 {
		t.Fatalf("max concurrent %d, want <= 2", r.maxConcurrent)
	}
}

// When the pending set is full the oldest waiting path is dropped, memory
// stays bounded, and the newest paths are still handled.
func TestPkgQueueDropsOldestWhenFull(t *testing.T) {
	release := make(chan struct{})
	var ran sync.Map
	var n int32
	q := newPkgQueue(1, 3, func(p string) {
		<-release
		ran.Store(p, true)
		atomic.AddInt32(&n, 1)
	})
	q.Push("busy") // taken by the single worker, blocks on release
	waitFor(t, func() bool {
		q.mu.Lock()
		defer q.mu.Unlock()
		return len(q.order) == 0
	})
	for _, p := range []string{"a", "b", "c", "d", "e"} {
		q.Push(p)
	}
	q.mu.Lock()
	if len(q.order) != 3 {
		t.Fatalf("pending %d, want 3 (cap)", len(q.order))
	}
	q.mu.Unlock()
	close(release)
	waitFor(t, func() bool { return atomic.LoadInt32(&n) == 4 })
	for _, p := range []string{"busy", "c", "d", "e"} {
		if _, ok := ran.Load(p); !ok {
			t.Errorf("%s not handled", p)
		}
	}
	for _, p := range []string{"a", "b"} {
		if _, ok := ran.Load(p); ok {
			t.Errorf("%s should have been dropped as oldest", p)
		}
	}
}
