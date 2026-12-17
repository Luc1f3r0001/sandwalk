package watcher

import (
	"strings"
	"sync"
	"time"
)

// fullCollectInterval is the minimum gap between two full re-collects of the
// same kind. A lockfile change used to re-walk the whole home directory every
// time (CollectManifests / CollectGoModules), each on its own goroutine with no
// limit. Build tools rewrite lockfiles in bursts, so one Flutter build produced
// dozens of overlapping home-wide walks — the main source of the daemon's
// multi-gigabyte memory growth on dev Macs (2026-11-27).
const fullCollectInterval = 10 * time.Minute

// throttle runs at most one job per kind at a time and at most one per
// interval. Triggers that arrive while a job runs or waits are merged: only the
// most recent one runs, once, when the interval allows. Nothing is dropped — a
// burst of N triggers becomes at most one run now and one run later.
type throttle struct {
	interval time.Duration
	now      func() time.Time
	after    func(time.Duration, func())

	mu        sync.Mutex
	last      map[string]time.Time
	running   map[string]bool
	scheduled map[string]bool
	pending   map[string]func()
}

func newThrottle(interval time.Duration) *throttle {
	return &throttle{
		interval:  interval,
		now:       time.Now,
		after:     func(d time.Duration, f func()) { time.AfterFunc(d, f) },
		last:      map[string]time.Time{},
		running:   map[string]bool{},
		scheduled: map[string]bool{},
		pending:   map[string]func(){},
	}
}

// Do runs fn for kind now, later, or merged into a run already planned.
func (t *throttle) Do(kind string, fn func()) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.running[kind] || t.scheduled[kind] {
		t.pending[kind] = fn
		return
	}
	last := t.last[kind]
	if wait := t.interval - t.now().Sub(last); !last.IsZero() && wait > 0 {
		t.pending[kind] = fn
		t.scheduled[kind] = true
		t.after(wait, func() { t.fire(kind) })
		return
	}
	t.start(kind, fn)
}

func (t *throttle) fire(kind string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.scheduled[kind] = false
	fn := t.pending[kind]
	delete(t.pending, kind)
	if fn == nil {
		return
	}
	if t.running[kind] {
		t.pending[kind] = fn // the finishing run reschedules it
		return
	}
	t.start(kind, fn)
}

// start runs fn on its own goroutine. Called with t.mu held.
func (t *throttle) start(kind string, fn func()) {
	t.running[kind] = true
	go func() {
		fn()
		t.mu.Lock()
		defer t.mu.Unlock()
		t.running[kind] = false
		t.last[kind] = t.now()
		if t.pending[kind] != nil && !t.scheduled[kind] {
			t.scheduled[kind] = true
			t.after(t.interval, func() { t.fire(kind) })
		}
	}()
}

// throwawayPath reports whether path is always a cache or temp copy. Lockfiles
// there are copies of a project's real lockfile (e.g. Flutter size-reports
// keep one per build), so a change there says nothing about what is installed
// and must not trigger inventory work.
//
// Only folders that are never a project root are listed. Generic names such as
// build/, dist/, out/, target/, Pods/ and .next/ were dropped in 1.4.46: a
// real project can live in a folder with that name (~/build/my-app).
func throwawayPath(path string) bool {
	for _, p := range []string{"/private/tmp/", "/tmp/", "/private/var/folders/", "/var/folders/"} {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	for _, s := range []string{
		"/size-reports/", "/.pub-cache/_temp/", "/DerivedData/", "/.gradle/",
		"/.dart_tool/", "/Library/Caches/", "/node_modules/.cache/",
	} {
		if strings.Contains(path, s) {
			return true
		}
	}
	return false
}

// fullCollectKind names the throttle bucket for signals that re-walk the whole
// home directory, or "" for signals scoped to one directory or file.
func fullCollectKind(base string) string {
	switch base {
	case "go.sum", "go.mod":
		return "go_module"
	case "Package.resolved", "skills-lock.json", "Gemfile.lock", "composer.lock",
		"Podfile.lock", "pubspec.lock", "flake.lock":
		return "manifest"
	}
	if strings.HasSuffix(base, ".skill-lock.json") {
		return "manifest"
	}
	return ""
}
