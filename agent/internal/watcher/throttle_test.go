package watcher

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A burst of triggers runs the job once now and once after the interval —
// never once per trigger, and never two at the same time.
func TestThrottleMergesBursts(t *testing.T) {
	th := newThrottle(150 * time.Millisecond)
	var runs, concurrent, maxConcurrent int32
	job := func() {
		c := atomic.AddInt32(&concurrent, 1)
		for {
			m := atomic.LoadInt32(&maxConcurrent)
			if c <= m || atomic.CompareAndSwapInt32(&maxConcurrent, m, c) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		atomic.AddInt32(&concurrent, -1)
		atomic.AddInt32(&runs, 1)
	}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ { // 50 lockfile events in one burst
		wg.Add(1)
		go func() { defer wg.Done(); th.Do("manifest", job) }()
	}
	wg.Wait()
	time.Sleep(500 * time.Millisecond)
	if got := atomic.LoadInt32(&runs); got != 2 {
		t.Fatalf("50 triggers ran the job %d times, want 2 (one now, one merged)", got)
	}
	if maxConcurrent != 1 {
		t.Fatalf("max concurrent runs %d, want 1", maxConcurrent)
	}
}

func TestThrottleKindsAreIndependent(t *testing.T) {
	th := newThrottle(time.Hour)
	var a, b int32
	th.Do("manifest", func() { atomic.AddInt32(&a, 1) })
	th.Do("go_module", func() { atomic.AddInt32(&b, 1) })
	time.Sleep(50 * time.Millisecond)
	if a, b := atomic.LoadInt32(&a), atomic.LoadInt32(&b); a != 1 || b != 1 {
		t.Fatalf("a=%d b=%d, want 1 each", a, b)
	}
}

func TestThrowawayPath(t *testing.T) {
	yes := []string{
		"/Users/u/app-wt-1/size-reports/ios/v1.0.0/pubspec.lock",
		"/private/tmp/x/size-reports/android/pubspec.lock",
		"/private/var/folders/ab/cd/T/flutter/pubspec.lock",
		"/Users/u/.pub-cache/_temp/dir123/pubspec.lock",
		"/Users/u/Library/Developer/Xcode/DerivedData/X/Package.resolved",
		"/Users/u/app/.dart_tool/package_config/pubspec.lock",
		"/Users/u/app/android/.gradle/8.0/gradle.lockfile",
		"/Users/u/Library/Caches/pip/x/Pipfile.lock",
		"/Users/u/app/node_modules/.cache/x/package-lock.json",
		"/tmp/build-123/go.sum",
	}
	no := []string{
		"/Users/u/app/pubspec.lock",
		"/Users/u/app/ios/Podfile.lock",
		"/Users/u/svc/go.sum",
		"/opt/homebrew/Cellar/jq/1.7/INSTALL_RECEIPT.json",
		"/Users/u/.agents/.skill-lock.json",
		// A real project can live under a generic build-output name.
		"/Users/u/build/payments-app/pubspec.lock",
		"/Users/u/dist/app/package-lock.json",
		"/Users/u/out/svc/go.sum",
		"/Users/u/target/api/Cargo.lock",
		"/Users/u/Pods/app/Podfile.lock",
		"/Users/u/web/.next-app/package-lock.json",
	}
	for _, p := range yes {
		if !throwawayPath(p) {
			t.Errorf("not treated as throwaway: %s", p)
		}
	}
	for _, p := range no {
		if throwawayPath(p) {
			t.Errorf("real lockfile ignored: %s", p)
		}
	}
}
