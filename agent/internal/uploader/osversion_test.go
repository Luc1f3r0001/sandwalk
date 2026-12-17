package uploader

import "testing"

// osVersion forks uname once per process, however often Machine() is called.
func TestOSVersionCached(t *testing.T) {
	first := osVersion()
	for i := 0; i < 100; i++ {
		if got := osVersion(); got != first {
			t.Fatalf("osVersion changed: %q then %q", first, got)
		}
	}
	if first == "" {
		t.Fatal("osVersion empty")
	}
	if osVersionRuns != 1 {
		t.Fatalf("uname looked up %d times, want 1", osVersionRuns)
	}
}
