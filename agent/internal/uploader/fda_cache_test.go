package uploader

import (
	"testing"
	"time"
)

func TestFDAStatusIsCached(t *testing.T) {
	calls := 0
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	oldProbe, oldNow := fdaProbe, fdaNow
	t.Cleanup(func() { fdaProbe, fdaNow = oldProbe, oldNow; fdaAt = time.Time{} })
	fdaAt = time.Time{}
	tr := true
	fdaProbe = func() (*bool, map[string]bool) { calls++; return &tr, map[string]bool{"sandwalk": true} }
	fdaNow = func() time.Time { return now }

	for i := 0; i < 1000; i++ {
		fdaStatus()
	}
	if calls != 1 {
		t.Fatalf("1000 calls within the TTL probed %d times, want 1", calls)
	}
	now = now.Add(fdaCacheTTL + time.Second)
	if g, _ := fdaStatus(); calls != 2 || g == nil || !*g {
		t.Fatalf("after TTL: calls=%d granted=%v, want a fresh probe", calls, g)
	}
}
