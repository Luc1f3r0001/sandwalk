package uploader

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"sandwalk/internal/types"
)

// testPayload carries one finding on purpose. The 1.3.x uploader returns early
// for a payload with no findings, no drops and no removed-active hashes, so an
// empty payload never reaches the retry-queue path this file exists to test.
func testPayload() types.ScanPayload {
	return types.ScanPayload{
		Scope: "test",
		Findings: []types.Finding{{
			PatternID: "p", PatternName: "Test", Severity: "high",
			Category: "generic", SourceType: "machine", FilePath: "/tmp/x",
		}},
	}
}

// TestFlushDoesNotAmplify is a regression test for the retry-amplification bug.
//
// flush() used to call client.Upload(), which re-enqueues on failure. The failed
// payload was therefore kept twice: once in flush's `remaining` and once via
// queue.Add(). Every failed cycle doubled the queue, turning one payload into
// dozens and producing a burst of identical uploads that deadlocked the
// consumer Lambda against itself.
func TestFlushDoesNotAmplify(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError) // always fail
	}))
	defer srv.Close()

	c := New(srv.URL, srv.URL, "k")
	q := c.queue
	q.items = []types.ScanPayload{testPayload()}

	for cycle := 1; cycle <= 6; cycle++ {
		q.flush()
		if got := len(q.items); got != 1 {
			t.Fatalf("cycle %d: queue grew to %d payloads, want 1 "+
				"(retry amplification has regressed)", cycle, got)
		}
	}
}

// TestQueueBounded checks the ceiling holds even if something enqueues wildly.
func TestQueueBounded(t *testing.T) {
	c := New("http://127.0.0.1:1", "http://127.0.0.1:1", "k")
	q := c.queue
	q.items = nil
	for i := 0; i < maxQueuedPayloads*3; i++ {
		q.Add(testPayload())
	}
	if len(q.items) != maxQueuedPayloads {
		t.Fatalf("queue held %d payloads, want cap of %d", len(q.items), maxQueuedPayloads)
	}
}

// TestUploadStillEnqueues confirms the first-attempt path is unchanged: a
// failed Upload() must still queue the payload for retry.
func TestUploadStillEnqueues(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := New(srv.URL, srv.URL, "k")
	c.queue.items = nil
	if err := c.Upload(testPayload()); err == nil {
		t.Fatal("Upload should have returned an error")
	}
	if len(c.queue.items) != 1 {
		t.Fatalf("failed Upload queued %d payloads, want 1", len(c.queue.items))
	}
}

// TestLoadTruncatesOversizedFile covers the case that actually matters in
// production: a daemon whose queue file already grew to tens of thousands of
// payloads before the amplification fix shipped. Without capping on load, the
// fixed build would read them all back and flush them, so the upgrade would not
// stop the flood it was meant to stop.
func TestLoadTruncatesOversizedFile(t *testing.T) {
	dir := t.TempDir()
	orig := queueFile
	queueFile = dir + "/pending_uploads.jsonl"
	defer func() { queueFile = orig }()

	var buf []byte
	for i := 0; i < maxQueuedPayloads*10; i++ {
		b, _ := json.Marshal(testPayload())
		buf = append(buf, b...)
		buf = append(buf, '\n')
	}
	if err := os.WriteFile(queueFile, buf, 0o600); err != nil {
		t.Fatal(err)
	}

	q := &Queue{}
	q.load()
	if len(q.items) != maxQueuedPayloads {
		t.Fatalf("load() kept %d payloads, want cap of %d", len(q.items), maxQueuedPayloads)
	}
	// The file must be rewritten too, or the excess returns on the next restart.
	q2 := &Queue{}
	q2.load()
	if len(q2.items) != maxQueuedPayloads {
		t.Fatalf("after reload got %d, want %d — file was not truncated on disk",
			len(q2.items), maxQueuedPayloads)
	}
}
