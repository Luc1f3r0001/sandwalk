package uploader

import (
	"bufio"
	"encoding/json"
	"log"
	"os"
	"sync"
	"time"

	"sandwalk/internal/types"
)

const (
	// var, not const: tests point it at a temp dir.
	defaultQueueFile = "/var/db/sandwalk/pending_uploads.jsonl"
	retryInterval    = 30 * time.Second
	// Ceiling on queued payloads. See Add().
	maxQueuedPayloads = 64
)

var queueFile = defaultQueueFile

// Queue holds scan payloads that failed to upload and retries them until
// they succeed. Payloads are persisted to disk so they survive daemon restarts.
type Queue struct {
	mu     sync.Mutex
	items  []types.ScanPayload
	client *Client
}

// NewQueue creates a queue and loads any payloads persisted from a previous run.
func NewQueue(client *Client) *Queue {
	q := &Queue{client: client}
	q.load()
	return q
}

// Add enqueues a payload that failed to upload.
//
// Bounded, deliberately. Even with the doubling bug fixed, an unbounded retry
// queue is a liability: it is written to disk on every change and replayed in
// full on every tick, so runaway growth turns one broken uploader into a
// sustained burst against the API. Dropping the oldest is the right trade —
// findings are re-discovered by the next scan, so a dropped payload costs
// freshness, not data.
func (q *Queue) Add(p types.ScanPayload) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.items = append(q.items, p)
	if len(q.items) > maxQueuedPayloads {
		dropped := len(q.items) - maxQueuedPayloads
		log.Printf("upload queue: over %d payloads, dropping %d oldest", maxQueuedPayloads, dropped)
		q.items = q.items[dropped:]
	}
	q.persist()
}

// Start runs the background retry loop. Call as a goroutine.
func (q *Queue) Start() {
	t := time.NewTicker(retryInterval)
	defer t.Stop()
	for range t.C {
		q.flush()
	}
}

// flush tries to upload all queued payloads, removing successful ones.
func (q *Queue) flush() {
	q.mu.Lock()
	if len(q.items) == 0 {
		q.mu.Unlock()
		return
	}
	pending := make([]types.ScanPayload, len(q.items))
	copy(pending, q.items)
	q.mu.Unlock()

	remaining := pending[:0]
	for _, p := range pending {
		// UploadNoEnqueue, NOT Upload. Upload re-adds the payload to this queue
		// on failure, so calling it from here kept the failure in `remaining`
		// AND appended a duplicate — doubling the queue on every failed cycle.
		if err := q.client.UploadNoEnqueue(p); err != nil {
			remaining = append(remaining, p)
		} else {
			log.Printf("upload queue: flushed %d finding(s) (scope=%s)", len(p.Findings), p.Scope)
		}
	}

	q.mu.Lock()
	// Merge: keep items added while we were flushing + ones that failed
	newlyAdded := q.items[len(pending):]
	q.items = append(remaining, newlyAdded...)
	q.persist()
	q.mu.Unlock()
}

// persist writes the queue to disk so it survives a restart.
// Uses a write-to-tmp-then-rename pattern so a crash mid-write never leaves a
// partial file — rename is atomic on the same filesystem.
func (q *Queue) persist() {
	tmp := queueFile + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return
	}
	enc := json.NewEncoder(f)
	ok := true
	for _, item := range q.items {
		if err := enc.Encode(item); err != nil {
			ok = false
			break
		}
	}
	f.Close()
	if !ok {
		os.Remove(tmp)
		return
	}
	os.Rename(tmp, queueFile)
}

// load reads persisted payloads from a previous run.
func (q *Queue) load() {
	f, err := os.Open(queueFile)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20) // 1MB per line
	n := 0
	for sc.Scan() {
		var p types.ScanPayload
		if json.Unmarshal(sc.Bytes(), &p) == nil {
			n++
			q.items = append(q.items, p)
		}
	}
	// Cap on load as well as on Add. Without this the cap is useless for the
	// machines that need it most: a daemon that already amplified its queue to
	// tens of thousands of payloads would read every one back off disk at
	// startup and flush them all, so upgrading to the fixed build would not stop
	// the flood. Keep the newest — they reflect the most recent scan state.
	if len(q.items) > maxQueuedPayloads {
		q.items = q.items[len(q.items)-maxQueuedPayloads:]
		log.Printf("upload queue: loaded %d pending payload(s), truncated to newest %d",
			n, maxQueuedPayloads)
		q.persist() // rewrite the file so the excess is dropped permanently
		return
	}
	if len(q.items) > 0 {
		log.Printf("upload queue: loaded %d pending payload(s) from previous run", len(q.items))
	}
}

// Len returns the current queue depth.
func (q *Queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}
