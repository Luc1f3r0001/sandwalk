package watcher

import (
	"log"
	"sync"
)

// maxPendingPkgSignals caps how many distinct paths can wait in a pkgQueue.
// One entry is a path string, so 1000 is well under a megabyte. A burst bigger
// than this (thousands of distinct package receipts while both workers are
// busy) drops the oldest waiting paths; the daily inventory still covers them.
const maxPendingPkgSignals = 1000

// pkgQueue runs scoped package-signal handlers. Before 1.4.46 a signal that
// arrived while two handlers were busy was dropped, so an install could take
// up to a day to reach the dashboard. Now every signal is queued and handled:
//
//   - at most `workers` handlers run at the same time;
//   - a path already waiting is not queued twice (a path that is running can
//     be queued once more, so a change made during its run is not missed);
//   - at most `max` distinct paths wait. When full, the oldest waiting path is
//     dropped to make room and that is logged once per overflow episode (the
//     flag resets when the queue drains).
type pkgQueue struct {
	workers int
	max     int
	run     func(path string)

	mu      sync.Mutex
	order   []string        // waiting paths, oldest first
	waiting map[string]bool // set view of order
	active  int             // worker goroutines alive
	warned  bool
}

func newPkgQueue(workers, max int, run func(string)) *pkgQueue {
	return &pkgQueue{workers: workers, max: max, run: run, waiting: map[string]bool{}}
}

// Push queues path for handling and returns immediately.
func (q *pkgQueue) Push(path string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.waiting[path] {
		return
	}
	if len(q.order) >= q.max {
		oldest := q.order[0]
		q.order = q.order[1:]
		delete(q.waiting, oldest)
		if !q.warned {
			q.warned = true
			log.Printf("package signal queue full (%d paths); dropping oldest, daily inventory will cover them", q.max)
		}
	}
	q.order = append(q.order, path)
	q.waiting[path] = true
	if q.active < q.workers {
		q.active++
		go q.work()
	}
}

func (q *pkgQueue) work() {
	for {
		q.mu.Lock()
		if len(q.order) == 0 {
			q.order = nil // release the backing array
			q.warned = false
			q.active--
			q.mu.Unlock()
			return
		}
		path := q.order[0]
		q.order = q.order[1:]
		delete(q.waiting, path)
		q.mu.Unlock()
		q.run(path)
	}
}
