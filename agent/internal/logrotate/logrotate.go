// Package logrotate keeps the daemon's log bounded: one file per day (or per
// 50 MB), gzip-compressed once closed, deleted after 30 days.
//
// Before 1.4.45 nothing rotated /var/log/sandwalk/daemon.log. On one dev Mac it
// reached 447 MB / 4.4 M lines in four months, 99% of it noise from child
// processes. launchd opens the file for us (StandardOutPath/StandardErrorPath)
// and never reopens it, so an external rotator like newsyslog would leave the
// daemon writing into the renamed file. The daemon rotates itself instead and
// points fds 1 and 2 at the new file with dup2 — that also captures runtime
// panics and anything a child process writes to inherited stderr.
package logrotate

import (
	"compress/gzip"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Rotator struct {
	Path     string
	MaxBytes int64
	KeepDays int
	now      func() time.Time

	mu     sync.Mutex
	f      *os.File
	opened time.Time
}

func New(path string) *Rotator {
	return &Rotator{Path: path, MaxBytes: 50 << 20, KeepDays: 30, now: time.Now}
}

// Start opens the log, redirects stdout/stderr and the log package to it, and
// checks for rotation every minute.
func (r *Rotator) Start() error {
	r.mu.Lock()
	err := r.open()
	r.mu.Unlock()
	if err != nil {
		return err
	}
	r.Prune()
	go func() {
		for range time.Tick(time.Minute) {
			r.MaybeRotate()
		}
	}()
	return nil
}

// open (re)opens Path and points fds 1 and 2 at it. Called with r.mu held.
func (r *Rotator) open() error {
	f, err := os.OpenFile(r.Path, os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_ = syscall.Dup2(int(f.Fd()), 1)
	_ = syscall.Dup2(int(f.Fd()), 2)
	log.SetOutput(os.Stderr)
	if r.f != nil {
		r.f.Close()
	}
	r.f, r.opened = f, r.now()
	return nil
}

// MaybeRotate rotates when the file passed MaxBytes or the day changed.
func (r *Rotator) MaybeRotate() {
	r.mu.Lock()
	defer r.mu.Unlock()
	fi, err := os.Stat(r.Path)
	if err != nil {
		_ = r.open() // file deleted underneath us: start a new one
		return
	}
	now := r.now()
	if fi.Size() < r.MaxBytes && now.YearDay() == r.opened.YearDay() && now.Year() == r.opened.Year() {
		return
	}
	rotated := r.Path + "." + now.Format("20060102-150405")
	if err := os.Rename(r.Path, rotated); err != nil {
		return
	}
	if err := r.open(); err != nil {
		return
	}
	go func() {
		compress(rotated)
		r.Prune()
	}()
}

func compress(path string) {
	in, err := os.Open(path)
	if err != nil {
		return
	}
	defer in.Close()
	out, err := os.OpenFile(path+".gz", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return
	}
	zw := gzip.NewWriter(out)
	_, cerr := io.Copy(zw, in)
	zerr := zw.Close()
	oerr := out.Close()
	if cerr == nil && zerr == nil && oerr == nil {
		os.Remove(path)
	} else {
		os.Remove(path + ".gz")
	}
}

// Prune deletes rotated logs older than KeepDays.
func (r *Rotator) Prune() {
	matches, _ := filepath.Glob(r.Path + ".*")
	cutoff := r.now().AddDate(0, 0, -r.KeepDays)
	for _, m := range matches {
		if !strings.HasPrefix(filepath.Base(m), filepath.Base(r.Path)+".") {
			continue
		}
		if fi, err := os.Stat(m); err == nil && fi.ModTime().Before(cutoff) {
			os.Remove(m)
		}
	}
}
