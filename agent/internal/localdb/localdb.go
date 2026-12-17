// Package localdb maintains a local SQLite record of findings on this machine.
// It is the on-device source of truth: the daemon writes to it after every scan,
// Reconcile reads from it instead of calling the dashboard, and the CLI reads
// from it for the `sandwalk findings` command.
package localdb

import (
	"database/sql"
	"errors"
	"log"
	"os"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"sandwalk/internal/manifest"
	"sandwalk/internal/types"
)

const dbPath = "/var/db/sandwalk/db.sqlite"

const schema = `
CREATE TABLE IF NOT EXISTS local_findings (
	value_hash    TEXT NOT NULL,
	pattern_id    TEXT NOT NULL,
	source_type   TEXT NOT NULL DEFAULT 'machine',
	file_path     TEXT NOT NULL,
	value_preview TEXT NOT NULL,
	severity      TEXT NOT NULL DEFAULT 'medium',
	status        TEXT NOT NULL DEFAULT 'open',
	first_seen    TEXT NOT NULL,
	last_seen     TEXT NOT NULL,
	PRIMARY KEY (value_hash, pattern_id, source_type)
);
CREATE INDEX IF NOT EXISTS idx_lf_file   ON local_findings(file_path);
CREATE INDEX IF NOT EXISTS idx_lf_status ON local_findings(status);
`

// DB is the local findings store. Safe for concurrent use.
type DB struct {
	mu sync.Mutex
	db *sql.DB
}

var (
	once     sync.Once
	instance *DB
)

// Get returns the singleton local DB, opening it on first call.
func Get() *DB {
	once.Do(func() {
		d, err := sql.Open("sqlite", dbPath)
		if err != nil {
			log.Printf("localdb: open failed: %v", err)
			return
		}
		d.SetMaxOpenConns(1) // SQLite is single-writer
		if _, err := d.Exec(schema); err != nil {
			log.Printf("localdb: schema init failed: %v", err)
		}
		instance = &DB{db: d}
		instance.purgeOldHashFormat()
		instance.purgeExcluded()
	})
	return instance
}

// FindingRef is a minimal record used by Reconcile.
type FindingRef struct {
	ValueHash string
	PatternID string
	FilePath  string
}

// UpsertFindings records active and inactive findings after a scan.
// Active (VerifiedActive=true) → status='open'.
// Inactive (VerifiedActive=false) → status='rotated'.
// Nil (unverifiable) → not stored (not in dashboard either).
// Findings from excluded paths (Spotlight cache, system dirs) are never stored —
// the walk doesn't scan those paths, so they'd become permanently stale.
func (d *DB) UpsertFindings(findings []types.Finding) {
	if d == nil || d.db == nil || len(findings) == 0 {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	d.mu.Lock()
	defer d.mu.Unlock()

	tx, err := d.db.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(`
		INSERT INTO local_findings (value_hash, pattern_id, source_type, file_path, value_preview, severity, status, first_seen, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(value_hash, pattern_id, source_type) DO UPDATE SET
			file_path     = excluded.file_path,
			value_preview = excluded.value_preview,
			status        = excluded.status,
			last_seen     = excluded.last_seen
	`)
	if err != nil {
		return
	}
	defer stmt.Close()

	for _, f := range findings {
		if f.VerifiedActive == nil {
			continue // unverifiable — not stored
		}
		if manifest.IsExcluded(f.FilePath) {
			continue // excluded path (Spotlight cache, etc.) — walk never revisits, would go stale
		}
		status := "open"
		if !*f.VerifiedActive {
			status = "rotated"
		}
		stmt.Exec(f.ValueHash, f.PatternID, f.SourceType, f.FilePath,
			f.ValuePreview, f.Severity, status, now, now)
	}
	tx.Commit()
}

// OpenForFile returns open findings whose file_path matches the given path
// or is prefixed by it (for directory-level matching on deleted git repos).
func (d *DB) OpenForFile(filePath string) []FindingRef {
	if d == nil || d.db == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	// Escape LIKE special characters in filePath so % and _ in Unix paths (e.g.
	// "App_Name" or "file%2") are treated as literals, not wildcards.
	escaped := escapeForLike(filePath)
	rows, err := d.db.Query(
		`SELECT value_hash, pattern_id, file_path FROM local_findings
		 WHERE status='open' AND (file_path=? OR file_path LIKE ? ESCAPE '\')`,
		filePath, escaped+"/%",
	)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out []FindingRef
	for rows.Next() {
		var f FindingRef
		if rows.Scan(&f.ValueHash, &f.PatternID, &f.FilePath) == nil {
			out = append(out, f)
		}
	}
	return out
}

// AllOpen returns all open findings for display (CLI `sandwalk findings`).
func (d *DB) AllOpen() []Finding {
	if d == nil || d.db == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	rows, err := d.db.Query(
		`SELECT value_hash, pattern_id, source_type, file_path, value_preview, severity, first_seen, last_seen
		 FROM local_findings WHERE status='open'
		 ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END, file_path`,
	)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out []Finding
	for rows.Next() {
		var f Finding
		rows.Scan(&f.ValueHash, &f.PatternID, &f.SourceType, &f.FilePath,
			&f.ValuePreview, &f.Severity, &f.FirstSeen, &f.LastSeen)
		out = append(out, f)
	}
	return out
}

// IsRotated returns true if the given value hash is already recorded as rotated
// in the local DB. Used by Split() to avoid re-reporting the same drop hash on
// every watcher event for files containing previously-reported inactive secrets.
func (d *DB) IsRotated(valueHash string) bool {
	if d == nil || d.db == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	row := d.db.QueryRow(
		`SELECT 1 FROM local_findings WHERE value_hash=? AND status='rotated' LIMIT 1`,
		valueHash,
	)
	var n int
	return row.Scan(&n) == nil
}

// HasGitFinding returns true when the local DB already has an open git finding
// for this value hash. Used by the scanner to suppress machine findings that
// are fully covered by a git finding — the git signal is more persistent (it
// survives file deletion) and forces the correct remediation (scrub history).
func (d *DB) HasGitFinding(valueHash string) bool {
	if d == nil || d.db == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	row := d.db.QueryRow(
		`SELECT 1 FROM local_findings WHERE value_hash=? AND source_type='git' AND status='open' LIMIT 1`,
		valueHash,
	)
	var n int
	return row.Scan(&n) == nil
}

// MarkRotated sets status='rotated' for findings matching the given value hashes.
func (d *DB) MarkRotated(valueHashes []string) {
	if d == nil || d.db == nil || len(valueHashes) == 0 {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	d.mu.Lock()
	defer d.mu.Unlock()

	for _, h := range valueHashes {
		d.db.Exec(
			`UPDATE local_findings SET status='rotated', last_seen=? WHERE value_hash=? AND status='open'`,
			now, h,
		)
	}
}

// purgeOldHashFormat deletes rows that used the old "sha256:" prefixed hash
// format. The prefix made hashes 71 chars which MySQL VARCHAR(64) truncated,
// causing all drop_hash UPDATEs to silently fail. v1.3.40 switched to plain
// 64-hex hashes; old rows are stale duplicates of the new correctly-hashed ones.
func (d *DB) purgeOldHashFormat() {
	if d == nil || d.db == nil {
		return
	}
	res, err := d.db.Exec(`DELETE FROM local_findings WHERE value_hash LIKE 'sha256:%'`)
	if err != nil {
		return
	}
	if n, _ := res.RowsAffected(); n > 0 {
		log.Printf("localdb: removed %d stale sha256:-prefixed hash rows", n)
	}
}

// purgeExcluded rotates any open findings whose file paths are in globally
// excluded directories (Spotlight cache, system dirs). These can appear if a
// revalidate scan explicitly passed the path to Kingfisher, bypassing the walk
// exclusion. Since the walk will never revisit them, they'd stay stale forever.
func (d *DB) purgeExcluded() {
	rows, err := d.db.Query(`SELECT rowid, file_path FROM local_findings WHERE status='open'`)
	if err != nil {
		return
	}
	var toRotate []int64
	for rows.Next() {
		var rowid int64
		var path string
		if rows.Scan(&rowid, &path) == nil && manifest.IsExcluded(path) {
			toRotate = append(toRotate, rowid)
		}
	}
	rows.Close()
	if len(toRotate) == 0 {
		return
	}
	for _, id := range toRotate {
		d.db.Exec(`UPDATE local_findings SET status='rotated' WHERE rowid=?`, id)
	}
	log.Printf("localdb: purged %d finding(s) from excluded paths", len(toRotate))
}

// escapeForLike escapes %, _, and \ in a string for use in a SQLite LIKE
// pattern with ESCAPE '\'. Without this, a path like ~/Library/App_Name
// treats _ as a single-char wildcard, returning wrong rows.
func escapeForLike(s string) string {
	var b []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' || c == '%' || c == '_' {
			b = append(b, '\\')
		}
		b = append(b, c)
	}
	return string(b)
}

// Finding is a full local finding record for the CLI.
type Finding struct {
	ValueHash    string
	PatternID    string
	SourceType   string
	FilePath     string
	ValuePreview string
	Severity     string
	FirstSeen    string
	LastSeen     string
}

// ErrNeedsRoot means the local database exists but only root can read it.
// Since 1.4.48 /var/db/sandwalk is root-only (0700, files 0600).
var ErrNeedsRoot = errors.New("local findings are root-only: run with sudo")

// Readable reports whether the current user can read the local database,
// without opening it through SQLite (which reports a permission problem as a
// misleading "out of memory (14)").
func Readable() error { return readable(dbPath) }

func readable(path string) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return ErrNeedsRoot
		}
		return err
	}
	return f.Close()
}
