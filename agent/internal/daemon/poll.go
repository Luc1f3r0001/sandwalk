package daemon

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"sandwalk/internal/release"
	"sandwalk/internal/uploader"
)

const apiGateway = "https://api.sandwalk.example.com"

// autoUpdateDisableMarker, when present on disk, turns OFF the agent's self-update.
// Used for pinned / test installs (e.g. a signed 1.3.0 under evaluation) so the S3
// channel can't revert them to an older published version. Remove the file to
// re-enable auto-update.
const autoUpdateDisableMarker = "/opt/sandwalk/DISABLE_AUTOUPDATE"

// pollLoop checks for admin rescans and auto-updates on a fixed cadence.
// Rescan and policy checks are coalesced — both happen on the same policyEvery
// tick, reducing API Gateway calls significantly. Updates happen on updateEvery ticks.
func (d *Daemon) pollLoop() {
	machineID := uploader.MachineID()
	ticks := 0
	for {
		if ticks%policyEvery == 0 {
			// Policy fetch and rescan check happen together on the same cadence.
			if _, _, _, err := d.cfg.FetchPolicy(d.version); err == nil {
				log.Printf("policy refreshed: version=%s", d.cfg.PolicyVersion())
			}
			d.checkRescan(machineID)
		}
		if ticks%updateEvery == 0 {
			d.checkUpdate()
		}
		ticks++
		time.Sleep(pollInterval)
	}
}

// FileRef is one open finding returned by the revalidate endpoint.
// The agent uses Path for os.Stat; if the file is gone and SourceType is
// "machine", it drops ValueHash directly — no local-db round trip needed.
type FileRef struct {
	Path       string `json:"path"`
	ValueHash  string `json:"value_hash"`
	SourceType string `json:"source_type"`
}

type rescanResp struct {
	Pending   bool      `json:"pending"`
	Scope     string    `json:"scope"`
	RequestID string    `json:"request_id"`
	Files     []FileRef `json:"files"` // populated for scope="revalidate"
}

func (d *Daemon) checkRescan(machineID string) {
	req, _ := http.NewRequest("GET", d.cfg.ServerURL+"/sandwalk/rescan/pending", nil)
	req.Header.Set("Authorization", "Bearer "+d.cfg.AgentKey)
	req.Header.Set("X-Agent-Key", d.cfg.AgentKey)
	req.Header.Set("X-Machine-ID", machineID)
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return
	}
	var r rescanResp
	if json.NewDecoder(resp.Body).Decode(&r) != nil || !r.Pending {
		return
	}
	// One rescan operation at a time. checkRescan polls every 5 minutes and the
	// request stays "pending" server-side until we fulfill it, so without this
	// guard a long inventory or revalidate would have a fresh duplicate stacked
	// on top of it on every tick. (The sweep branch is additionally protected by
	// scanMu, but revalidate and inventory are not.)
	if !rescanInFlight.CompareAndSwap(false, true) {
		return
	}
	log.Printf("admin rescan requested (scope=%s)", r.Scope)

	// Every branch below runs OFF the poll goroutine and fulfills the rescan
	// itself. pollLoop also owns checkUpdate, so anything blocking here delays
	// auto-update by exactly as long as it runs — a full sweep is minutes to
	// hours. The inventory branch was already async for this reason; the other
	// two were not, which left the same hazard in place for the slowest
	// operations the agent performs.
	switch r.Scope {
	case "revalidate":
		// Targeted re-validation: scan only the specific files that have open
		// findings. Much faster than a full sweep — no manifest walk needed.
		go func() {
			defer rescanInFlight.Store(false)
			d.revalidateFiles(r.Files)
			d.fulfillRescan(r.RequestID)
		}()
	case "inventory":
		// Manual inventory refresh: collect software from osquery + lock file
		// parsers and upload.
		go func() {
			defer rescanInFlight.Store(false)
			d.runInventory()
			d.fulfillRescan(r.RequestID)
		}()
	default:
		go func() {
			defer rescanInFlight.Store(false)
			// sweep() performs the scope=="full" manifest wipe itself, AFTER it
			// acquires the scan lock — so a rescan that gets skipped for lock
			// contention neither wipes the manifest nor gets marked done. Only
			// fulfill when the sweep RAN; otherwise leave pending and retry.
			// scanMu makes this safe to launch repeatedly: a second sweep while
			// one is running returns false rather than stacking.
			if !d.sweep(r.Scope) {
				log.Printf("rescan deferred — a scan is already running; will retry")
				return
			}
			d.fulfillRescan(r.RequestID)
		}()
	}
}

// fulfillRescan marks an admin rescan done. No-op for an empty request ID.
func (d *Daemon) fulfillRescan(requestID string) {
	if requestID == "" {
		return
	}
	fr, _ := http.NewRequest("POST", d.cfg.ServerURL+"/sandwalk/rescan/"+requestID+"/fulfill", nil)
	fr.Header.Set("Authorization", "Bearer "+d.cfg.AgentKey)
	fr.Header.Set("X-Agent-Key", d.cfg.AgentKey)
	client := &http.Client{Timeout: 8 * time.Second}
	if resp, err := client.Do(fr); err == nil {
		resp.Body.Close()
	} else {
		log.Printf("rescan fulfill failed for %s: %v", requestID, err)
	}
}

type configResp struct {
	LatestVersion string `json:"latest_version"`
	NeedsUpdate   bool   `json:"needs_update"`
	DownloadURL   string `json:"download_url"`
	// Signature is the base64 ECDSA release signature over the pkg. Absent or
	// null means the update is refused — see release.Verify.
	Signature string `json:"signature"`
}

// rescanInFlight guards the admin-rescan goroutine — see checkRescan.
var rescanInFlight atomic.Bool

// updateInFlight guards the download+install goroutine. checkUpdate fires every
// 5 minutes, and a download can legitimately outlast that on a slow link, so
// without this a stalled transfer would stack a new goroutine (and a new partial
// 40 MB fetch) on every tick.
var updateInFlight atomic.Bool

func (d *Daemon) checkUpdate() {
	if _, err := os.Stat(autoUpdateDisableMarker); err == nil {
		return // auto-update disabled for this install (kill-switch marker present)
	}
	req, _ := http.NewRequest("GET", apiGateway+"/sandwalk/config?version="+d.version, nil)
	req.Header.Set("Authorization", "Bearer "+d.cfg.AgentKey)
	req.Header.Set("X-Machine-ID", uploader.MachineID())
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	var cr configResp
	if json.NewDecoder(resp.Body).Decode(&cr) != nil {
		return
	}
	writeUpdateStatus(d.version, cr.LatestVersion)
	if !cr.NeedsUpdate || cr.DownloadURL == "" {
		return
	}
	// Downgrade guard (defense-in-depth behind the DISABLE_AUTOUPDATE marker):
	// never install a version <= the one we're running. Numeric semver compare —
	// a lexical test is wrong ("1.2.9" < "1.2.0" is false; "1.10.0" < "1.2.0" is true).
	if cr.LatestVersion == "" || cmpVer(cr.LatestVersion, d.version) <= 0 {
		return
	}

	// Run the download and install OFF the poll goroutine.
	//
	// pollLoop runs on the daemon's main goroutine and owns both the rescan check
	// and this update check. Doing a 40 MB download inline meant any stall parked
	// the whole loop indefinitely: the daemon stayed alive (scanning and inventory
	// have their own goroutines) but never polled again, so it could never be told
	// about a later version either. Eight machines were stranded this way between
	// 2026-08-26 and 2026-08-28 — each one's last config poll on record is the
	// first needs_update=True it received, then silence, while it went on
	// uploading inventory for up to 45 hours.
	if !updateInFlight.CompareAndSwap(false, true) {
		return // a download is already running; do not stack another
	}
	sig, err := base64.StdEncoding.DecodeString(cr.Signature)
	if err != nil || len(sig) == 0 {
		updateInFlight.Store(false)
		log.Printf("auto-update REFUSED v%s: no usable release signature in config response", cr.LatestVersion)
		return
	}
	go func() {
		defer updateInFlight.Store(false)
		d.downloadAndInstall(cr.LatestVersion, cr.DownloadURL, sig)
	}()
}

// UpdateStatusPath is a world-readable note of the latest version the daemon
// was offered, so `sandwalk version` can answer without the agent key (which is
// root-only now). It holds two version strings and nothing else.
const UpdateStatusPath = "/var/db/sandwalk-status.json"

type UpdateStatus struct {
	Installed string `json:"installed"`
	Latest    string `json:"latest"`
	CheckedAt int64  `json:"checked_at"`
}

func writeUpdateStatus(installed, latest string) {
	b, _ := json.Marshal(UpdateStatus{installed, latest, time.Now().Unix()})
	tmp := UpdateStatusPath + ".tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return
	}
	f.Write(b)
	f.Chmod(0o644) // explicit: the daemon's umask is 077
	f.Close()
	os.Rename(tmp, UpdateStatusPath)
}

// UpdateNow checks the config endpoint and, if a newer signed release is
// offered, downloads and verifies it, then runs the installer synchronously.
// It is what `sudo sandwalk update` runs: the same verified path as the daemon,
// instead of the old unverified download into /tmp.
func UpdateNow(current, agentKey, machineID string) (string, error) {
	req, _ := http.NewRequest("GET", apiGateway+"/sandwalk/config?version="+current, nil)
	req.Header.Set("Authorization", "Bearer "+agentKey)
	req.Header.Set("X-Machine-ID", machineID)
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var cr configResp
	if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
		return "", err
	}
	if !cr.NeedsUpdate || cr.DownloadURL == "" || cmpVer(cr.LatestVersion, current) <= 0 {
		return "", nil
	}
	sig, err := base64.StdEncoding.DecodeString(cr.Signature)
	if err != nil || len(sig) == 0 {
		return cr.LatestVersion, release.ErrNoSignature
	}
	dir, err := newUpdateDir()
	if err != nil {
		return cr.LatestVersion, err
	}
	defer os.RemoveAll(dir)
	pkg := filepath.Join(dir, "Sandwalk.pkg")
	if _, err := download(cr.DownloadURL, pkg); err != nil {
		return cr.LatestVersion, err
	}
	if err := release.Verify(pkg, sig); err != nil {
		return cr.LatestVersion, err
	}
	cmd := exec.Command("/usr/sbin/installer", "-pkg", pkg, "-target", "/")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cr.LatestVersion, cmd.Run()
}

// updateRoot holds update downloads. It is created root-only (0700) and every
// download gets a fresh subdirectory, so no other user can plant, replace or
// read the package between download, verification and install. The old path,
// os.TempDir()/Sandwalk-<v>.pkg, was predictable in world-writable /tmp and
// was opened with os.Create, which follows symlinks.
var updateRoot = "/var/db/sandwalk/update"

// newUpdateDir returns a fresh, empty, root-only directory for one download.
func newUpdateDir() (string, error) {
	if err := os.MkdirAll(updateRoot, 0o700); err != nil {
		return "", err
	}
	// MkdirAll does not tighten an existing directory; a pre-existing one with
	// looser bits (or a symlink planted in its place) must not be trusted.
	fi, err := os.Lstat(updateRoot)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%s is not a directory", updateRoot)
	}
	if err := os.Chmod(updateRoot, 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(updateRoot, "dl-")
}

// downloadAndInstall fetches the pkg, verifies its release signature, and only
// then hands it to the macOS installer. Always call this on its own goroutine —
// it can block for minutes.
func (d *Daemon) downloadAndInstall(version, url string, sig []byte) {
	log.Printf("auto-update: downloading v%s", version)
	dir, err := newUpdateDir()
	if err != nil {
		log.Printf("auto-update: cannot create update dir: %v", err)
		return
	}
	installed := false
	defer func() {
		// The installer reads the pkg after this goroutine returns, so the
		// directory is left in place only when an install was launched. It is
		// replaced by a fresh one on the next update.
		if !installed {
			os.RemoveAll(dir)
		}
	}()
	// The version string never forms part of a path: it comes from the network.
	pkg := filepath.Join(dir, "Sandwalk.pkg")
	started := time.Now()
	n, err := download(url, pkg)
	if err != nil {
		// Logged on every failure path, including the stall case. A hang used to
		// produce NO log line at all, which is why this went unnoticed across six
		// releases — the only visible symptom was a machine that quietly stopped
		// polling.
		log.Printf("auto-update download failed after %s (%d bytes): %v",
			time.Since(started).Round(time.Second), n, err)
		return
	}
	log.Printf("auto-update: downloaded v%s — %d bytes in %s", version, n, time.Since(started).Round(time.Second))

	if err := release.Verify(pkg, sig); err != nil {
		log.Printf("auto-update REFUSED v%s: %v — package deleted, not installed", version, err)
		return
	}
	log.Printf("auto-update: release signature verified for v%s", version)

	log.Printf("auto-update: installing %s (detached)", pkg)
	// Run the installer in a NEW SESSION (detached). The installer's preinstall
	// stops THIS daemon; if the installer were our child it would die with us and
	// launchd's KeepAlive could resurrect the OLD binary mid-install, leaving a
	// rogue daemon. Detached, the install completes and starts one clean daemon.
	cmd := exec.Command("/usr/sbin/installer", "-pkg", pkg, "-target", "/")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		log.Printf("auto-update install failed to start: %v", err)
		return
	}
	installed = true
	log.Printf("auto-update: install launched for v%s — this daemon will be replaced", version)
	// Do not Wait — the installer will terminate this process.
}

// cmpVer compares dotted numeric versions ("1.3.0" vs "1.2.9") segment-by-segment.
// Returns -1 if a<b, 0 if equal, 1 if a>b. Non-numeric/short segments read as 0.
func cmpVer(a, b string) int {
	pa, pb := parseVer(a), parseVer(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func parseVer(v string) [3]int {
	var out [3]int
	for i, seg := range strings.SplitN(v, ".", 3) {
		if i > 2 {
			break
		}
		n, _ := strconv.Atoi(strings.TrimFunc(seg, func(r rune) bool { return r < '0' || r > '9' }))
		out[i] = n
	}
	return out
}

// Download bounds. A flat timeout is the wrong tool here: 40 MB over a
// congested VPN can legitimately take several minutes, so a deadline tight
// enough to catch a hang would also abort healthy slow transfers. Instead we
// bound three things separately.
// Vars, not consts, so tests can shorten them — a test that waited the real
// 90 s to prove stall detection would never be run.
var (
	// dlHeaderTimeout — time allowed to receive response headers. A presigned
	// S3 URL answers in well under a second; anything beyond this is a dead path.
	dlHeaderTimeout = 30 * time.Second
	// dlStallTimeout — max time with ZERO bytes received. This is the check that
	// actually catches the hang: a stalled TCP connection reads nothing but never
	// errors, so only lack of progress distinguishes it from a slow link.
	dlStallTimeout = 90 * time.Second
	// dlMaxTotal — absolute ceiling. Generous: at a miserable 100 KB/s a 40 MB
	// pkg still finishes in ~7 minutes. This exists so a source dribbling one
	// byte per minute cannot keep the transfer alive forever.
	dlMaxTotal = 30 * time.Minute
)

// progressReader cancels the request if no bytes arrive for stallAfter.
//
// It records the time of the last successful Read; a watchdog compares that
// against the clock. Reading is the only thing that can advance it, so a
// connection that is open but delivering nothing trips the watchdog even though
// the socket never reports an error.
type progressReader struct {
	r          io.Reader
	last       atomic.Int64 // unix nanos of last progress
	stallAfter time.Duration
	cancel     context.CancelFunc
	stalled    atomic.Bool
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.last.Store(time.Now().UnixNano())
	}
	return n, err
}

// watch cancels the in-flight request once the reader has been idle too long.
// Returns a stop func the caller must defer.
func (p *progressReader) watch() func() {
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				idle := time.Since(time.Unix(0, p.last.Load()))
				if idle > p.stallAfter {
					p.stalled.Store(true)
					p.cancel()
					return
				}
			}
		}
	}()
	return func() { close(done) }
}

// download fetches url into dest, returning the number of bytes written.
//
// It returns an error rather than blocking forever when the transfer stalls.
// The previous implementation used http.Get (http.DefaultClient, which has NO
// Timeout) and io.Copy with no read deadline, so a stalled connection parked the
// caller permanently and silently.
func download(url, dest string) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dlMaxTotal)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return 0, err
	}
	client := &http.Client{
		Transport: &http.Transport{
			ResponseHeaderTimeout: dlHeaderTimeout,
			TLSHandshakeTimeout:   15 * time.Second,
			Proxy:                 http.ProxyFromEnvironment,
		},
		// No client.Timeout: the context bounds the total, and the stall watchdog
		// bounds inactivity. A Timeout here would cap healthy slow transfers too.
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("unexpected status %s", resp.Status)
	}

	pr := &progressReader{r: resp.Body, stallAfter: dlStallTimeout, cancel: cancel}
	pr.last.Store(time.Now().UnixNano())
	stop := pr.watch()
	defer stop()

	// Write to a temp file and rename on success, so a partial download can never
	// be mistaken for a complete pkg by a later run. O_EXCL|O_NOFOLLOW: never
	// reuse a file someone else created and never write through a symlink.
	tmp := dest + ".part"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(f, pr)
	closeErr := f.Close()
	if err != nil {
		os.Remove(tmp)
		if pr.stalled.Load() {
			return n, fmt.Errorf("stalled: no data for %s after %d bytes", dlStallTimeout, n)
		}
		return n, err
	}
	if closeErr != nil {
		os.Remove(tmp)
		return n, closeErr
	}
	if err := os.Rename(tmp, dest); err != nil {
		os.Remove(tmp)
		return n, err
	}
	return n, nil
}
