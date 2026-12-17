// Command sandwalk is the Sandwalk endpoint agent: a single binary that runs as
// the root LaunchDaemon and also serves the user-facing CLI.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"sandwalk/internal/clilogin"
	"sandwalk/internal/daemon"
	"sandwalk/internal/localdb"
	"sandwalk/internal/uploader"
)

// version is set at build time via -ldflags "-X main.version=..."; falls back to
// the installed VERSION file.
var version = ""

const (
	installDir   = "/opt/sandwalk"
	logFile      = "/var/log/sandwalk/daemon.log"
	dashboardURL = "https://dashboard.sandwalk.example.com"
)

func resolveVersion() string {
	if version != "" {
		return version
	}
	if b, err := os.ReadFile(installDir + "/VERSION"); err == nil {
		return strings.TrimSpace(string(b))
	}
	return "dev"
}

func main() {
	v := resolveVersion()
	if len(os.Args) < 2 {
		usage()
		return
	}
	switch os.Args[1] {
	case "daemon":
		if err := daemon.Run(v); err != nil {
			fmt.Fprintln(os.Stderr, "daemon error:", err)
			os.Exit(1)
		}
	case "status":
		cmdStatus(v)
	case "scan":
		cmdScan("full")
	case "incremental":
		cmdScan("incremental")
	case "validate-all":
		cmdValidateAll()
	case "findings":
		cmdFindings()
	case "version":
		cmdVersion(v)
	case "update":
		cmdUpdate(v)
	case "login":
		// Browser SSO for API access — the only way a human authenticates.
		// Tokens are short-lived and carry an email, so every call is
		// attributable and revocable.
		if err := clilogin.Login(dashURL()); err != nil {
			fmt.Fprintln(os.Stderr, "login failed:", err)
			os.Exit(1)
		}
	case "whoami":
		if err := clilogin.Whoami(dashURL()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "token":
		if err := clilogin.Token(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "logout":
		if err := clilogin.Logout(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "logs":
		cmdLogs()
	case "uninstall":
		removeAll := len(os.Args) > 2 && os.Args[2] == "-r"
		cmdUninstall(removeAll)
	default:
		usage()
	}
}

func usage() {
	fmt.Println(`sandwalk — endpoint secrets scanner
  sandwalk status           Daemon status and finding counts
  sandwalk scan             Request a full rescan (re-scans every file)
  sandwalk incremental      Request an incremental scan (changed files only — fast)
  sandwalk validate-all     Re-validate every secret on this machine
  sandwalk findings         List open findings
  sandwalk version          Show installed version
  sandwalk update           Download + install the latest version now
  sandwalk logs             Tail daemon logs
  sandwalk uninstall        Remove daemon, binaries and logs (keeps scan data)

API access (browser SSO):
  sandwalk login            Sign in via browser, store a short-lived token
  sandwalk whoami           Show who you are and when the token expires
  sandwalk token            Print the bearer token, for curl and scripts
  sandwalk logout           Remove local credentials`)
}

func cmdUninstall(removeAll bool) {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "error: uninstall must be run as root (sudo sandwalk uninstall)")
		os.Exit(1)
	}

	const daemonLabel = "com.sandwalk.daemon"
	const daemonPlist = "/Library/LaunchDaemons/com.sandwalk.daemon.plist"
	const installDir = "/opt/sandwalk"
	const cliLink = "/usr/local/bin/sandwalk"

	step := func(msg string) { fmt.Printf("  %s\n", msg) }
	ok := func(msg string) { fmt.Printf("  ✓ %s\n", msg) }

	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	if removeAll {
		fmt.Println("  Sandwalk — full uninstall (removing everything)")
	} else {
		fmt.Println("  Sandwalk — uninstall (keeping scan data for reinstall)")
		fmt.Println("  Use 'sandwalk uninstall -r' to remove everything")
	}
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")

	// 0. Notify the API that this machine is being uninstalled (before the
	//    daemon is stopped so machine identity is still resolvable).
	step("Notifying dashboard of uninstall...")
	notified := func() bool {
		key := agentKeyFromPlist()
		if key == "" {
			fmt.Println("  ⚠ agent key not found in plist — skipping dashboard notification")
			return false
		}
		machine := uploader.Machine(resolveVersion())
		payload := map[string]any{
			"machine":     machine,
			"scope":       "uninstall",
			"findings":    []any{},
			"drop_hashes": []string{},
		}
		body, _ := json.Marshal(payload)
		req, err := http.NewRequest("POST", apiGateway+"/sandwalk/findings", bytes.NewReader(body))
		if err != nil {
			return false
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("X-Agent-Key", key)
		resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			fmt.Printf("  ⚠ dashboard notification failed: %v\n", err)
			return false
		}
		resp.Body.Close()
		return resp.StatusCode < 300
	}()
	if notified {
		ok("dashboard notified")
	} else {
		fmt.Println("  ⚠ could not reach dashboard — machine will appear offline, not uninstalled")
	}

	// 1. Stop and unload the daemon
	step("Stopping daemon...")
	exec.Command("launchctl", "bootout", "system/"+daemonLabel).Run()
	exec.Command("pkill", "-9", "-f", "sandwalk daemon").Run()
	ok("daemon stopped")

	// 2. Remove the LaunchDaemon plist
	step("Removing LaunchDaemon plist...")
	os.Remove(daemonPlist)
	ok("plist removed")

	// 3. Remove the CLI symlink
	step("Removing CLI symlink...")
	os.Remove(cliLink)
	ok("symlink removed")

	// 4. Remove binaries (but not the whole installDir yet — data may be there)
	step("Removing binaries...")
	os.Remove(installDir + "/bin/sandwalk")
	os.Remove(installDir + "/bin/kingfisher")
	os.Remove(installDir + "/VERSION")
	os.Remove(installDir + "/KINGFISHER_VERSION")
	os.Remove(installDir + "/DISABLE_AUTOUPDATE")
	os.Remove(installDir + "/com.sandwalk.daemon.plist")
	ok("binaries removed")

	// 5. Remove logs
	step("Removing logs...")
	os.Remove("/var/log/sandwalk/daemon.log")
	os.Remove("/var/log/sandwalk/daemon.stderr.log")
	os.Remove("/var/log/sandwalk/daemon.stdout.log")
	os.Remove("/var/log/sandwalk/server.stderr.log")
	os.Remove("/var/log/sandwalk/server.stdout.log")
	os.Remove("/var/log/sandwalk")
	ok("logs removed")

	if removeAll {
		// 6. Remove scan data — manifest, last_sweep, db, upload queue
		step("Removing scan data...")
		os.RemoveAll("/var/db/sandwalk")
		ok("scan data removed")

		// 7. Remove the entire install directory
		step("Removing install directory...")
		os.RemoveAll(installDir)
		ok("install directory removed")

		fmt.Println("\n  Sandwalk fully removed.")
	} else {
		// Remove the now-empty bin dir but leave data dirs intact
		os.Remove(installDir + "/bin")
		fmt.Println("\n  Sandwalk removed. Scan data preserved at /var/db/sandwalk/")
		fmt.Println("  Reinstall will resume from last scan state.")
	}
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
}

func dashURL() string {
	if u := os.Getenv("DASHBOARD_URL"); u != "" {
		return u
	}
	return dashboardURL
}

// cliToken returns the `sandwalk login` token. The dashboard accepts only
// people (1.4.48 trust hardening), so scan and validate-all act as the signed-in
// user — and only an admin may queue them.
func cliToken() string {
	c, err := clilogin.Load()
	if err != nil {
		return ""
	}
	return c.Token
}

func apiPost(path string, body any, out any) (int, bool) {
	tok := cliToken()
	if tok == "" {
		return 401, false
	}
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", dashURL()+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 120 * time.Second}).Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return resp.StatusCode, false
	}
	if out == nil {
		return 200, true
	}
	return 200, json.NewDecoder(resp.Body).Decode(out) == nil
}

// apiFailure explains a failed dashboard call by its real cause instead of
// always blaming the VPN.
func apiFailure(code int) string {
	switch code {
	case 401:
		return "not signed in — run: sandwalk login"
	case 403:
		return "your account is not an admin"
	case 0:
		return "dashboard unreachable (check your network or VPN)"
	default:
		return fmt.Sprintf("dashboard returned HTTP %d", code)
	}
}

func daemonRunning() bool {
	if err := exec.Command("pgrep", "-f", "sandwalk daemon").Run(); err == nil {
		return true
	}
	return false
}

func cmdStatus(v string) {
	if daemonRunning() {
		fmt.Println("Daemon:  ✓ running")
	} else {
		fmt.Println("Daemon:  ✗ stopped")
	}
	fmt.Println("Version:", v)

	// Read findings stats from local SQLite — no network or auth needed.
	if !localFindingsReadable("status") {
		return
	}
	findings := localdb.Get().AllOpen()
	total := len(findings)
	confirmed := 0
	bySeverity := map[string]int{}
	for _, f := range findings {
		if f.Severity != "" {
			bySeverity[f.Severity]++
		}
		// Findings in the local DB are already live-validated (confirmed active).
		confirmed++
	}

	host, _ := os.Hostname()
	fmt.Printf("Machine: %s\n", host)
	fmt.Printf("Open:    %d", total)
	if total > 0 {
		parts := []string{}
		for _, sev := range []string{"critical", "high", "medium", "low"} {
			if n := bySeverity[sev]; n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, sev))
			}
		}
		if len(parts) > 0 {
			fmt.Printf("  (%s)", strings.Join(parts, ", "))
		}
	}
	fmt.Println()
	fmt.Printf("Confirmed active: %d\n", confirmed)
	fmt.Println("(source: local scan data — run `sandwalk findings` for details)")
}

func cmdScan(scope string) {
	mid := uploader.MachineID()
	var out struct {
		OK        bool   `json:"ok"`
		RequestID string `json:"request_id"`
	}
	label := "Full rescan"
	if scope == "incremental" {
		label = "Incremental scan"
	}
	if code, ok := apiPost("/api/machines/"+mid+"/rescan", map[string]string{"scope": scope}, &out); ok && out.OK {
		fmt.Printf("✓ %s requested — the agent picks it up on its next poll (within 5 minutes).\n", label)
	} else {
		fmt.Println("✗ Could not request scan:", apiFailure(code))
	}
}

func cmdValidateAll() {
	mid := uploader.MachineID()
	fmt.Println("Re-validating every secret on this machine...")
	var out struct {
		Total            int `json:"total"`
		Active           int `json:"active"`
		Removed          int `json:"removed"`
		KeptUnverifiable int `json:"kept_unverifiable"`
	}
	if code, ok := apiPost("/api/machines/"+mid+"/validate-all", map[string]string{}, &out); ok {
		fmt.Printf("✓ Validated %d secret(s): %d ACTIVE, %d removed (inactive/unverifiable), %d kept (no live validator).\n",
			out.Total, out.Active, out.Removed, out.KeptUnverifiable)
	} else {
		fmt.Println("✗ Could not validate:", apiFailure(code))
	}
}

func cmdFindings() {
	if !localFindingsReadable("findings") {
		return
	}
	findings := localdb.Get().AllOpen()
	if len(findings) == 0 {
		fmt.Println("No open findings.")
		return
	}
	fmt.Printf("  %-10s %-26s %s\n", "SEVERITY", "CREDENTIAL", "FILE")
	fmt.Println("  " + strings.Repeat("─", 80))
	for _, f := range findings {
		fmt.Printf("  %-10s %-26s %s\n", f.Severity, f.PatternID, f.FilePath)
	}
	fmt.Printf("\n  %d open finding(s) — last updated from local scan data\n", len(findings))
}

const apiGateway = "https://api.sandwalk.example.com"

// agentKeyFromPlist reads AGENT_KEY out of the LaunchDaemon plist (root-readable).
func agentKeyFromPlist() string {
	if k := os.Getenv("AGENT_KEY"); k != "" {
		return k
	}
	b, err := os.ReadFile("/Library/LaunchDaemons/com.sandwalk.daemon.plist")
	if err != nil {
		return ""
	}
	// Find <key>AGENT_KEY</key><string>VALUE</string>
	s := string(b)
	i := strings.Index(s, "AGENT_KEY")
	if i < 0 {
		return ""
	}
	rest := s[i:]
	open := strings.Index(rest, "<string>")
	close := strings.Index(rest, "</string>")
	if open < 0 || close < 0 || open > close {
		return ""
	}
	return rest[open+len("<string>") : close]
}

func cmdVersion(current string) {
	fmt.Println("Installed:", current)
	b, err := os.ReadFile(daemon.UpdateStatusPath)
	var st daemon.UpdateStatus
	if err != nil || json.Unmarshal(b, &st) != nil || st.Latest == "" {
		fmt.Println("Latest:    unknown (the daemon has not checked yet)")
		return
	}
	status := "up to date"
	if st.Latest != current {
		status = "update available — the daemon installs it automatically, or run: sudo sandwalk update"
	}
	fmt.Printf("Latest:    %s (%s, checked %s)\n", st.Latest, status,
		time.Unix(st.CheckedAt, 0).Format("2006-01-02 15:04"))
}

// cmdUpdate runs the daemon's verified update path. Root only: it reads the
// agent key (root-only since 1.4.45) and runs the installer.
func cmdUpdate(current string) {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "error: run as root: sudo sandwalk update")
		os.Exit(1)
	}
	key := agentKeyFromPlist()
	if key == "" {
		fmt.Println("✗ AGENT_KEY not found — cannot check for updates.")
		return
	}
	fmt.Println("Checking for a signed release...")
	v, err := daemon.UpdateNow(current, key, uploader.MachineID())
	switch {
	case err != nil && v != "":
		fmt.Printf("✗ Sandwalk %s NOT installed: %v\n", v, err)
	case err != nil:
		fmt.Println("✗ Could not reach update server:", err)
	case v == "":
		fmt.Printf("✓ Already up to date (%s)\n", current)
	default:
		fmt.Printf("✓ Sandwalk %s verified and installed. Daemon restarting.\n", v)
	}
}

func cmdLogs() {
	out, err := exec.Command("tail", "-n", "50", logFile).Output()
	if err != nil {
		fmt.Println("No log at", logFile)
		return
	}
	fmt.Print(string(out))
}

// localFindingsReadable checks the root-only local database before opening it.
// A normal user is told to use sudo, instead of being shown "0 findings".
func localFindingsReadable(cmd string) bool {
	err := localdb.Readable()
	if err == nil {
		return true
	}
	if errors.Is(err, localdb.ErrNeedsRoot) {
		fmt.Printf("Findings: stored root-only on this Mac. Run: sudo sandwalk %s\n", cmd)
		fmt.Println("          (or see them on the dashboard)")
		return false
	}
	if errors.Is(err, os.ErrNotExist) {
		fmt.Println("Findings: none recorded yet (the daemon has not completed a scan)")
		return false
	}
	fmt.Println("Findings: could not read local data:", err)
	return false
}
