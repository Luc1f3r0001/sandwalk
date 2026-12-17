// Package clilogin implements `sandwalk login` — browser SSO for API access.
//
// The shape is the one `gcloud auth login` uses, not the device flow behind
// `aws sso login`. Device flow exists so a CLI can authenticate where there is
// no browser (SSH, containers); this runs on an operator's own laptop, where a
// loopback listener is simpler and needs no server-side state.
//
// This is the only way a human authenticates to the Sandwalk API. It replaced a
// shared password that never expired, identified nobody, and ended up in shell
// history. A token here belongs to one person, carries their role, and expires
// on its own.
package clilogin

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

type Creds struct {
	Token    string `json:"token"`
	Email    string `json:"email"`
	Role     string `json:"role"`
	Obtained int64  `json:"obtained_at"`
}

// credPath returns where the token lives.
//
// Deliberately ~/.config/sandwalk and NOT ~/.sandwalk: older builds left a
// ~/.sandwalk owned by ROOT on machines that ran them, so MkdirAll succeeds
// (the directory exists) and the write then fails with EACCES. Using the XDG
// location sidesteps a collision the user cannot fix without sudo.
func credPath() string {
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "sandwalk", "credentials.json")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".config", "sandwalk", "credentials.json")
}

// Save writes 0600 under a 0700 directory. This is a bearer credential for an
// API that can export every secret in the fleet; it must not be readable by
// other local users.
func Save(c Creds) error {
	p := credPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fmt.Errorf("could not create %s: %w", filepath.Dir(p), err)
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		// Most likely cause is a directory owned by another user. Say so,
		// rather than surfacing a bare "permission denied".
		return fmt.Errorf("could not write %s: %w\n"+
			"  (check the directory is owned by you: ls -ld %s)", p, err, filepath.Dir(p))
	}
	return nil
}

func Load() (Creds, error) {
	var c Creds
	b, err := os.ReadFile(credPath())
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(b, &c)
}

// Login runs the loopback flow and stores the resulting token.
// Login performs the browser sign-in and stores the resulting API token.
//
// The browser receives a 60-second CODE, never the token. The token comes back
// in the body of a POST we make afterwards, so a full-privilege credential is
// never written into the URL bar or browser history. The verifier below stays in
// this process until the exchange, which is what makes a lifted code useless.
func Login(dashboardURL string) error {
	// Port 0 lets the OS pick a free one, so concurrent logins cannot collide
	// and we never squat on a fixed port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("could not open a local listener: %w", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	redirect := fmt.Sprintf("http://127.0.0.1:%d/cb", port)

	verifier, err := newVerifier()
	if err != nil {
		return err
	}
	challenge := challengeOf(verifier)

	codeCh := make(chan string, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "no code in callback", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body style="font-family:system-ui;padding:3rem;text-align:center">`+
			`<h2>Signed in to Sandwalk</h2><p>You can close this tab and return to your terminal.</p></body></html>`)
		select {
		case codeCh <- code:
		default:
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	// Pre-flight. The dashboard may only be reachable on a private network, so
	// off-network the browser silently never arrives and
	// the wait below burns three minutes before saying "timed out" — which does
	// not tell the operator the one thing they need to know. Fail in seconds
	// with the actual cause instead.
	if err := reachable(dashboardURL); err != nil {
		return fmt.Errorf("cannot reach %s: %w\n"+
			"  If the dashboard is on a private network, connect to it (for example over VPN) and try again.", dashboardURL, err)
	}

	authURL := fmt.Sprintf("%s/auth/cli?redirect_uri=%s&code_challenge=%s",
		dashboardURL, url.QueryEscape(redirect), url.QueryEscape(challenge))
	fmt.Println("Opening your browser to sign in...")
	fmt.Printf("  If it does not open, visit:\n  %s\n\n", authURL)
	openBrowser(authURL)

	select {
	case code := <-codeCh:
		tok, email, err := exchange(dashboardURL, code, verifier)
		if err != nil {
			return err
		}
		_, role := whoamiRemote(dashboardURL, tok)
		if err := Save(Creds{Token: tok, Email: email, Role: role, Obtained: time.Now().Unix()}); err != nil {
			return err
		}
		fmt.Printf("Signed in as %s (%s)\n", email, role)
		fmt.Printf("  Credentials: %s\n", credPath())
		return nil
	case <-time.After(3 * time.Minute):
		return fmt.Errorf("timed out waiting for the browser sign-in")
	}
}

// newVerifier returns 32 bytes of CSPRNG entropy, base64url encoded.
func newVerifier() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("could not generate a login verifier: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// challengeOf is the S256 transform from RFC 7636.
func challengeOf(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// exchange trades the browser-delivered code for the API token over POST.
func exchange(dashboardURL, code, verifier string) (token, email string, err error) {
	body, _ := json.Marshal(map[string]string{"code": code, "verifier": verifier})
	req, err := http.NewRequest("POST", dashboardURL+"/auth/cli/exchange", bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("could not exchange the login code: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		// Surface the server's message: it distinguishes "expired, log in again"
		// from "you are not an admin", which need different actions.
		var e struct {
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Detail != "" {
			return "", "", fmt.Errorf("login failed: %s", e.Detail)
		}
		return "", "", fmt.Errorf("login failed: %s", resp.Status)
	}
	var d struct {
		Token string `json:"token"`
		Email string `json:"email"`
	}
	if err := json.Unmarshal(raw, &d); err != nil || d.Token == "" {
		return "", "", fmt.Errorf("malformed exchange response")
	}
	return d.Token, d.Email, nil
}

func whoamiRemote(dashboardURL, token string) (string, string) {
	req, err := http.NewRequest("GET", dashboardURL+"/auth/whoami", nil)
	if err != nil {
		return "", "unknown"
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return "", "unknown"
	}
	defer resp.Body.Close()
	var d struct {
		Email string `json:"email"`
		Role  string `json:"role"`
	}
	if json.NewDecoder(resp.Body).Decode(&d) != nil {
		return "", "unknown"
	}
	return d.Email, d.Role
}

// Whoami prints the stored identity and how long the token has left.
func Whoami(dashboardURL string) error {
	c, err := Load()
	if err != nil {
		return fmt.Errorf("not signed in - run: sandwalk login")
	}
	req, _ := http.NewRequest("GET", dashboardURL+"/auth/whoami", nil)
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("token expired - run: sandwalk login")
	}
	var d struct {
		Email     string `json:"email"`
		Role      string `json:"role"`
		ExpiresIn int64  `json:"expires_in"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return err
	}
	fmt.Printf("%s (%s)\n  expires in %s\n", d.Email, d.Role, time.Duration(d.ExpiresIn)*time.Second)
	return nil
}

// Token prints the raw bearer token, for:
//
//	curl -H "Authorization: Bearer $(sandwalk token)" ...
func Token() error {
	c, err := Load()
	if err != nil {
		return fmt.Errorf("not signed in - run: sandwalk login")
	}
	fmt.Println(c.Token)
	return nil
}

// Logout removes the stored credentials. It cannot invalidate the token
// server-side: these are stateless signed tokens, so a copy taken before logout
// stays valid until it expires. Rotating SECRET_KEY is the only way to kill
// tokens early, and that signs out every browser session too.
func Logout() error {
	if err := os.Remove(credPath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	fmt.Println("Local credentials removed. The token remains valid until it expires.")
	return nil
}

func openBrowser(u string) {
	var cmd string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		cmd = "open"
	case "windows":
		cmd, args = "rundll32", []string{"url.dll,FileProtocolHandler"}
	default:
		cmd = "xdg-open"
	}
	_ = exec.Command(cmd, append(args, u)...).Start()
}

// reachable does a cheap unauthenticated GET against /health.
func reachable(dashboardURL string) error {
	req, err := http.NewRequest("GET", dashboardURL+"/health", nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 6 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("server returned HTTP %d", resp.StatusCode)
	}
	return nil
}
