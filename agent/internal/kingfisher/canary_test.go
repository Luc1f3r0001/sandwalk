package kingfisher

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
)

// Canary tokens are AWS keys planted to detect misuse: the first API call made
// with one raises an alert. Validating one is exactly that call, so a key from a
// listed canary account must never be validated.

// fakeAWSKeyID returns a syntactically real access key ID that decodes to acct
// (the account ID is encoded in the key ID; real IDs set the top bit).
func fakeAWSKeyID(t *testing.T, acct uint64) string {
	t.Helper()
	var tail [4]byte
	if _, err := rand.Read(tail[:]); err != nil {
		t.Fatal(err)
	}
	v := uint64(1)<<47 | acct<<7 | 5
	var raw [10]byte
	binary.BigEndian.PutUint64(raw[:8], v<<16)
	copy(raw[6:], tail[:])
	return "AKIA" + base32.StdEncoding.EncodeToString(raw[:])
}

func fakeAWSSecret() string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 40)
	rand.Read(b)
	for i := range b {
		b[i] = chars[int(b[i])%len(chars)]
	}
	return string(b)
}

func TestScanArgsPassSkipAWSAccounts(t *testing.T) {
	args := scanArgs([]string{"/tmp/x"}, Options{SkipAWSAccounts: []string{"111122223333", "052310077262"}})
	for _, acct := range []string{"111122223333", "052310077262"} {
		i := slices.Index(args, acct)
		if i < 1 || args[i-1] != "--skip-aws-account" {
			t.Fatalf("args %v: want --skip-aws-account %s", args, acct)
		}
	}
	if args[len(args)-1] != "/tmp/x" {
		t.Fatalf("targets must stay last, got %v", args)
	}
	if slices.Contains(scanArgs([]string{"/tmp/x"}, Options{}), "--skip-aws-account") {
		t.Fatal("no skip list must add no --skip-aws-account flag")
	}
}

// countingProxy stands in for the network: every connection Kingfisher tries
// to open (to validate a key) is counted and refused.
func countingProxy(t *testing.T) (*int64, string) {
	t.Helper()
	var n int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&n, 1)
		if hj, ok := w.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				c.Close()
				return
			}
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(srv.Close)
	return &n, srv.URL
}

// TestRealBinaryNeverValidatesSkippedAccount runs the installed, pinned
// Kingfisher with all traffic sent to a counting proxy, so no request can reach
// AWS. A key from a skipped account must cause zero connection attempts; a key
// from any other account must still be validated (at least one attempt).
func TestRealBinaryNeverValidatesSkippedAccount(t *testing.T) {
	if _, err := os.Stat(Bin); err != nil {
		t.Skip("kingfisher not installed at " + Bin)
	}
	if _, err := net.LookupHost("localhost"); err != nil {
		t.Skip("no loopback networking")
	}
	scan := func(acct uint64, skip []string) int64 {
		n, proxy := countingProxy(t)
		for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"} {
			t.Setenv(k, proxy)
		}
		t.Setenv("NO_PROXY", "")
		t.Setenv("no_proxy", "")
		f := filepath.Join(t.TempDir(), "creds.env")
		body := "AWS_ACCESS_KEY_ID=" + fakeAWSKeyID(t, acct) + "\nAWS_SECRET_ACCESS_KEY=" + fakeAWSSecret() + "\n"
		if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		fs, err := scanChunk([]string{f}, Options{Validate: true, Confidence: "low", MaxFileMB: 2, SkipAWSAccounts: skip})
		if err != nil {
			t.Fatalf("scan failed: %v", err)
		}
		if len(fs) == 0 {
			t.Fatal("kingfisher found no AWS key in the test file")
		}
		for _, x := range fs {
			if x.VerifiedActive != nil && *x.VerifiedActive {
				t.Fatalf("fake key reported active: %+v", x)
			}
		}
		return atomic.LoadInt64(n)
	}

	const canary = 111122223333
	if got := scan(canary, []string{"111122223333"}); got != 0 {
		t.Fatalf("listed canary account: %d connection attempt(s), want 0", got)
	}
	if got := scan(canary, nil); got == 0 {
		t.Fatal("unlisted account: no connection attempt — the proxy is not observing validation, so the test above proves nothing")
	}
}
