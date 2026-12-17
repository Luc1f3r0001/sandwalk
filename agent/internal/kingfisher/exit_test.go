package kingfisher

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// TestHelperExit is not a real test: it is the child process for
// TestExitError, exiting with the code named in KF_EXIT.
func TestHelperExit(t *testing.T) {
	c := os.Getenv("KF_EXIT")
	if c == "" {
		return
	}
	os.Stderr.WriteString("boom from kingfisher\n")
	n, _ := strconv.Atoi(c)
	os.Exit(n)
}

func runExit(t *testing.T, code int) error {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperExit$")
	cmd.Env = append(os.Environ(), "KF_EXIT="+strconv.Itoa(code))
	buf := &tailBuffer{max: 2048}
	cmd.Stderr = buf
	return exitError(cmd.Run(), buf.String())
}

func TestExitError(t *testing.T) {
	for _, code := range []int{0, 200, 205} {
		if err := runExit(t, code); err != nil {
			t.Errorf("exit %d treated as failure: %v", code, err)
		}
	}
	for _, code := range []int{1, 2, 137, 255} {
		err := runExit(t, code)
		if err == nil {
			t.Errorf("exit %d treated as success", code)
			continue
		}
		if !strings.Contains(err.Error(), "boom from kingfisher") {
			t.Errorf("exit %d: stderr missing from error: %v", code, err)
		}
	}
}

func TestTailBufferKeepsTail(t *testing.T) {
	b := &tailBuffer{max: 4}
	b.Write([]byte("abcdef"))
	b.Write([]byte("gh"))
	if b.String() != "efgh" {
		t.Fatalf("tail = %q", b.String())
	}
}
