package sandbox

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/luke-moss-dev/semel/internal/clierr"
)

func TestAcquireSlotEnforcesConcurrencyLimit(t *testing.T) {
	lockDir := t.TempDir()

	s0, err := AcquireSlot(lockDir, 2)
	if err != nil {
		t.Fatalf("acquire slot 0: %v", err)
	}
	defer func() { _ = s0.Release() }()

	s1, err := AcquireSlot(lockDir, 2)
	if err != nil {
		t.Fatalf("acquire slot 1: %v", err)
	}
	defer func() { _ = s1.Release() }()

	if s0.Slot == s1.Slot {
		t.Fatalf("expected distinct slots, both got %d", s0.Slot)
	}

	_, err = AcquireSlot(lockDir, 2)
	if err == nil {
		t.Fatalf("expected 3rd concurrent acquire to fail")
	}
	ce, ok := clierr.As(err)
	if !ok || ce.Code != clierr.CodeSandboxConcurrencyLimit {
		t.Fatalf("expected %s, got %+v", clierr.CodeSandboxConcurrencyLimit, err)
	}

	if err := s0.Release(); err != nil {
		t.Fatalf("release slot 0: %v", err)
	}

	s2, err := AcquireSlot(lockDir, 2)
	if err != nil {
		t.Fatalf("expected acquire after release to succeed, got %v", err)
	}
	_ = s2.Release()
}

// Helper subprocess entrypoint for testing kernel flock release on SIGKILL.
func TestFlockHelperProcess(t *testing.T) {
	if os.Getenv("SEMEL_FLOCK_HELPER") != "1" {
		return
	}
	lockDir := os.Getenv("SEMEL_FLOCK_HELPER_DIR")
	slot, err := AcquireSlot(lockDir, 1)
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper acquire failed: %v\n", err)
		os.Exit(3)
	}
	fmt.Printf("LOCKED:%d\n", slot.Slot)
	// Sleep until SIGKILL arrives from the parent test process.
	time.Sleep(30 * time.Second)
	os.Exit(0)
}

func TestAcquireSlotReleasedImmediatelyOnSIGKILL(t *testing.T) {
	lockDir := t.TempDir()

	cmd := exec.Command(os.Args[0], "-test.run=^TestFlockHelperProcess$")
	cmd.Env = append(os.Environ(),
		"SEMEL_FLOCK_HELPER=1",
		"SEMEL_FLOCK_HELPER_DIR="+lockDir,
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}

	scanner := bufio.NewScanner(stdout)
	if !scanner.Scan() || !strings.HasPrefix(scanner.Text(), "LOCKED:") {
		_ = cmd.Process.Kill()
		t.Fatalf("helper failed to report acquired lock: %q (err=%v)", scanner.Text(), scanner.Err())
	}

	// Verify the single slot is currently held by the live helper process.
	if _, err := AcquireSlot(lockDir, 1); err == nil {
		_ = cmd.Process.Kill()
		t.Fatalf("expected slot 0 to be held by helper process")
	}

	// Send SIGKILL (uncatchable) and wait for process reaping.
	if err := cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("send SIGKILL: %v", err)
	}
	_ = cmd.Wait()

	// Kernel must release the flock immediately with zero manual cleanup.
	lock, err := AcquireSlot(lockDir, 1)
	if err != nil {
		t.Fatalf("expected immediate re-acquire after SIGKILL, got %v", err)
	}
	_ = lock.Release()
}
