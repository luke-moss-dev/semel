package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"

	"github.com/luke-moss-dev/semel/internal/clierr"
)

// SlotLock holds an exclusive non-blocking flock(2) on a workstation concurrency slot.
// The operating system kernel automatically releases the lock if the holding process exits or receives SIGKILL.
type SlotLock struct {
	Slot int
	Path string

	mu   sync.Mutex
	file *os.File
}

// DefaultLockDir resolves the OS-appropriate user state directory for concurrency slot locks.
func DefaultLockDir() (string, error) {
	if override := os.Getenv("SEMEL_LOCK_DIR"); override != "" {
		return override, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home directory: %w", err)
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Application Support", "dev.semel", "locks"), nil
	}
	stateHome := os.Getenv("XDG_STATE_HOME")
	if stateHome == "" {
		stateHome = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(stateHome, "semel", "locks"), nil
}

// AcquireSlot attempts a non-blocking exclusive flock(2) across slots 0..maxConcurrent-1.
// If every slot is held, it returns a structured concurrency-limit error without blocking.
func AcquireSlot(lockDir string, maxConcurrent int) (*SlotLock, error) {
	if maxConcurrent <= 0 {
		maxConcurrent = DefaultMaxConcurrentRuns
	}
	if lockDir == "" {
		var err error
		lockDir, err = DefaultLockDir()
		if err != nil {
			return nil, clierr.New(
				clierr.CodeSandboxExecFailed,
				"unable to determine concurrency lock directory",
				"Verify HOME or XDG_STATE_HOME is set and writable.",
			).WithCause(err)
		}
	}

	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		return nil, clierr.New(
			clierr.CodeSandboxExecFailed,
			fmt.Sprintf("unable to create lock directory %s", lockDir),
			"Ensure the local Semel state directory is writable by the current user.",
		).WithCause(err)
	}
	_ = os.Chmod(lockDir, 0o700)

	for slot := range maxConcurrent {
		path := filepath.Join(lockDir, fmt.Sprintf("slot-%d.lock", slot))
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, clierr.New(
				clierr.CodeSandboxExecFailed,
				fmt.Sprintf("unable to open concurrency lock file %s", path),
				"Verify permissions on the local Semel locks directory.",
			).WithCause(err)
		}
		_ = f.Chmod(0o600)

		err = flockRetry(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return &SlotLock{
				Slot: slot,
				Path: path,
				file: f,
			}, nil
		}
		_ = f.Close()

		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			continue
		}
		return nil, clierr.New(
			clierr.CodeSandboxExecFailed,
			fmt.Sprintf("flock failed on %s", path),
			"Retry the command or inspect local filesystem lock support.",
		).WithCause(err)
	}

	return nil, clierr.New(
		clierr.CodeSandboxConcurrencyLimit,
		fmt.Sprintf("workstation concurrency limit reached (%d active runs)", maxConcurrent),
		fmt.Sprintf("Wait for an active Semel container run to finish, or raise SEMEL_MAX_CONCURRENT_RUNS above %d.", maxConcurrent),
	)
}

// Release unlocks and closes the underlying flock file descriptor. Safe to call multiple times.
func (l *SlotLock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	unlockErr := flockRetry(int(l.file.Fd()), syscall.LOCK_UN)
	closeErr := l.file.Close()
	l.file = nil
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}

func flockRetry(fd int, how int) error {
	for {
		err := syscall.Flock(fd, how)
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}
