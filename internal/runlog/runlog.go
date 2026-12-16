package runlog

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
)

const (
	// DefaultMaxFileBytes caps each log file at 10 MiB before rotation.
	DefaultMaxFileBytes int64 = 10 * 1024 * 1024
	// DefaultMaxFiles retains the active log file plus two rotated archives (3 files total).
	DefaultMaxFiles = 3
	// LogFileName is the canonical local structured JSON-lines log filename.
	LogFileName = "semel.jsonl"
)

// Options controls where and how local structured JSON logs are written.
type Options struct {
	Path         string
	MaxFileBytes int64
	MaxFiles     int
}

// RunRecord captures local per-run timing and execution diagnostics.
type RunRecord struct {
	RequestID      string
	DeviceID       string
	Runtime        string
	Platform       string
	RuntimeProbeMs int64
	SnapshotMs     int64
	ContainerMs    int64
	SignMs         int64
	SessionReused  bool
	TreeSHA        string
	SnapshotBytes  int64
	SnapshotFiles  int
	ExitCode       int
	ErrorCode      string
}

// OnboardingRecord captures local hardware provisioning and session unlock timings
// without emitting outbound network telemetry.
type OnboardingRecord struct {
	RequestID           string
	Action              string
	DeviceID            string
	HardwareBackend     string
	AuthMethod          string
	ProvisionDurationMs int64
	UnlockDurationMs    int64
	ErrorCode           string
}

// Logger writes structured slog JSON records strictly to a local rotating file.
type Logger struct {
	path   string
	writer *rotatingFileWriter
	slog   *slog.Logger
}

// DefaultLogPath resolves the OS-appropriate local structured log file path.
func DefaultLogPath() (string, error) {
	if override := os.Getenv("SEMEL_LOG_DIR"); override != "" {
		return filepath.Join(override, LogFileName), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home directory: %w", err)
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Logs", "dev.semel", LogFileName), nil
	}
	stateHome := os.Getenv("XDG_STATE_HOME")
	if stateHome == "" {
		stateHome = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(stateHome, "semel", "logs", LogFileName), nil
}

// Open initializes a local rotating JSON-lines logger with 0700 parent directories
// and 0600 file permissions.
func Open(opts Options) (*Logger, error) {
	path := opts.Path
	if path == "" {
		var err error
		path, err = DefaultLogPath()
		if err != nil {
			return nil, err
		}
	}
	maxBytes := opts.MaxFileBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFileBytes
	}
	maxFiles := opts.MaxFiles
	if maxFiles <= 0 {
		maxFiles = DefaultMaxFiles
	}

	dir := filepath.Dir(path)
	_, preStatErr := os.Stat(dir)
	dirExisted := preStatErr == nil
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create log directory %s: %w", dir, err)
	}
	if !dirExisted {
		if err := os.Chmod(dir, 0o700); err != nil && !errors.Is(err, os.ErrPermission) {
			return nil, fmt.Errorf("enforce permissions on %s: %w", dir, err)
		}
	}

	rw, err := newRotatingFileWriter(path, maxBytes, maxFiles)
	if err != nil {
		return nil, err
	}

	handler := slog.NewJSONHandler(rw, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})
	return &Logger{
		path:   path,
		writer: rw,
		slog:   slog.New(handler),
	}, nil
}

// Path returns the active JSON-lines log file path.
func (l *Logger) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// LogRun emits a single structured JSON record for a completed or aborted local run.
func (l *Logger) LogRun(rec RunRecord) {
	if l == nil || l.slog == nil {
		return
	}
	attrs := []any{
		slog.String("request_id", rec.RequestID),
		slog.String("runtime", rec.Runtime),
		slog.String("platform", rec.Platform),
		slog.Int64("runtime_probe_ms", rec.RuntimeProbeMs),
		slog.Int64("snapshot_ms", rec.SnapshotMs),
		slog.Int64("container_ms", rec.ContainerMs),
		slog.Int64("sign_ms", rec.SignMs),
		slog.Bool("session_reused", rec.SessionReused),
		slog.String("tree_sha", rec.TreeSHA),
		slog.Int64("snapshot_bytes", rec.SnapshotBytes),
		slog.Int("snapshot_files", rec.SnapshotFiles),
		slog.Int("exit_code", rec.ExitCode),
	}
	if rec.DeviceID != "" {
		attrs = append(attrs, slog.String("device_id", rec.DeviceID))
	}
	if rec.ErrorCode != "" {
		attrs = append(attrs, slog.String("error_code", rec.ErrorCode))
	}
	l.slog.Info("local_run", attrs...)
}

// LogOnboarding emits a single structured JSON record for local identity provisioning
// or hardware session unlock timing, omitting inapplicable durations and empty optional fields.
func (l *Logger) LogOnboarding(rec OnboardingRecord) {
	if l == nil || l.slog == nil {
		return
	}
	attrs := []any{
		slog.String("request_id", rec.RequestID),
		slog.String("action", rec.Action),
	}
	if rec.DeviceID != "" {
		attrs = append(attrs, slog.String("device_id", rec.DeviceID))
	}
	if rec.HardwareBackend != "" {
		attrs = append(attrs, slog.String("hardware_backend", rec.HardwareBackend))
	}
	if rec.AuthMethod != "" {
		attrs = append(attrs, slog.String("auth_method", rec.AuthMethod))
	}
	if rec.ProvisionDurationMs > 0 || (rec.Action == "identity_export" && rec.ErrorCode == "") {
		attrs = append(attrs, slog.Int64("provision_duration_ms", rec.ProvisionDurationMs))
	}
	if rec.UnlockDurationMs > 0 || (rec.Action == "unlock" && rec.ErrorCode == "") {
		attrs = append(attrs, slog.Int64("unlock_duration_ms", rec.UnlockDurationMs))
	}
	if rec.DeviceID != "" {
		attrs = append(attrs, slog.String("device_id", rec.DeviceID))
	}
	if rec.ErrorCode != "" {
		attrs = append(attrs, slog.String("error_code", rec.ErrorCode))
	}
	l.slog.Info("onboarding", attrs...)
}

// Close flushes and closes the underlying log file handle.
func (l *Logger) Close() error {
	if l == nil || l.writer == nil {
		return nil
	}
	return l.writer.Close()
}

type rotatingFileWriter struct {
	mu       sync.Mutex
	path     string
	lockPath string
	maxBytes int64
	maxFiles int
	file     *os.File
	size     int64
}

func newRotatingFileWriter(path string, maxBytes int64, maxFiles int) (*rotatingFileWriter, error) {
	f, size, err := openLogFile(path)
	if err != nil {
		return nil, err
	}
	return &rotatingFileWriter{
		path:     path,
		lockPath: path + ".lock",
		maxBytes: maxBytes,
		maxFiles: maxFiles,
		file:     f,
		size:     size,
	}, nil
}

func openLogFile(path string) (*os.File, int64, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, 0, fmt.Errorf("open log file %s: %w", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("chmod log file %s: %w", path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("stat log file %s: %w", path, err)
	}
	return f, info.Size(), nil
}

func flockRetry(fd int, how int) error {
	for {
		err := syscall.Flock(fd, how)
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

func (w *rotatingFileWriter) acquireFileLock() (*os.File, error) {
	lf, err := os.OpenFile(w.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open log lock file %s: %w", w.lockPath, err)
	}
	_ = lf.Chmod(0o600)
	if err := flockRetry(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		_ = lf.Close()
		return nil, fmt.Errorf("flock log lock file %s: %w", w.lockPath, err)
	}
	return lf, nil
}

func (w *rotatingFileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	lf, err := w.acquireFileLock()
	if err != nil {
		return 0, err
	}
	defer func() {
		_ = flockRetry(int(lf.Fd()), syscall.LOCK_UN)
		_ = lf.Close()
	}()

	// Re-stat the active path under lock so we detect rotation performed by another process.
	if err := w.syncOpenFileLocked(); err != nil {
		return 0, err
	}

	if w.size > 0 && w.size+int64(len(p)) > w.maxBytes {
		if err := w.rotateLocked(); err != nil {
			return 0, err
		}
	}

	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingFileWriter) syncOpenFileLocked() error {
	pathInfo, statErr := os.Stat(w.path)
	if w.file != nil && statErr == nil {
		fdInfo, fdErr := w.file.Stat()
		if fdErr == nil && os.SameFile(fdInfo, pathInfo) {
			w.size = pathInfo.Size()
			return nil
		}
		_ = w.file.Close()
		w.file = nil
	} else if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}

	f, size, err := openLogFile(w.path)
	if err != nil {
		return err
	}
	w.file = f
	w.size = size
	return nil
}

func (w *rotatingFileWriter) rotateLocked() error {
	if w.file != nil {
		if err := w.file.Close(); err != nil {
			return err
		}
		w.file = nil
	}

	// Keep active file plus (maxFiles - 1) numbered backups: .1, .2, ...
	maxBackups := w.maxFiles - 1
	if maxBackups <= 0 {
		_ = os.Remove(w.path)
	} else {
		oldest := fmt.Sprintf("%s.%d", w.path, maxBackups)
		_ = os.Remove(oldest)
		for i := maxBackups - 1; i >= 1; i-- {
			src := fmt.Sprintf("%s.%d", w.path, i)
			dst := fmt.Sprintf("%s.%d", w.path, i+1)
			if _, err := os.Stat(src); err == nil {
				_ = os.Rename(src, dst)
			}
		}
		if _, err := os.Stat(w.path); err == nil {
			if err := os.Rename(w.path, fmt.Sprintf("%s.1", w.path)); err != nil {
				return err
			}
		}
	}

	f, size, err := openLogFile(w.path)
	if err != nil {
		return err
	}
	w.file = f
	w.size = size
	return nil
}

func (w *rotatingFileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}
