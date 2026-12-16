package runlog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenPermissionsAndLogRunRecord(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested-logs")
	logPath := filepath.Join(dir, LogFileName)

	logger, err := Open(Options{Path: logPath})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = logger.Close() }()

	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat log dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("expected dir mode 0700, got %04o", perm)
	}

	fileInfo, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("stat log file: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected file mode 0600, got %04o", perm)
	}

	logger.LogRun(RunRecord{
		RequestID:      "req_019b0000000070008000000000000001",
		Runtime:        "apple-container",
		Platform:       "linux/arm64",
		RuntimeProbeMs: 12,
		SnapshotMs:     45,
		ContainerMs:    310,
		TreeSHA:        "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
		SnapshotBytes:  1024,
		SnapshotFiles:  4,
		ExitCode:       0,
	})

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 JSON line, got %d", len(lines))
	}
	var entry map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
		t.Fatalf("unmarshal log line: %v", err)
	}
	if entry["request_id"] != "req_019b0000000070008000000000000001" {
		t.Fatalf("unexpected request_id: %v", entry["request_id"])
	}
	if entry["runtime"] != "apple-container" {
		t.Fatalf("unexpected runtime: %v", entry["runtime"])
	}
	if entry["runtime_probe_ms"] != float64(12) || entry["snapshot_ms"] != float64(45) || entry["container_ms"] != float64(310) {
		t.Fatalf("unexpected timing fields: %v", entry)
	}
}

func TestLogRotationRetainsBoundedArchives(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, LogFileName)

	logger, err := Open(Options{
		Path:         logPath,
		MaxFileBytes: 256,
		MaxFiles:     3,
	})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = logger.Close() }()

	for i := range 10 {
		logger.LogRun(RunRecord{
			RequestID:     "req_rotation_check",
			Runtime:       "linux-docker",
			Platform:      "linux/amd64",
			TreeSHA:       "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
			SnapshotFiles: i,
		})
	}

	for _, name := range []string{logPath, logPath + ".1", logPath + ".2"} {
		info, err := os.Stat(name)
		if err != nil {
			t.Fatalf("expected rotated file %s to exist: %v", name, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on %s, got %04o", name, info.Mode().Perm())
		}
	}
	if _, err := os.Stat(logPath + ".3"); !os.IsNotExist(err) {
		t.Fatalf("expected .3 archive to be pruned when MaxFiles=3")
	}
}

func TestOpenInExistingSharedTempDirAndConcurrentWriters(t *testing.T) {
	// Opening inside an existing shared directory such as os.TempDir() must not fail with EPERM.
	name := filepath.Join(os.TempDir(), "semel-shared-dir-test.jsonl")
	t.Cleanup(func() {
		_ = os.Remove(name)
		_ = os.Remove(name + ".1")
		_ = os.Remove(name + ".2")
		_ = os.Remove(name + ".lock")
	})

	l1, err := Open(Options{Path: name, MaxFileBytes: 256, MaxFiles: 3})
	if err != nil {
		t.Fatalf("Open in os.TempDir failed: %v", err)
	}
	defer func() { _ = l1.Close() }()

	l2, err := Open(Options{Path: name, MaxFileBytes: 256, MaxFiles: 3})
	if err != nil {
		t.Fatalf("second Open failed: %v", err)
	}
	defer func() { _ = l2.Close() }()

	for i := range 6 {
		l1.LogRun(RunRecord{RequestID: "req_a", SnapshotFiles: i})
		l2.LogRun(RunRecord{RequestID: "req_b", SnapshotFiles: i})
	}

	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read active log: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("corrupted JSON line after concurrent rotation: %q (%v)", line, err)
		}
	}
}

func TestLogOnboardingWritesLocalTimingRecord(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, LogFileName)

	logger, err := Open(Options{Path: logPath})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = logger.Close() }()

	logger.LogOnboarding(OnboardingRecord{
		RequestID:           "req_019b1234-5678-7000-8000-000000000002",
		Action:              "identity_export",
		DeviceID:            "dev_019b1234-5678-7000-8000-000000000003",
		HardwareBackend:     "apple_secure_enclave",
		ProvisionDurationMs: 142,
	})
	logger.LogOnboarding(OnboardingRecord{
		RequestID:        "req_019b1234-5678-7000-8000-000000000004",
		Action:           "unlock",
		DeviceID:         "dev_019b1234-5678-7000-8000-000000000003",
		HardwareBackend:  "apple_secure_enclave",
		AuthMethod:       "touch_id",
		UnlockDurationMs: 830,
	})

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 onboarding lines, got %d", len(lines))
	}

	var first, second map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("unmarshal first line: %v", err)
	}
	if first["msg"] != "onboarding" || first["action"] != "identity_export" || first["provision_duration_ms"] != float64(142) {
		t.Fatalf("unexpected first onboarding record: %v", first)
	}
	if _, hasUnlock := first["unlock_duration_ms"]; hasUnlock {
		t.Fatalf("expected inapplicable unlock_duration_ms omitted on identity_export: %v", first)
	}
	if _, hasAuth := first["auth_method"]; hasAuth {
		t.Fatalf("expected empty auth_method omitted on identity_export: %v", first)
	}
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatalf("unmarshal second line: %v", err)
	}
	if second["action"] != "unlock" || second["auth_method"] != "touch_id" || second["unlock_duration_ms"] != float64(830) {
		t.Fatalf("unexpected second onboarding record: %v", second)
	}
	if _, hasProv := second["provision_duration_ms"]; hasProv {
		t.Fatalf("expected inapplicable provision_duration_ms omitted on unlock: %v", second)
	}
}
