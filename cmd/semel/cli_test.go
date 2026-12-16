package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luke-moss-dev/semel/internal/clierr"
	"github.com/luke-moss-dev/semel/internal/cliui"
	"github.com/luke-moss-dev/semel/pkg/notaryipc"
	"github.com/luke-moss-dev/semel/pkg/sandbox"
)

type stubProbe struct {
	goos    string
	goarch  string
	macVer  string
	rosetta bool
	bins    map[string]string
}

func (s stubProbe) GOOS() string                        { return s.goos }
func (s stubProbe) GOARCH() string                      { return s.goarch }
func (s stubProbe) MacOSProductVersion() (string, error) { return s.macVer, nil }
func (s stubProbe) RosettaInstalled() bool              { return s.rosetta }
func (s stubProbe) LookPath(bin string) (string, error) {
	if _, ok := s.bins[bin]; ok {
		return "/usr/bin/" + bin, nil
	}
	return "", errors.New("missing")
}
func (s stubProbe) BinaryOutput(_ context.Context, bin string, _ ...string) (string, error) {
	if v, ok := s.bins[bin]; ok {
		return v, nil
	}
	return "", errors.New("missing")
}

type stubSnapshotter struct {
	digest   sandbox.SnapshotDigest
	err      error
	lastOpts *sandbox.SnapshotOptions
}

func (s stubSnapshotter) Capture(_ context.Context, _ string, opts sandbox.SnapshotOptions) (*sandbox.SnapshotStream, error) {
	if s.lastOpts != nil {
		*s.lastOpts = opts
	}
	if s.err != nil {
		return nil, s.err
	}
	pr, pw := io.Pipe()
	stream, finish := sandbox.NewSnapshotStream(pr)
	go func() {
		_, _ = pw.Write([]byte("mock-tar"))
		finish(s.digest, nil)
		_ = pw.Close()
	}()
	return stream, nil
}

type stubRuntime struct {
	kind     sandbox.RuntimeKind
	health   sandbox.RuntimeHealth
	execRes  *sandbox.ExecResult
	execErr  error
	lastSpec sandbox.ExecSpec
	called   bool
}

func (r *stubRuntime) Name() sandbox.RuntimeKind { return r.kind }
func (r *stubRuntime) Probe(_ context.Context) (sandbox.RuntimeHealth, error) {
	return r.health, nil
}
func (r *stubRuntime) EnsureNetwork(_ context.Context, _ sandbox.NetworkConfig) (string, error) {
	return "", nil
}
func (r *stubRuntime) RunSnapshot(_ context.Context, snap *sandbox.SnapshotStream, spec sandbox.ExecSpec) (*sandbox.ExecResult, error) {
	r.called = true
	r.lastSpec = spec
	if snap != nil && snap.TarStream != nil {
		_, _ = io.Copy(io.Discard, snap.TarStream)
		_ = snap.TarStream.Close()
		_, _ = snap.Result()
	}
	if r.execErr != nil {
		return nil, r.execErr
	}
	if spec.Stdout != nil {
		_, _ = io.WriteString(spec.Stdout, "container-output\n")
	}
	return r.execRes, nil
}

func boolRef(v bool) *bool { return &v }

func newActiveNotaryStub() *fakeNotaryClient {
	deviceID := "dev_019b1234-5678-7000-8000-000000000010"
	return &fakeNotaryClient{
		statusFn: func(_ context.Context) (*notaryipc.GetStatusResult, error) {
			return &notaryipc.GetStatusResult{
				Platform:        "darwin",
				HardwareBackend: notaryipc.BackendAppleSecureEnclave,
				DeviceID:        deviceID,
				KeyProvisioned:  true,
				SessionState:    notaryipc.SessionStateActive,
				AuthMethod:      notaryipc.AuthMethodTouchID,
			}, nil
		},
		signFn: func(_ context.Context, _ notaryipc.SignProofBundleParams) (*notaryipc.SignProofBundleResult, error) {
			return &notaryipc.SignProofBundleResult{SigningDurationMs: 11, SessionReused: true}, nil
		},
	}
}

func TestCLIRunSuccessFailureAndLocalTimingLog(t *testing.T) {
	pinnedImg := "ghcr.io/acme/ci@sha256:" + strings.Repeat("a", 64)
	specHash := "sha256:" + strings.Repeat("b", 64)
	treeSHA := strings.Repeat("c", 40)

	t.Run("exit_0_logs_local_timings", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		logPath := filepath.Join(t.TempDir(), "semel.jsonl")
		lockDir := t.TempDir()

		rt := &stubRuntime{
			kind: sandbox.RuntimeAppleContainer,
			health: sandbox.RuntimeHealth{
				Driver:          sandbox.RuntimeAppleContainer,
				Running:         true,
				Version:         "1.7.1",
				ProbeDurationMs: 7,
			},
			execRes: &sandbox.ExecResult{
				ExitCode:            0,
				TreeSHA:             treeSHA,
				HashAlgorithm:       sandbox.HashAlgorithmGitSHA1,
				SnapshotBytes:       512,
				SnapshotFiles:       3,
				SnapshotDurationMs:  19,
				ContainerDurationMs: 120,
				PlatformExecuted:    "linux/arm64",
				RuntimeDriver:       sandbox.RuntimeAppleContainer,
			},
		}

		deps := Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			ForceTTYStdout: boolRef(false),
			ForceTTYStderr: boolRef(false),
			Getenv:         func(string) string { return "" },
			Probe: stubProbe{
				goos:    "darwin",
				goarch:  "arm64",
				macVer:  "27.2.1",
				rosetta: true,
				bins:    map[string]string{"container": "1.7.1"},
			},
			Snapshotter: stubSnapshotter{digest: sandbox.SnapshotDigest{TreeSHA: treeSHA, HashAlgorithm: sandbox.HashAlgorithmGitSHA1}},
			NewRuntime:  func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return rt, nil },
			Notary:      newActiveNotaryStub(),
			LockDir:     lockDir,
			LogPath:     logPath,
		}

		code := Execute(context.Background(), []string{
			"run", "--image", pinnedImg, "--spec-hash", specHash, "--", "go", "test", "./...",
		}, deps)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		if stdout.String() != "container-output\n" {
			t.Fatalf("expected clean container stdout, got %q", stdout.String())
		}

		rawLog, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("read local log: %v", err)
		}
		var rec map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(rawLog), &rec); err != nil {
			t.Fatalf("unmarshal log JSON: %v", err)
		}
		if rec["runtime"] != "apple-container" || rec["runtime_probe_ms"] != float64(7) ||
			rec["snapshot_ms"] != float64(19) || rec["container_ms"] != float64(120) {
			t.Fatalf("missing timing fields in semel.jsonl: %v", rec)
		}
		if !strings.HasPrefix(rec["request_id"].(string), "req_") {
			t.Fatalf("expected req_ prefix in log request_id: %v", rec["request_id"])
		}
	})

	t.Run("container_nonzero_exits_1_and_rosetta_132_emits_avx2_hint", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		rt := &stubRuntime{
			kind: sandbox.RuntimeAppleContainer,
			health: sandbox.RuntimeHealth{
				Driver:           sandbox.RuntimeAppleContainer,
				Running:          true,
				RosettaAvailable: true,
			},
			execRes: &sandbox.ExecResult{
				ExitCode:         132,
				TreeSHA:          treeSHA,
				HashAlgorithm:    sandbox.HashAlgorithmGitSHA1,
				PlatformExecuted: "linux/amd64",
				RuntimeDriver:    sandbox.RuntimeAppleContainer,
			},
		}

		deps := Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			ForceTTYStdout: boolRef(false),
			ForceTTYStderr: boolRef(false),
			Getenv:         func(string) string { return "" },
			Probe: stubProbe{
				goos:    "darwin",
				goarch:  "arm64",
				macVer:  "27.2.1",
				rosetta: true,
				bins:    map[string]string{"container": "1.7.1"},
			},
			Snapshotter: stubSnapshotter{},
			NewRuntime:  func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return rt, nil },
			Notary:      newActiveNotaryStub(),
			LockDir:     t.TempDir(),
			LogPath:     filepath.Join(t.TempDir(), "semel.jsonl"),
		}

		code := Execute(context.Background(), []string{
			"run", "--image", pinnedImg, "--spec-hash", specHash, "--platform", "linux/amd64", "--", "./avx2-bin",
		}, deps)
		if code != 1 {
			t.Fatalf("expected exit 1 on container failure, got %d", code)
		}
		if !strings.Contains(stderr.String(), "AVX2") {
			t.Fatalf("expected Rosetta AVX2 hint on stderr for exit 132, got %q", stderr.String())
		}
	})
}

func TestCLIPolicyAndRuntimeErrorsExit2WithJSONEnvelope(t *testing.T) {
	pinnedImg := "ghcr.io/acme/ci@sha256:" + strings.Repeat("a", 64)
	specHash := "sha256:" + strings.Repeat("b", 64)

	cases := []struct {
		name             string
		args             []string
		env              map[string]string
		running          bool
		wantCode         string
		wantFallback     bool
		expectNotCalled  bool
	}{
		{
			name:            "unpinned_image",
			args:            []string{"run", "--image", "alpine:latest", "--spec-hash", specHash, "--", "true"},
			running:         true,
			wantCode:        clierr.CodeSandboxImageUnpinned,
			wantFallback:    true,
			expectNotCalled: true,
		},
		{
			name:            "forbidden_docker_sock_mount",
			args:            []string{"run", "--image", pinnedImg, "--spec-hash", specHash, "--mount", "/var/run/docker.sock:/var/run/docker.sock", "--", "true"},
			running:         true,
			wantCode:        clierr.CodeSandboxDockerSockForbidden,
			wantFallback:    false,
			expectNotCalled: true,
		},
		{
			name:            "stopped_daemon",
			args:            []string{"run", "--image", pinnedImg, "--spec-hash", specHash, "--", "true"},
			running:         false,
			wantCode:        clierr.CodeRuntimeDaemonStopped,
			wantFallback:    true,
			expectNotCalled: true,
		},
		{
			name:            "unlock_out_of_range_ttl_high",
			args:            []string{"unlock", "--ttl", "9h"},
			running:         true,
			wantCode:        clierr.CodeNotaryInvalidTTL,
			wantFallback:    false,
			expectNotCalled: true,
		},
		{
			name:            "unlock_out_of_range_ttl_low",
			args:            []string{"unlock", "--ttl", "59m"},
			running:         true,
			wantCode:        clierr.CodeNotaryInvalidTTL,
			wantFallback:    false,
			expectNotCalled: true,
		},
		{
			name:            "unlock_unreachable_notary",
			args:            []string{"unlock", "--ttl", "4h"},
			running:         true,
			wantCode:        clierr.CodeNotaryUnreachable,
			wantFallback:    true,
			expectNotCalled: true,
		},
		{
			name:            "lock_unreachable_notary",
			args:            []string{"lock"},
			running:         true,
			wantCode:        clierr.CodeNotaryUnreachable,
			wantFallback:    true,
			expectNotCalled: true,
		},
		{
			name:            "identity_export_unreachable_notary",
			args:            []string{"identity", "export", "--format", "json"},
			running:         true,
			wantCode:        clierr.CodeNotaryUnreachable,
			wantFallback:    true,
			expectNotCalled: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			rt := &stubRuntime{
				kind: sandbox.RuntimeAppleContainer,
				health: sandbox.RuntimeHealth{
					Driver:    sandbox.RuntimeAppleContainer,
					Running:   tc.running,
					StartHint: sandbox.StartHintFor(sandbox.RuntimeAppleContainer),
				},
			}
			deps := Deps{
				Stdout:         &stdout,
				Stderr:         &stderr,
				ForceTTYStdout: boolRef(false),
				ForceTTYStderr: boolRef(false),
				Getenv:         func(k string) string { return tc.env[k] },
				Probe: stubProbe{
					goos:    "darwin",
					goarch:  "arm64",
					macVer:  "27.2.1",
					rosetta: true,
					bins:    map[string]string{"container": "1.7.1"},
				},
				Snapshotter: stubSnapshotter{},
				NewRuntime:  func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return rt, nil },
				LockDir:     t.TempDir(),
				LogPath:     filepath.Join(t.TempDir(), "semel.jsonl"),
			}

			code := Execute(context.Background(), tc.args, deps)
			if code != 2 {
				t.Fatalf("expected exit 2, got %d (stderr=%s)", code, stderr.String())
			}
			if tc.expectNotCalled && rt.called {
				t.Fatalf("expected container runtime not to be invoked")
			}
			var env clierr.Envelope
			if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &env); err != nil {
				t.Fatalf("expected JSON error envelope on stderr, got %q: %v", stderr.String(), err)
			}
			if env.Code != tc.wantCode || env.FallbackAllowed != tc.wantFallback || !strings.HasPrefix(env.RequestID, "req_") {
				t.Fatalf("unexpected envelope: %+v", env)
			}
		})
	}
}

func TestCLIEnvOverridesAndStatusJSON(t *testing.T) {
	pinnedImg := "ghcr.io/acme/ci@sha256:" + strings.Repeat("d", 64)
	specHash := "sha256:" + strings.Repeat("e", 64)

	var stdout, stderr bytes.Buffer
	rt := &stubRuntime{
		kind: sandbox.RuntimeColima,
		health: sandbox.RuntimeHealth{
			Driver:  sandbox.RuntimeColima,
			Running: true,
			Version: "27.1.0",
		},
		execRes: &sandbox.ExecResult{
			ExitCode:         0,
			TreeSHA:          strings.Repeat("f", 40),
			HashAlgorithm:    sandbox.HashAlgorithmGitSHA1,
			PlatformExecuted: "linux/arm64",
			RuntimeDriver:    sandbox.RuntimeColima,
		},
	}

	var capturedOpts sandbox.SnapshotOptions
	envMap := map[string]string{
		"SEMEL_CONTAINER_SUBNET":   "10.89.0.0/24",
		"SEMEL_RUN_TIMEOUT":        "45s",
		"SEMEL_SNAPSHOT_MAX_BYTES": "65536",
	}

	deps := Deps{
		Stdout:         &stdout,
		Stderr:         &stderr,
		ForceTTYStdout: boolRef(false),
		ForceTTYStderr: boolRef(false),
		Getenv:         func(k string) string { return envMap[k] },
		Probe: stubProbe{
			goos:   "darwin",
			goarch: "arm64",
			macVer: "15.4.1", // triggers Colima fallback notice
			bins:   map[string]string{"colima": "0.10.3", "docker": "27.1.0"},
		},
		Snapshotter: stubSnapshotter{lastOpts: &capturedOpts},
		NewRuntime:  func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return rt, nil },
		Notary:      newActiveNotaryStub(),
		LockDir:     t.TempDir(),
		LogPath:     filepath.Join(t.TempDir(), "semel.jsonl"),
	}

	// 1. In --json mode, stdout receives structured RunSummary JSON (carrying fallback_notice),
	// while stderr receives container output without plain-text notice clutter.
	code := Execute(context.Background(), []string{
		"--json", "run", "--image", pinnedImg, "--spec-hash", specHash, "--", "true",
	}, deps)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
	}
	var summary map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &summary); err != nil {
		t.Fatalf("expected valid RunSummary JSON on stdout, got %q: %v", stdout.String(), err)
	}
	if summary["status"] != "passed" || !strings.Contains(summary["fallback_notice"].(string), "falling back to colima") {
		t.Fatalf("unexpected RunSummary JSON: %v", summary)
	}
	if strings.Contains(stderr.String(), "falling back to colima") {
		t.Fatalf("expected plain fallback notice suppressed on stderr in --json mode, got %q", stderr.String())
	}
	if capturedOpts.MaxBytes != 65536 {
		t.Fatalf("expected SEMEL_SNAPSHOT_MAX_BYTES=65536 forwarded, got %d", capturedOpts.MaxBytes)
	}
	if rt.lastSpec.Network.SubnetCIDR != "10.89.0.0/24" || rt.lastSpec.Timeout != 45*time.Second {
		t.Fatalf("expected subnet and timeout overrides applied, got %+v", rt.lastSpec)
	}

	// 2. In non-JSON mode, Colima fallback emits one-line stderr notice after pre-run checks succeed.
	stdout.Reset()
	stderr.Reset()
	code = Execute(context.Background(), []string{
		"run", "--image", pinnedImg, "--spec-hash", specHash, "--", "true",
	}, deps)
	if code != 0 {
		t.Fatalf("expected non-JSON exit 0, got %d (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "falling back to colima") {
		t.Fatalf("expected colima fallback notice on stderr in non-JSON mode, got %q", stderr.String())
	}

	// 3. On pre-run exit-2 (stopped Colima daemon), stderr must remain strict single-line JSON
	// without any preceding plain fallback notice.
	stdout.Reset()
	stderr.Reset()
	rt.health.Running = false
	rt.health.StartHint = sandbox.StartHintFor(sandbox.RuntimeColima)
	code = Execute(context.Background(), []string{
		"run", "--image", pinnedImg, "--spec-hash", specHash, "--", "true",
	}, deps)
	if code != 2 {
		t.Fatalf("expected exit 2 when colima daemon stopped, got %d", code)
	}
	rawErr := strings.TrimSuffix(stderr.String(), "\n")
	if strings.Contains(rawErr, "\n") {
		t.Fatalf("expected strict single-line JSON on stderr (no fallback notice prefix), got %q", stderr.String())
	}
	var env clierr.Envelope
	if err := json.Unmarshal([]byte(rawErr), &env); err != nil {
		t.Fatalf("expected valid JSON error envelope, got %q: %v", stderr.String(), err)
	}
	if env.Code != clierr.CodeRuntimeDaemonStopped {
		t.Fatalf("expected %s, got %+v", clierr.CodeRuntimeDaemonStopped, env)
	}
	rt.health.Running = true

	// 4. Verify `semel status --json` works cleanly.
	stdout.Reset()
	stderr.Reset()
	code = Execute(context.Background(), []string{"--json", "status"}, deps)
	if code != 0 {
		t.Fatalf("expected status exit 0, got %d (stderr=%s)", code, stderr.String())
	}
	var st map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &st); err != nil {
		t.Fatalf("invalid status JSON: %v (%s)", err, stdout.String())
	}
	if st["runtime"] != "colima" || st["runtime_running"] != true {
		t.Fatalf("unexpected status JSON: %v", st)
	}
}

func TestCLIConcurrencySlotContentionDurationOverflowAndNoArgs(t *testing.T) {
	pinnedImg := "ghcr.io/acme/ci@sha256:" + strings.Repeat("a", 64)
	specHash := "sha256:" + strings.Repeat("b", 64)
	lockDir := t.TempDir()

	// Hold the single slot externally to verify SEMEL_MAX_CONCURRENT_RUNS=1 rejects cleanly.
	held, err := sandbox.AcquireSlot(lockDir, 1)
	if err != nil {
		t.Fatalf("acquire slot: %v", err)
	}

	rt := &stubRuntime{
		kind:    sandbox.RuntimeAppleContainer,
		health:  sandbox.RuntimeHealth{Driver: sandbox.RuntimeAppleContainer, Running: true},
		execRes: &sandbox.ExecResult{ExitCode: 0, TreeSHA: strings.Repeat("1", 40), HashAlgorithm: sandbox.HashAlgorithmGitSHA1, RuntimeDriver: sandbox.RuntimeAppleContainer},
	}

	var stdout, stderr bytes.Buffer
	envMap := map[string]string{"SEMEL_MAX_CONCURRENT_RUNS": "1"}
	deps := Deps{
		Stdout:         &stdout,
		Stderr:         &stderr,
		ForceTTYStdout: boolRef(false),
		ForceTTYStderr: boolRef(false),
		Getenv:         func(k string) string { return envMap[k] },
		Probe:          stubProbe{goos: "darwin", goarch: "arm64", macVer: "27.2.1", bins: map[string]string{"container": "1.7.1"}},
		Snapshotter:    stubSnapshotter{},
		NewRuntime:     func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return rt, nil },
		Notary:         newActiveNotaryStub(),
		LockDir:        lockDir,
		LogPath:        filepath.Join(t.TempDir(), "semel.jsonl"),
	}

	code := Execute(context.Background(), []string{
		"run", "--image", pinnedImg, "--spec-hash", specHash, "--", "true",
	}, deps)
	if code != 2 {
		t.Fatalf("expected exit 2 under concurrency contention, got %d", code)
	}
	var env clierr.Envelope
	if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &env); err != nil || env.Code != clierr.CodeSandboxConcurrencyLimit {
		t.Fatalf("expected %s JSON envelope, got %q (err=%v)", clierr.CodeSandboxConcurrencyLimit, stderr.String(), err)
	}

	// Releasing the slot allows the next run to succeed.
	if err := held.Release(); err != nil {
		t.Fatalf("release slot: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	code = Execute(context.Background(), []string{
		"run", "--image", pinnedImg, "--spec-hash", specHash, "--", "true",
	}, deps)
	if code != 0 {
		t.Fatalf("expected exit 0 after slot release, got %d (stderr=%s)", code, stderr.String())
	}

	// Overflowing integer seconds in SEMEL_RUN_TIMEOUT must exit 2.
	stdout.Reset()
	stderr.Reset()
	envMap["SEMEL_RUN_TIMEOUT"] = "999999999999999"
	code = Execute(context.Background(), []string{
		"run", "--image", pinnedImg, "--spec-hash", specHash, "--", "true",
	}, deps)
	if code != 2 {
		t.Fatalf("expected exit 2 on overflowing SEMEL_RUN_TIMEOUT, got %d", code)
	}
	delete(envMap, "SEMEL_RUN_TIMEOUT")

	// Extra positional arguments rejected on unlock, lock, status, identity export (cobra.NoArgs).
	for _, args := range [][]string{
		{"unlock", "extra"},
		{"lock", "extra"},
		{"status", "extra"},
		{"identity", "export", "extra"},
	} {
		stdout.Reset()
		stderr.Reset()
		if c := Execute(context.Background(), args, deps); c != 2 {
			t.Fatalf("expected exit 2 for unexpected positional arg in %v, got %d", args, c)
		}
	}
}

// fakeNotaryClient simulates macOS Secure Enclave notary state transitions deterministically.
type fakeNotaryClient struct {
	statusFn func(ctx context.Context) (*notaryipc.GetStatusResult, error)
	exportFn func(ctx context.Context, p notaryipc.ExportIdentityParams) (*notaryipc.ExportIdentityResult, error)
	unlockFn func(ctx context.Context, p notaryipc.UnlockSessionParams) (*notaryipc.UnlockSessionResult, error)
	lockFn   func(ctx context.Context) (*notaryipc.LockSessionResult, error)
	signFn   func(ctx context.Context, p notaryipc.SignProofBundleParams) (*notaryipc.SignProofBundleResult, error)

	unlockCalls int
	signCalls   int
	lastTTL     int
}

func (f *fakeNotaryClient) GetStatus(ctx context.Context) (*notaryipc.GetStatusResult, error) {
	return f.statusFn(ctx)
}

func (f *fakeNotaryClient) ExportIdentity(ctx context.Context, p notaryipc.ExportIdentityParams) (*notaryipc.ExportIdentityResult, error) {
	return f.exportFn(ctx, p)
}

func (f *fakeNotaryClient) UnlockSession(ctx context.Context, p notaryipc.UnlockSessionParams) (*notaryipc.UnlockSessionResult, error) {
	f.unlockCalls++
	f.lastTTL = p.TTLSeconds
	return f.unlockFn(ctx, p)
}

func (f *fakeNotaryClient) LockSession(ctx context.Context) (*notaryipc.LockSessionResult, error) {
	return f.lockFn(ctx)
}

func (f *fakeNotaryClient) SignProofBundle(ctx context.Context, p notaryipc.SignProofBundleParams) (*notaryipc.SignProofBundleResult, error) {
	f.signCalls++
	return f.signFn(ctx, p)
}

func (f *fakeNotaryClient) SignHardwareQuote(_ context.Context, _ notaryipc.SignHardwareQuoteParams) (*notaryipc.SignHardwareQuoteResult, error) {
	return nil, errors.New("unused in CLI test")
}

func TestCLINotaryCommandsOnboardingLogsAndUnreachableStatus(t *testing.T) {
	deviceID := "dev_019b1234-5678-7000-8000-000000000010"
	sessionID := "ses_019b1234-5678-7000-8000-000000000020"
	rootFP := "sha256:" + strings.Repeat("a", 64)
	state := notaryipc.SessionStateLocked
	authMethod := notaryipc.AuthMethodNone
	activeSes := ""

	fake := &fakeNotaryClient{
		statusFn: func(_ context.Context) (*notaryipc.GetStatusResult, error) {
			return &notaryipc.GetStatusResult{
				Platform:         "darwin",
				HardwareBackend:  notaryipc.BackendAppleSecureEnclave,
				DeviceID:         deviceID,
				KeyProvisioned:   true,
				SessionState:     state,
				SessionID:        activeSes,
				SessionExpiresAt: "2026-12-16T16:00:00Z",
				AuthMethod:       authMethod,
				Simulated:        false,
			}, nil
		},
		exportFn: func(_ context.Context, _ notaryipc.ExportIdentityParams) (*notaryipc.ExportIdentityResult, error) {
			return &notaryipc.ExportIdentityResult{
				DeviceID:             deviceID,
				HardwareBackend:      notaryipc.BackendAppleSecureEnclave,
				KeyAlgorithm:         notaryipc.KeyAlgorithmES256,
				RootPublicKeyPEM:     "-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n",
				KeyFingerprintSHA256: rootFP,
				ProvisionedAt:        "2026-12-16T12:00:00Z",
				ProvisionDurationMs:  95,
			}, nil
		},
		unlockFn: func(_ context.Context, p notaryipc.UnlockSessionParams) (*notaryipc.UnlockSessionResult, error) {
			state = notaryipc.SessionStateActive
			authMethod = notaryipc.AuthMethodLoginPassword
			activeSes = sessionID
			return &notaryipc.UnlockSessionResult{
				SessionState:     notaryipc.SessionStateActive,
				SessionID:        sessionID,
				DeviceID:         deviceID,
				IssuedAt:         "2026-12-16T12:00:00Z",
				ExpiresAt:        "2026-12-16T16:00:00Z",
				AuthMethod:       notaryipc.AuthMethodLoginPassword,
				UnlockDurationMs: 410,
			}, nil
		},
		lockFn: func(_ context.Context) (*notaryipc.LockSessionResult, error) {
			revoked := activeSes
			state = notaryipc.SessionStateLocked
			authMethod = notaryipc.AuthMethodNone
			activeSes = ""
			return &notaryipc.LockSessionResult{
				Locked:           true,
				RevokedSessionID: revoked,
			}, nil
		},
	}

	rt := &stubRuntime{
		kind:   sandbox.RuntimeAppleContainer,
		health: sandbox.RuntimeHealth{Driver: sandbox.RuntimeAppleContainer, Running: true, Version: "1.7.1"},
	}
	logPath := filepath.Join(t.TempDir(), "semel.jsonl")
	var stdout, stderr bytes.Buffer
	deps := Deps{
		Stdout:         &stdout,
		Stderr:         &stderr,
		ForceTTYStdout: boolRef(false),
		ForceTTYStderr: boolRef(false),
		Getenv:         func(string) string { return "" },
		Probe:          stubProbe{goos: "darwin", goarch: "arm64", macVer: "27.2.1", bins: map[string]string{"container": "1.7.1"}},
		Snapshotter:    stubSnapshotter{},
		NewRuntime:     func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return rt, nil },
		Notary:         fake,
		LockDir:        t.TempDir(),
		LogPath:        logPath,
	}

	// 1. identity export logs provision_duration_ms and outputs device_id + fingerprint.
	if code := Execute(context.Background(), []string{"identity", "export", "--format", "json"}, deps); code != 0 {
		t.Fatalf("identity export failed (code=%d stderr=%s)", code, stderr.String())
	}
	var exported map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &exported); err != nil {
		t.Fatalf("unmarshal identity export JSON: %v", err)
	}
	if exported["device_id"] != deviceID || exported["key_fingerprint_sha256"] != rootFP {
		t.Fatalf("unexpected identity export payload: %v", exported)
	}

	// 2. unlock defaults to 4h (14400s), logs unlock_duration_ms, and reports login_password.
	stdout.Reset()
	stderr.Reset()
	if code := Execute(context.Background(), []string{"--json", "unlock"}, deps); code != 0 {
		t.Fatalf("unlock failed (code=%d stderr=%s)", code, stderr.String())
	}
	if fake.lastTTL != 14400 {
		t.Fatalf("expected default 14400s TTL, got %d", fake.lastTTL)
	}
	var unlocked map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &unlocked); err != nil {
		t.Fatalf("unmarshal unlock JSON: %v", err)
	}
	if unlocked["session_state"] != "active" || unlocked["auth_method"] != "login_password" {
		t.Fatalf("unexpected unlock payload: %v", unlocked)
	}

	// 3. status shows active session.
	stdout.Reset()
	stderr.Reset()
	if code := Execute(context.Background(), []string{"--json", "status"}, deps); code != 0 {
		t.Fatalf("status failed (code=%d stderr=%s)", code, stderr.String())
	}
	var stActive map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &stActive); err != nil {
		t.Fatalf("unmarshal status JSON: %v", err)
	}
	if stActive["notary_state"] != "active" || stActive["session_id"] != sessionID {
		t.Fatalf("unexpected active status JSON: %v", stActive)
	}

	// 4. lock revokes session and status transitions to locked.
	stdout.Reset()
	stderr.Reset()
	if code := Execute(context.Background(), []string{"--json", "lock"}, deps); code != 0 {
		t.Fatalf("lock failed (code=%d stderr=%s)", code, stderr.String())
	}
	var lockRes map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &lockRes); err != nil {
		t.Fatalf("unmarshal lock JSON: %v", err)
	}
	if lockRes["locked"] != true || lockRes["revoked_session_id"] != sessionID {
		t.Fatalf("unexpected lock JSON: %v", lockRes)
	}

	// Verify local semel.jsonl has 0600 permissions and recorded both provision_duration_ms and unlock_duration_ms.
	logInfo, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("stat onboarding log: %v", err)
	}
	if perm := logInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 permissions on onboarding semel.jsonl, got %04o", perm)
	}
	rawLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read onboarding log: %v", err)
	}
	logLines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
	if len(logLines) != 2 {
		t.Fatalf("expected 2 onboarding log entries, got %d (%s)", len(logLines), string(rawLog))
	}
	if !strings.Contains(logLines[0], `"provision_duration_ms":95`) || !strings.Contains(logLines[1], `"unlock_duration_ms":410`) {
		t.Fatalf("missing onboarding durations in semel.jsonl:\n%s", string(rawLog))
	}

	// 5. Unreachable notary during `semel status` still exits 0 displaying both runtime and notary_error_code.
	stdout.Reset()
	stderr.Reset()
	deps.Notary = notaryipc.NewUnreachableClient("LaunchAgent not approved", "Approve SemelNotary in System Settings.")
	if code := Execute(context.Background(), []string{"--json", "status"}, deps); code != 0 {
		t.Fatalf("expected status exit 0 even when notary unreachable, got %d (stderr=%s)", code, stderr.String())
	}
	var stUnreachable map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &stUnreachable); err != nil {
		t.Fatalf("unmarshal unreachable status JSON: %v", err)
	}
	if stUnreachable["runtime_running"] != true || stUnreachable["notary_state"] != "unreachable" ||
		stUnreachable["notary_error_code"] != clierr.CodeNotaryUnreachable {
		t.Fatalf("unexpected unreachable status JSON: %v", stUnreachable)
	}

	// 6. Non-unreachable notary error during `semel status` reports notary_state="error".
	stdout.Reset()
	stderr.Reset()
	deps.Notary = &fakeNotaryClient{
		statusFn: func(_ context.Context) (*notaryipc.GetStatusResult, error) {
			return nil, &notaryipc.RPCError{
				Code:            notaryipc.CodeUnauthorizedCaller,
				Message:         "caller rejected",
				FallbackAllowed: true,
			}
		},
	}
	if code := Execute(context.Background(), []string{"--json", "status"}, deps); code != 0 {
		t.Fatalf("expected status exit 0 on unauthorized notary error, got %d", code)
	}
	var stErr map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &stErr); err != nil {
		t.Fatalf("unmarshal error status JSON: %v", err)
	}
	if stErr["notary_state"] != "error" || stErr["notary_error_code"] != clierr.CodeNotaryUnauthorizedCaller {
		t.Fatalf("expected notary_state=error for non-unreachable fault, got %v", stErr)
	}
}

func TestCLIRunMacOSPreRunUnlockAndMidRunExpiryRecovery(t *testing.T) {
	pinnedImg := "ghcr.io/acme/ci@sha256:" + strings.Repeat("a", 64)
	specHash := "sha256:" + strings.Repeat("b", 64)
	treeSHA := strings.Repeat("c", 40)
	deviceID := "dev_019b1234-5678-7000-8000-000000000010"

	makeRuntime := func(exitCode int) *stubRuntime {
		return &stubRuntime{
			kind:   sandbox.RuntimeAppleContainer,
			health: sandbox.RuntimeHealth{Driver: sandbox.RuntimeAppleContainer, Running: true, ProbeDurationMs: 5},
			execRes: &sandbox.ExecResult{
				ExitCode:            exitCode,
				TreeSHA:             treeSHA,
				HashAlgorithm:       sandbox.HashAlgorithmGitSHA1,
				SnapshotBytes:       256,
				SnapshotFiles:       2,
				StartedAt:           time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC),
				FinishedAt:          time.Date(2026, 12, 16, 12, 0, 10, 0, time.UTC),
				SnapshotDurationMs:  10,
				ContainerDurationMs: 100,
				PlatformExecuted:    "linux/arm64",
				RuntimeDriver:       sandbox.RuntimeAppleContainer,
			},
		}
	}

	t.Run("pre_run_locked_prompts_once_then_signs", func(t *testing.T) {
		rt := makeRuntime(0)
		fake := &fakeNotaryClient{
			statusFn: func(_ context.Context) (*notaryipc.GetStatusResult, error) {
				return &notaryipc.GetStatusResult{DeviceID: deviceID, SessionState: notaryipc.SessionStateLocked, KeyProvisioned: true}, nil
			},
			unlockFn: func(_ context.Context, _ notaryipc.UnlockSessionParams) (*notaryipc.UnlockSessionResult, error) {
				return &notaryipc.UnlockSessionResult{DeviceID: deviceID, SessionState: notaryipc.SessionStateActive, AuthMethod: notaryipc.AuthMethodTouchID, UnlockDurationMs: 220}, nil
			},
			signFn: func(_ context.Context, _ notaryipc.SignProofBundleParams) (*notaryipc.SignProofBundleResult, error) {
				return &notaryipc.SignProofBundleResult{SigningDurationMs: 18, SessionReused: false}, nil
			},
		}

		var stdout, stderr bytes.Buffer
		logPath := filepath.Join(t.TempDir(), "semel.jsonl")
		deps := Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			ForceTTYStdout: boolRef(false),
			ForceTTYStderr: boolRef(false),
			Getenv:         func(string) string { return "" },
			Probe:          stubProbe{goos: "darwin", goarch: "arm64", macVer: "27.2.1", bins: map[string]string{"container": "1.7.1"}},
			Snapshotter:    stubSnapshotter{},
			NewRuntime:     func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return rt, nil },
			Notary:         fake,
			LockDir:        t.TempDir(),
			LogPath:        logPath,
		}

		code := Execute(context.Background(), []string{"run", "--image", pinnedImg, "--spec-hash", specHash, "--", "true"}, deps)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		if fake.unlockCalls != 1 || fake.signCalls != 1 || !rt.called {
			t.Fatalf("expected 1 pre-run unlock, 1 container run, 1 sign; got unlock=%d sign=%d called=%v", fake.unlockCalls, fake.signCalls, rt.called)
		}
		rawLog, _ := os.ReadFile(logPath)
		if !strings.Contains(string(rawLog), `"sign_ms":18`) {
			t.Fatalf("expected sign_ms=18 in run log, got %s", string(rawLog))
		}
	})

	t.Run("pre_run_headless_ssh_aborts_before_container_start", func(t *testing.T) {
		rt := makeRuntime(0)
		fake := &fakeNotaryClient{
			statusFn: func(_ context.Context) (*notaryipc.GetStatusResult, error) {
				return &notaryipc.GetStatusResult{DeviceID: deviceID, SessionState: notaryipc.SessionStateLocked}, nil
			},
			unlockFn: func(_ context.Context, _ notaryipc.UnlockSessionParams) (*notaryipc.UnlockSessionResult, error) {
				return nil, &notaryipc.RPCError{
					Code:            notaryipc.CodeAuthUnavailable,
					Message:         "interactive macOS desktop session unavailable over SSH",
					FallbackAllowed: true,
				}
			},
		}

		var stdout, stderr bytes.Buffer
		deps := Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			ForceTTYStdout: boolRef(false),
			ForceTTYStderr: boolRef(false),
			Getenv:         func(string) string { return "" },
			Probe:          stubProbe{goos: "darwin", goarch: "arm64", macVer: "27.2.1", bins: map[string]string{"container": "1.7.1"}},
			Snapshotter:    stubSnapshotter{},
			NewRuntime:     func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return rt, nil },
			Notary:         fake,
			LockDir:        t.TempDir(),
			LogPath:        filepath.Join(t.TempDir(), "semel.jsonl"),
		}

		code := Execute(context.Background(), []string{"run", "--image", pinnedImg, "--spec-hash", specHash, "--", "true"}, deps)
		if code != 2 {
			t.Fatalf("expected exit 2, got %d", code)
		}
		if rt.called {
			t.Fatalf("expected container NOT to start when pre-run unlock fails")
		}
		var env clierr.Envelope
		if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &env); err != nil || env.Code != clierr.CodeNotaryAuthUnavailable {
			t.Fatalf("expected %s envelope, got %q (err=%v)", clierr.CodeNotaryAuthUnavailable, stderr.String(), err)
		}
	})

	t.Run("mid_run_expiry_reauth_succeeds_and_retries_sign", func(t *testing.T) {
		rt := makeRuntime(0)
		signAttempt := 0
		var capturedParams notaryipc.SignProofBundleParams
		var capturedReqID string
		fake := &fakeNotaryClient{
			statusFn: func(ctx context.Context) (*notaryipc.GetStatusResult, error) {
				capturedReqID = notaryipc.RequestIDFromContext(ctx)
				return &notaryipc.GetStatusResult{DeviceID: deviceID, SessionState: notaryipc.SessionStateActive, KeyProvisioned: true}, nil
			},
			unlockFn: func(_ context.Context, _ notaryipc.UnlockSessionParams) (*notaryipc.UnlockSessionResult, error) {
				return &notaryipc.UnlockSessionResult{DeviceID: deviceID, SessionState: notaryipc.SessionStateActive, AuthMethod: notaryipc.AuthMethodTouchID, UnlockDurationMs: 150}, nil
			},
			signFn: func(_ context.Context, p notaryipc.SignProofBundleParams) (*notaryipc.SignProofBundleResult, error) {
				capturedParams = p
				signAttempt++
				if signAttempt == 1 {
					return nil, &notaryipc.RPCError{Code: notaryipc.CodeSessionLocked, Message: "session expired mid-run", FallbackAllowed: true}
				}
				return &notaryipc.SignProofBundleResult{SigningDurationMs: 12, SessionReused: true}, nil
			},
		}

		var stdout, stderr bytes.Buffer
		logPath := filepath.Join(t.TempDir(), "semel.jsonl")
		deps := Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			ForceTTYStdout: boolRef(false),
			ForceTTYStderr: boolRef(false),
			Getenv:         func(string) string { return "" },
			Probe:          stubProbe{goos: "darwin", goarch: "arm64", macVer: "27.2.1", bins: map[string]string{"container": "1.7.1"}},
			Snapshotter:    stubSnapshotter{},
			NewRuntime:     func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return rt, nil },
			Notary:         fake,
			UnlockTimeout:  5 * time.Second,
			LockDir:        t.TempDir(),
			LogPath:        logPath,
		}

		code := Execute(context.Background(), []string{"run", "--image", pinnedImg, "--spec-hash", specHash, "--harness", "codex-cli", "--", "true"}, deps)
		if code != 0 {
			t.Fatalf("expected exit 0 after mid-run reauth, got %d (stderr=%s)", code, stderr.String())
		}
		if fake.unlockCalls != 1 || fake.signCalls != 2 {
			t.Fatalf("expected 1 mid-run unlock and 2 sign attempts, got unlock=%d sign=%d", fake.unlockCalls, fake.signCalls)
		}
		if !notaryipc.IsValidRequestID(capturedReqID) {
			t.Fatalf("expected CLI request_id propagated into notary context, got %q", capturedReqID)
		}
		in := capturedParams.StatementInput
		if in.TreeSHA != treeSHA || in.CISpecHash != specHash || in.ContainerDigest != pinnedImg || in.AgentHarnessID != "codex-cli" || in.SecretTier != "Tier-1A" || in.ExitCode != 0 {
			t.Fatalf("unexpected StatementInput passed to SignProofBundle: %+v", in)
		}
		// Mid-run reauth must record session_reused=false in local run log.
		rawLog, _ := os.ReadFile(logPath)
		if !strings.Contains(string(rawLog), `"session_reused":false`) {
			t.Fatalf("expected session_reused=false after mid-run reauth, got:\n%s", string(rawLog))
		}
	})

	t.Run("mid_run_expiry_timeout_preserves_output_and_emits_strict_json_stderr", func(t *testing.T) {
		rt := makeRuntime(0)
		fake := &fakeNotaryClient{
			statusFn: func(_ context.Context) (*notaryipc.GetStatusResult, error) {
				return &notaryipc.GetStatusResult{DeviceID: deviceID, SessionState: notaryipc.SessionStateActive, KeyProvisioned: true}, nil
			},
			unlockFn: func(ctx context.Context, _ notaryipc.UnlockSessionParams) (*notaryipc.UnlockSessionResult, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			},
			signFn: func(_ context.Context, _ notaryipc.SignProofBundleParams) (*notaryipc.SignProofBundleResult, error) {
				return nil, &notaryipc.RPCError{Code: notaryipc.CodeSessionLocked, Message: "session expired mid-run", FallbackAllowed: true}
			},
		}

		var stdout, stderr bytes.Buffer
		deps := Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			ForceTTYStdout: boolRef(false),
			ForceTTYStderr: boolRef(false),
			Getenv:         func(string) string { return "" },
			Probe:          stubProbe{goos: "darwin", goarch: "arm64", macVer: "27.2.1", bins: map[string]string{"container": "1.7.1"}},
			Snapshotter:    stubSnapshotter{},
			NewRuntime:     func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return rt, nil },
			Notary:         fake,
			UnlockTimeout:  40 * time.Millisecond,
			LockDir:        t.TempDir(),
			LogPath:        filepath.Join(t.TempDir(), "semel.jsonl"),
		}

		code := Execute(context.Background(), []string{"run", "--image", pinnedImg, "--spec-hash", specHash, "--", "true"}, deps)
		if code != 2 {
			t.Fatalf("expected exit 2 on mid-run reauth timeout, got %d", code)
		}
		if stdout.String() != "container-output\n" {
			t.Fatalf("expected container output preserved on stdout, got %q", stdout.String())
		}
		// Non-TTY stderr must be strict single-line JSON (no plain-text notice prefix).
		rawErr := strings.TrimSuffix(stderr.String(), "\n")
		if strings.Contains(rawErr, "\n") {
			t.Fatalf("expected single-line JSON error envelope on non-TTY stderr, got %q", stderr.String())
		}
		var env clierr.Envelope
		if err := json.Unmarshal([]byte(rawErr), &env); err != nil || env.Code != clierr.CodeNotaryAuthCancelled {
			t.Fatalf("expected valid %s JSON envelope on stderr, got %q (err=%v)", clierr.CodeNotaryAuthCancelled, stderr.String(), err)
		}
	})

	t.Run("macos_unreachable_notary_and_oversized_harness_rejected_before_container", func(t *testing.T) {
		rt := makeRuntime(0)
		var stdout, stderr bytes.Buffer
		deps := Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			ForceTTYStdout: boolRef(false),
			ForceTTYStderr: boolRef(false),
			Getenv:         func(string) string { return "" },
			Probe:          stubProbe{goos: "darwin", goarch: "arm64", macVer: "27.2.1", bins: map[string]string{"container": "1.7.1"}},
			Snapshotter:    stubSnapshotter{},
			NewRuntime:     func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return rt, nil },
			Notary:         notaryipc.NewUnreachableClient("notary stopped", "start notary"),
			LockDir:        t.TempDir(),
			LogPath:        filepath.Join(t.TempDir(), "semel.jsonl"),
		}

		if code := Execute(context.Background(), []string{"run", "--image", pinnedImg, "--spec-hash", specHash, "--", "true"}, deps); code != 2 {
			t.Fatalf("expected exit 2 when macOS notary unreachable, got %d", code)
		}
		if rt.called {
			t.Fatalf("expected container not invoked when macOS notary unreachable")
		}
		var env clierr.Envelope
		if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &env); err != nil || env.Code != clierr.CodeNotaryUnreachable {
			t.Fatalf("expected %s envelope, got %q (err=%v)", clierr.CodeNotaryUnreachable, stderr.String(), err)
		}

		// Oversized --harness (> 64 chars) rejected before runtime/notary.
		stdout.Reset()
		stderr.Reset()
		deps.Notary = newActiveNotaryStub()
		longHarness := strings.Repeat("x", 65)
		if code := Execute(context.Background(), []string{"run", "--image", pinnedImg, "--spec-hash", specHash, "--harness", longHarness, "--", "true"}, deps); code != 2 {
			t.Fatalf("expected exit 2 for >64-char harness, got %d", code)
		}
		if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &env); err != nil || env.Code != clierr.CodeSandboxInvalidSpec {
			t.Fatalf("expected %s for oversized harness, got %q (err=%v)", clierr.CodeSandboxInvalidSpec, stderr.String(), err)
		}
	})

	t.Run("container_failure_never_calls_sign_and_linux_unreachable_fails_closed", func(t *testing.T) {
		rtFail := makeRuntime(1)
		fake := &fakeNotaryClient{
			statusFn: func(_ context.Context) (*notaryipc.GetStatusResult, error) {
				return &notaryipc.GetStatusResult{DeviceID: deviceID, SessionState: notaryipc.SessionStateActive, KeyProvisioned: true}, nil
			},
			signFn: func(_ context.Context, _ notaryipc.SignProofBundleParams) (*notaryipc.SignProofBundleResult, error) {
				return nil, errors.New("should never be called on exit 1")
			},
		}

		var stdout, stderr bytes.Buffer
		deps := Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			ForceTTYStdout: boolRef(false),
			ForceTTYStderr: boolRef(false),
			Getenv:         func(string) string { return "" },
			Probe:          stubProbe{goos: "darwin", goarch: "arm64", macVer: "27.2.1", bins: map[string]string{"container": "1.7.1"}},
			Snapshotter:    stubSnapshotter{},
			NewRuntime:     func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return rtFail, nil },
			Notary:         fake,
			LockDir:        t.TempDir(),
			LogPath:        filepath.Join(t.TempDir(), "semel.jsonl"),
		}

		if code := Execute(context.Background(), []string{"run", "--image", pinnedImg, "--spec-hash", specHash, "--", "false"}, deps); code != 1 {
			t.Fatalf("expected exit 1 on container failure, got %d", code)
		}
		if fake.signCalls != 0 {
			t.Fatalf("expected SignProofBundle never called on exit 1, got %d", fake.signCalls)
		}

		// Linux run with unreachable notary fails closed (exit 2) before starting the container.
		rtLinux := &stubRuntime{
			kind:    sandbox.RuntimeLinuxDocker,
			health:  sandbox.RuntimeHealth{Driver: sandbox.RuntimeLinuxDocker, Running: true},
			execRes: &sandbox.ExecResult{ExitCode: 0, TreeSHA: treeSHA, HashAlgorithm: sandbox.HashAlgorithmGitSHA1, PlatformExecuted: "linux/amd64", RuntimeDriver: sandbox.RuntimeLinuxDocker},
		}
		stdout.Reset()
		stderr.Reset()
		deps.Probe = stubProbe{goos: "linux", goarch: "amd64", bins: map[string]string{"docker": "27.0"}}
		deps.NewRuntime = func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return rtLinux, nil }
		deps.Notary = notaryipc.NewUnixClient(filepath.Join(t.TempDir(), "missing-notary.sock"))
		if code := Execute(context.Background(), []string{"run", "--image", pinnedImg, "--spec-hash", specHash, "--", "true"}, deps); code != 2 {
			t.Fatalf("expected Linux run with unreachable notary to exit 2, got %d (stderr=%s)", code, stderr.String())
		}
		if rtLinux.called {
			t.Fatalf("expected container not invoked when Linux notary is unreachable")
		}
		var env clierr.Envelope
		if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &env); err != nil || env.Code != clierr.CodeNotaryUnreachable {
			t.Fatalf("expected %s envelope, got %q (err=%v)", clierr.CodeNotaryUnreachable, stderr.String(), err)
		}
		if !strings.Contains(env.Remediation, "semel-notary.service") {
			t.Fatalf("expected Linux systemd remediation, got %q", env.Remediation)
		}
	})
}

func TestLinuxNotaryCommandsAndRunHooks(t *testing.T) {
	pinnedImg := "ghcr.io/acme/go-ci@sha256:" + strings.Repeat("c", 64)
	specHash := "sha256:" + strings.Repeat("d", 64)
	treeSHA := "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
	deviceID := "dev_019b1234-5678-7000-8000-000000000099"

	linuxProbe := stubProbe{goos: "linux", goarch: "amd64", bins: map[string]string{"docker": "27.0"}}
	makeLinuxRuntime := func(exitCode int) *stubRuntime {
		return &stubRuntime{
			kind:   sandbox.RuntimeLinuxDocker,
			health: sandbox.RuntimeHealth{Driver: sandbox.RuntimeLinuxDocker, Running: true, Version: "27.0"},
			execRes: &sandbox.ExecResult{
				ExitCode:            exitCode,
				TreeSHA:             treeSHA,
				HashAlgorithm:       sandbox.HashAlgorithmGitSHA1,
				SnapshotBytes:       2048,
				SnapshotFiles:       4,
				SnapshotDurationMs:  8,
				ContainerDurationMs: 25,
				PlatformExecuted:    "linux/amd64",
				RuntimeDriver:       sandbox.RuntimeLinuxDocker,
			},
		}
	}

	t.Run("identity_export_unlock_lock_and_onboarding_log", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), "semel.jsonl")
		fake := &fakeNotaryClient{
			exportFn: func(_ context.Context, p notaryipc.ExportIdentityParams) (*notaryipc.ExportIdentityResult, error) {
				return &notaryipc.ExportIdentityResult{
					DeviceID:             deviceID,
					HardwareBackend:      notaryipc.BackendLinuxTPM2,
					KeyAlgorithm:         notaryipc.KeyAlgorithmES256,
					RootPublicKeyPEM:     "-----BEGIN PUBLIC KEY-----\nSKKEY\n-----END PUBLIC KEY-----\n",
					KeyFingerprintSHA256: "sha256:" + strings.Repeat("a", 64),
					ProvisionedAt:        "2026-12-16T12:00:00Z",
					TPMAttestationKeyPEM: "-----BEGIN PUBLIC KEY-----\nAKKEY\n-----END PUBLIC KEY-----\n",
					TPMSKCertifyInfoB64:  "AQID",
					TPMSKCertifySigB64:   "BAUG",
					TPMEKCertPEM:         "-----BEGIN CERTIFICATE-----\nEKCERT\n-----END CERTIFICATE-----\n",
					ProvisionDurationMs:  91,
				}, nil
			},
			unlockFn: func(_ context.Context, _ notaryipc.UnlockSessionParams) (*notaryipc.UnlockSessionResult, error) {
				return &notaryipc.UnlockSessionResult{
					SessionState:     notaryipc.SessionStateHardwareReady,
					DeviceID:         deviceID,
					AuthMethod:       notaryipc.AuthMethodTPMHardware,
					UnlockDurationMs: 14,
				}, nil
			},
			lockFn: func(_ context.Context) (*notaryipc.LockSessionResult, error) {
				return &notaryipc.LockSessionResult{Locked: true, RevokedSessionID: ""}, nil
			},
		}

		var stdout, stderr bytes.Buffer
		deps := Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			ForceTTYStdout: boolRef(false),
			ForceTTYStderr: boolRef(false),
			Getenv:         func(string) string { return "" },
			Probe:          linuxProbe,
			Snapshotter:    stubSnapshotter{},
			NewRuntime:     func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return makeLinuxRuntime(0), nil },
			Notary:         fake,
			LockDir:        t.TempDir(),
			LogPath:        logPath,
		}

		// identity export --format json forwards Linux TPM fields and logs provision_duration_ms.
		if code := Execute(context.Background(), []string{"identity", "export", "--format", "json"}, deps); code != 0 {
			t.Fatalf("identity export failed: code=%d stderr=%s", code, stderr.String())
		}
		var exported map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &exported); err != nil {
			t.Fatalf("unmarshal identity export: %v", err)
		}
		if exported["hardware_backend"] != notaryipc.BackendLinuxTPM2 ||
			exported["tpm_attestation_key_pem"] == nil ||
			exported["tpm_sk_certify_info_b64"] != "AQID" ||
			exported["tpm_ek_cert_pem"] == nil {
			t.Fatalf("missing Linux TPM fields in identity export: %v", exported)
		}

		// unlock returns hardware_ready + tpm_hardware and logs unlock_duration_ms.
		stdout.Reset()
		stderr.Reset()
		if code := Execute(context.Background(), []string{"--json", "unlock"}, deps); code != 0 {
			t.Fatalf("unlock failed: code=%d stderr=%s", code, stderr.String())
		}
		var unlocked map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &unlocked); err != nil {
			t.Fatalf("unmarshal unlock: %v", err)
		}
		if unlocked["session_state"] != notaryipc.SessionStateHardwareReady || unlocked["auth_method"] != notaryipc.AuthMethodTPMHardware {
			t.Fatalf("unexpected Linux unlock output: %v", unlocked)
		}

		// lock is an idempotent no-op returning exit 0.
		stdout.Reset()
		stderr.Reset()
		if code := Execute(context.Background(), []string{"--json", "lock"}, deps); code != 0 {
			t.Fatalf("lock failed: code=%d stderr=%s", code, stderr.String())
		}

		// Verify local onboarding log exists with mode 0600 and records provision_duration_ms,
		// unlock_duration_ms, and hardware_backend on unlock.
		logInfo, err := os.Lstat(logPath)
		if err != nil || logInfo.Mode().Perm() != 0o600 {
			t.Fatalf("expected semel.jsonl mode 0600, got info=%v err=%v", logInfo, err)
		}
		logRaw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("read onboarding log: %v", err)
		}
		logStr := string(logRaw)
		if !strings.Contains(logStr, `"provision_duration_ms":91`) ||
			!strings.Contains(logStr, `"unlock_duration_ms":14`) ||
			!strings.Contains(logStr, `"hardware_backend":"linux_tpm2"`) {
			t.Fatalf("expected onboarding durations and hardware_backend in semel.jsonl, got:\n%s", logStr)
		}
	})

	t.Run("identity_export_clear_tpm_then_force_reprovision", func(t *testing.T) {
		var sawForce bool
		fake := &fakeNotaryClient{
			exportFn: func(_ context.Context, p notaryipc.ExportIdentityParams) (*notaryipc.ExportIdentityResult, error) {
				if !p.ForceReprovision {
					return nil, &notaryipc.RPCError{
						Code:            notaryipc.CodeTPMCleared,
						Message:         "TPM key handle invalidated by Clear-TPM",
						FallbackAllowed: true,
					}
				}
				sawForce = true
				return &notaryipc.ExportIdentityResult{
					DeviceID:             deviceID,
					HardwareBackend:      notaryipc.BackendLinuxTPM2,
					KeyAlgorithm:         notaryipc.KeyAlgorithmES256,
					RootPublicKeyPEM:     "-----BEGIN PUBLIC KEY-----\nNEWSK\n-----END PUBLIC KEY-----\n",
					KeyFingerprintSHA256: "sha256:" + strings.Repeat("f", 64),
					ProvisionedAt:        "2026-12-16T12:10:00Z",
					ProvisionDurationMs:  55,
				}, nil
			},
		}

		var stdout, stderr bytes.Buffer
		deps := Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			ForceTTYStdout: boolRef(false),
			ForceTTYStderr: boolRef(false),
			Getenv:         func(string) string { return "" },
			Probe:          linuxProbe,
			Snapshotter:    stubSnapshotter{},
			NewRuntime:     func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return makeLinuxRuntime(0), nil },
			Notary:         fake,
			LockDir:        t.TempDir(),
			LogPath:        filepath.Join(t.TempDir(), "semel.jsonl"),
		}

		// Plain identity export exits 2 with SEMEL_NOTARY_TPM_CLEARED and --force-reprovision hint.
		if code := Execute(context.Background(), []string{"identity", "export"}, deps); code != 2 {
			t.Fatalf("expected exit 2 after Clear-TPM, got %d (stderr=%s)", code, stderr.String())
		}
		var env clierr.Envelope
		if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &env); err != nil || env.Code != clierr.CodeNotaryTPMCleared {
			t.Fatalf("expected %s envelope, got %q (err=%v)", clierr.CodeNotaryTPMCleared, stderr.String(), err)
		}
		if !strings.Contains(env.Remediation, "--force-reprovision") {
			t.Fatalf("expected --force-reprovision remediation, got %q", env.Remediation)
		}

		// Explicit --force-reprovision succeeds with exit 0.
		stdout.Reset()
		stderr.Reset()
		if code := Execute(context.Background(), []string{"identity", "export", "--force-reprovision"}, deps); code != 0 {
			t.Fatalf("expected --force-reprovision to exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		if !sawForce {
			t.Fatalf("expected ForceReprovision=true forwarded to notary client")
		}
	})

	t.Run("status_displays_tpm_cleared_and_tpm_lockout_with_exit_0", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			state     string
			wantCode  string
			wantRemSub string
		}{
			{"tpm_cleared", notaryipc.SessionStateTPMCleared, clierr.CodeNotaryTPMCleared, "--force-reprovision"},
			{"tpm_lockout", notaryipc.SessionStateTPMLockout, clierr.CodeNotaryAuthLockout, "TPM_RC_LOCKOUT"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fake := &fakeNotaryClient{
					statusFn: func(_ context.Context) (*notaryipc.GetStatusResult, error) {
						return &notaryipc.GetStatusResult{
							Platform:        "linux",
							HardwareBackend: notaryipc.BackendLinuxTPM2,
							DeviceID:        deviceID,
							KeyProvisioned:  false,
							SessionState:    tc.state,
							AuthMethod:      notaryipc.AuthMethodNone,
						}, nil
					},
				}
				var stdout, stderr bytes.Buffer
				deps := Deps{
					Stdout:         &stdout,
					Stderr:         &stderr,
					ForceTTYStdout: boolRef(false),
					ForceTTYStderr: boolRef(false),
					Getenv:         func(string) string { return "" },
					Probe:          linuxProbe,
					Snapshotter:    stubSnapshotter{},
					NewRuntime:     func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return makeLinuxRuntime(0), nil },
					Notary:         fake,
					LockDir:        t.TempDir(),
					LogPath:        filepath.Join(t.TempDir(), "semel.jsonl"),
				}
				if code := Execute(context.Background(), []string{"--json", "status"}, deps); code != 0 {
					t.Fatalf("status must exit 0 even when notary is %s, got %d (stderr=%s)", tc.state, code, stderr.String())
				}
				var st cliui.StatusInfo
				if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &st); err != nil {
					t.Fatalf("unmarshal status JSON: %v", err)
				}
				if st.NotaryState != tc.state || st.NotaryErrorCode != tc.wantCode || !strings.Contains(st.NotaryRemediation, tc.wantRemSub) {
					t.Fatalf("unexpected status for %s: %+v", tc.state, st)
				}
			})
		}
	})

	t.Run("linux_run_auto_provisions_seals_and_blocks_faults", func(t *testing.T) {
		// Passing run on unprovisioned Linux TPM calls UnlockSession then SignProofBundle and exits 0.
		rtPass := makeLinuxRuntime(0)
		fake := &fakeNotaryClient{
			statusFn: func(_ context.Context) (*notaryipc.GetStatusResult, error) {
				return &notaryipc.GetStatusResult{
					Platform:        "linux",
					HardwareBackend: notaryipc.BackendLinuxTPM2,
					SessionState:    notaryipc.SessionStateUnprovisioned,
				}, nil
			},
			unlockFn: func(_ context.Context, _ notaryipc.UnlockSessionParams) (*notaryipc.UnlockSessionResult, error) {
				return &notaryipc.UnlockSessionResult{
					SessionState:     notaryipc.SessionStateHardwareReady,
					DeviceID:         deviceID,
					AuthMethod:       notaryipc.AuthMethodTPMHardware,
					UnlockDurationMs: 22,
				}, nil
			},
			signFn: func(_ context.Context, p notaryipc.SignProofBundleParams) (*notaryipc.SignProofBundleResult, error) {
				if p.StatementInput.RuntimeDriver != "linux-docker" || p.StatementInput.ExitCode != 0 {
					t.Fatalf("unexpected sign params: %+v", p.StatementInput)
				}
				return &notaryipc.SignProofBundleResult{SigningDurationMs: 9, SessionReused: false}, nil
			},
		}

		var stdout, stderr bytes.Buffer
		deps := Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			ForceTTYStdout: boolRef(false),
			ForceTTYStderr: boolRef(false),
			Getenv:         func(string) string { return "" },
			Probe:          linuxProbe,
			Snapshotter:    stubSnapshotter{},
			NewRuntime:     func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return rtPass, nil },
			Notary:         fake,
			LockDir:        t.TempDir(),
			LogPath:        filepath.Join(t.TempDir(), "semel.jsonl"),
		}

		if code := Execute(context.Background(), []string{"--json", "run", "--image", pinnedImg, "--spec-hash", specHash, "--", "true"}, deps); code != 0 {
			t.Fatalf("expected Linux passing run to exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		if fake.unlockCalls != 1 || fake.signCalls != 1 {
			t.Fatalf("expected 1 unlock and 1 sign call, got unlock=%d sign=%d", fake.unlockCalls, fake.signCalls)
		}

		// Failing container command returns exit 1 and never calls SignProofBundle.
		rtFail := makeLinuxRuntime(1)
		fakeFail := &fakeNotaryClient{
			statusFn: func(_ context.Context) (*notaryipc.GetStatusResult, error) {
				return &notaryipc.GetStatusResult{
					Platform:        "linux",
					HardwareBackend: notaryipc.BackendLinuxTPM2,
					DeviceID:        deviceID,
					KeyProvisioned:  true,
					SessionState:    notaryipc.SessionStateHardwareReady,
					AuthMethod:      notaryipc.AuthMethodTPMHardware,
				}, nil
			},
			signFn: func(_ context.Context, _ notaryipc.SignProofBundleParams) (*notaryipc.SignProofBundleResult, error) {
				return nil, errors.New("SignProofBundle must not be called on container exit 1")
			},
		}
		stdout.Reset()
		stderr.Reset()
		deps.NewRuntime = func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return rtFail, nil }
		deps.Notary = fakeFail
		if code := Execute(context.Background(), []string{"run", "--image", pinnedImg, "--spec-hash", specHash, "--", "false"}, deps); code != 1 {
			t.Fatalf("expected exit 1 on Linux container failure, got %d", code)
		}
		if fakeFail.signCalls != 0 {
			t.Fatalf("expected zero SignProofBundle calls on container failure")
		}

		// Clear-TPM, TPM lockout, missing TPM, and simulated-key rejection abort before container start with exit 2.
		for _, tc := range []struct {
			name         string
			statusFn     func(context.Context) (*notaryipc.GetStatusResult, error)
			wantCode     string
			wantFallback bool
		}{
			{
				name: "tpm_cleared",
				statusFn: func(_ context.Context) (*notaryipc.GetStatusResult, error) {
					return &notaryipc.GetStatusResult{
						Platform:        "linux",
						HardwareBackend: notaryipc.BackendLinuxTPM2,
						DeviceID:        deviceID,
						SessionState:    notaryipc.SessionStateTPMCleared,
					}, nil
				},
				wantCode:     clierr.CodeNotaryTPMCleared,
				wantFallback: true,
			},
			{
				name: "tpm_lockout",
				statusFn: func(_ context.Context) (*notaryipc.GetStatusResult, error) {
					return &notaryipc.GetStatusResult{
						Platform:        "linux",
						HardwareBackend: notaryipc.BackendLinuxTPM2,
						DeviceID:        deviceID,
						SessionState:    notaryipc.SessionStateTPMLockout,
					}, nil
				},
				wantCode:     clierr.CodeNotaryAuthLockout,
				wantFallback: true,
			},
			{
				name: "tpm_missing",
				statusFn: func(_ context.Context) (*notaryipc.GetStatusResult, error) {
					return nil, &notaryipc.RPCError{
						Code:            notaryipc.CodeTPMMissing,
						Message:         "/dev/tpmrm0 absent",
						FallbackAllowed: true,
					}
				},
				wantCode:     clierr.CodeNotaryTPMMissing,
				wantFallback: true,
			},
			{
				name: "simulated_key_rejected",
				statusFn: func(_ context.Context) (*notaryipc.GetStatusResult, error) {
					return nil, &notaryipc.RPCError{
						Code:            notaryipc.CodeSimulatedKeyRejected,
						Message:         "simulated TPM rejected in production mode",
						FallbackAllowed: false,
					}
				},
				wantCode:     clierr.CodeNotarySimulatedKeyRejected,
				wantFallback: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rtBlocked := makeLinuxRuntime(0)
				stdout.Reset()
				stderr.Reset()
				deps.NewRuntime = func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return rtBlocked, nil }
				deps.Notary = &fakeNotaryClient{statusFn: tc.statusFn}
				if code := Execute(context.Background(), []string{"run", "--image", pinnedImg, "--spec-hash", specHash, "--", "true"}, deps); code != 2 {
					t.Fatalf("expected exit 2 for %s, got %d (stderr=%s)", tc.name, code, stderr.String())
				}
				if rtBlocked.called {
					t.Fatalf("expected container never invoked on %s", tc.name)
				}
				var env clierr.Envelope
				if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &env); err != nil || env.Code != tc.wantCode || env.FallbackAllowed != tc.wantFallback {
					t.Fatalf("unexpected error envelope for %s: %q (err=%v)", tc.name, stderr.String(), err)
				}
			})
		}
	})

	t.Run("status_shows_notary_even_when_runtime_unavailable", func(t *testing.T) {
		noRuntimeProbe := stubProbe{goos: "linux", goarch: "amd64", bins: map[string]string{}}
		fake := &fakeNotaryClient{
			statusFn: func(_ context.Context) (*notaryipc.GetStatusResult, error) {
				return &notaryipc.GetStatusResult{
					Platform:        "linux",
					HardwareBackend: notaryipc.BackendLinuxTPM2,
					DeviceID:        deviceID,
					KeyProvisioned:  true,
					SessionState:    notaryipc.SessionStateHardwareReady,
					AuthMethod:      notaryipc.AuthMethodTPMHardware,
					Simulated:       true,
				}, nil
			},
		}
		var stdout, stderr bytes.Buffer
		deps := Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			ForceTTYStdout: boolRef(false),
			ForceTTYStderr: boolRef(false),
			Getenv:         func(string) string { return "" },
			Probe:          noRuntimeProbe,
			Snapshotter:    stubSnapshotter{},
			Notary:         fake,
			LockDir:        t.TempDir(),
			LogPath:        filepath.Join(t.TempDir(), "semel.jsonl"),
		}
		if code := Execute(context.Background(), []string{"--json", "status"}, deps); code != 0 {
			t.Fatalf("expected status exit 0 even when container runtime is missing, got %d (stderr=%s)", code, stderr.String())
		}
		var st cliui.StatusInfo
		if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &st); err != nil {
			t.Fatalf("unmarshal status JSON: %v", err)
		}
		if st.Runtime != "unavailable" || st.RuntimeRunning || st.RuntimeErrorCode != clierr.CodeRuntimeUnavailable ||
			st.NotaryState != notaryipc.SessionStateHardwareReady || !st.Simulated {
			t.Fatalf("unexpected status payload without runtime: %+v", st)
		}
	})
}
