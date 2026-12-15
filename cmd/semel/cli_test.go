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
			name:            "unlock_out_of_range_ttl",
			args:            []string{"unlock", "--ttl", "10h"},
			running:         true,
			wantCode:        clierr.CodeSandboxInvalidSpec,
			wantFallback:    true,
			expectNotCalled: true,
		},
		{
			name:            "unlock_stub_notary_unavailable",
			args:            []string{"unlock", "--ttl", "4h"},
			running:         true,
			wantCode:        clierr.CodeNotaryUnavailable,
			wantFallback:    true,
			expectNotCalled: true,
		},
		{
			name:            "lock_stub_notary_unavailable",
			args:            []string{"lock"},
			running:         true,
			wantCode:        clierr.CodeNotaryUnavailable,
			wantFallback:    true,
			expectNotCalled: true,
		},
		{
			name:            "identity_export_stub_notary_unavailable",
			args:            []string{"identity", "export", "--format", "json"},
			running:         true,
			wantCode:        clierr.CodeNotaryUnavailable,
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
