package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luke-moss-dev/semel/internal/clierr"
	"github.com/luke-moss-dev/semel/internal/cliui"
	"github.com/luke-moss-dev/semel/pkg/attest"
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

func buildValidTestDSSEEnvelope(deviceID string, p notaryipc.SignProofBundleParams, rootPriv *ecdsa.PrivateKey, linuxMode bool) notaryipc.DSSEEnvelope {
	if rootPriv == nil {
		var err error
		rootPriv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
	}
	rootSPKI, err := x509.MarshalPKIXPublicKey(&rootPriv.PublicKey)
	if err != nil {
		panic(err)
	}
	rootFP := notaryipc.SPKIFingerprint(rootSPKI)
	rootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rootSPKI}))

	in := p.StatementInput
	digestKey := "gitTree"
	if in.TreeHashAlgorithm == "git-sha256" {
		digestKey = "gitTreeSha256"
	}
	now := time.Now().UTC().Truncate(time.Second)
	startedAt := in.ExecutionStartedAt
	finishedAt := in.ExecutionFinishedAt
	if startedAt == "" {
		startedAt = now.Add(-10 * time.Second).Format(time.RFC3339)
	}
	if finishedAt == "" {
		finishedAt = now.Add(-1 * time.Second).Format(time.RFC3339)
	}

	var hw notaryipc.HardwareEvidence
	var signingPriv *ecdsa.PrivateKey
	if linuxMode {
		signingPriv = rootPriv
		hw = notaryipc.HardwareEvidence{
			AttestationFormat:  notaryipc.AttestationFormatLinuxTPM2,
			RootKeyFingerprint: rootFP,
			KeyAlgorithm:       notaryipc.KeyAlgorithmES256,
			TPM2Evidence: &notaryipc.LinuxTPM2Evidence{
				SigningPublicKeyPEM: rootPEM,
				TPMManufacturer:     "IFX ",
				FirmwareVersion:     "7.85.0.0",
			},
		}
	} else {
		sessionPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		signingPriv = sessionPriv
		sessSPKI, _ := x509.MarshalPKIXPublicKey(&sessionPriv.PublicKey)
		sessPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: sessSPKI}))
		sessionID := "ses_019b1234-5678-7000-8000-000000000020"
		issuedAt := now.Add(-10 * time.Minute).Format(time.RFC3339)
		expiresAt := now.Add(4*time.Hour - 10*time.Minute).Format(time.RFC3339)
		delPayload := notaryipc.AppleSEDelegationPayload{
			Domain:                 notaryipc.DelegationDomainV1,
			DeviceID:               deviceID,
			SessionID:              sessionID,
			SessionPublicKeySHA256: notaryipc.SPKIFingerprint(sessSPKI),
			IssuedAt:               issuedAt,
			ExpiresAt:              expiresAt,
			AuthMethod:             notaryipc.AuthMethodTouchID,
		}
		delBytes, _ := json.Marshal(delPayload)
		delSum := sha256.Sum256(delBytes)
		rootSig, _ := ecdsa.SignASN1(rand.Reader, rootPriv, delSum[:])
		hw = notaryipc.HardwareEvidence{
			AttestationFormat:  notaryipc.AttestationFormatAppleSE,
			RootKeyFingerprint: rootFP,
			KeyAlgorithm:       notaryipc.KeyAlgorithmES256,
			SessionDelegation: &notaryipc.AppleSEDelegation{
				SessionID:            sessionID,
				SessionPublicKeyPEM:  sessPEM,
				IssuedAt:             issuedAt,
				ExpiresAt:            expiresAt,
				AuthMethod:           notaryipc.AuthMethodTouchID,
				DelegationPayloadB64: notaryipc.EncodeBase64(delBytes),
				RootSignatureB64:     notaryipc.EncodeBase64(rootSig),
			},
		}
	}

	stmt := notaryipc.InTotoStatement{
		Type: notaryipc.InTotoStatementTypeV1,
		Subject: []notaryipc.Subject{
			{
				Name:   notaryipc.SubjectNameWorkspaceSnapshot,
				Digest: map[string]string{digestKey: in.TreeSHA},
			},
		},
		PredicateType: notaryipc.PredicateTypeHardwareExecutionV1,
		Predicate: notaryipc.HardwareExecutionPredicate{
			SchemaVersion: notaryipc.PredicateSchemaVersion1,
			CISpecHash:    in.CISpecHash,
			Container: notaryipc.ContainerMetadata{
				ImageDigest:      in.ContainerDigest,
				Platform:         in.ContainerPlatform,
				RuntimeDriver:    in.RuntimeDriver,
				SnapshotIsolated: true,
			},
			Execution: notaryipc.ExecutionMetadata{
				SecretTier: in.SecretTier,
				ExitCode:   0,
				StartedAt:  startedAt,
				FinishedAt: finishedAt,
				SealedAt:   now.Format(time.RFC3339),
			},
			Identity: notaryipc.IdentityMetadata{
				DeviceID:       deviceID,
				HumanIdentity:  "unenrolled:" + deviceID,
				AgentHarnessID: in.AgentHarnessID,
			},
			Hardware: hw,
		},
	}
	stmtBytes, _ := json.Marshal(stmt)
	pae := notaryipc.DSSEPAE(notaryipc.DSSEPayloadTypeInToto, stmtBytes)
	paeSum := sha256.Sum256(pae)
	dsseSig, _ := ecdsa.SignASN1(rand.Reader, signingPriv, paeSum[:])
	return notaryipc.DSSEEnvelope{
		PayloadType: notaryipc.DSSEPayloadTypeInToto,
		Payload:     notaryipc.EncodeBase64(stmtBytes),
		Signatures: []notaryipc.DSSESignature{
			{
				KeyID: rootFP,
				Sig:   notaryipc.EncodeBase64(dsseSig),
			},
		},
	}
}

func newActiveNotaryStub() *fakeNotaryClient {
	deviceID := "dev_019b1234-5678-7000-8000-000000000010"
	rootPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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
		signFn: func(_ context.Context, p notaryipc.SignProofBundleParams) (*notaryipc.SignProofBundleResult, error) {
			return &notaryipc.SignProofBundleResult{
				DSSEEnvelope:      buildValidTestDSSEEnvelope(deviceID, p, rootPriv, false),
				SigningDurationMs: 11,
				SessionReused:     true,
			}, nil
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
			"run", "--repo", t.TempDir(), "--image", pinnedImg, "--spec-hash", specHash, "--", "go", "test", "./...",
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
				Notary:      notaryipc.NewUnreachableClient("hardware notary service is unreachable", ""),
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
	repoDir := t.TempDir()
	code := Execute(context.Background(), []string{
		"--json", "run", "--repo", repoDir, "--image", pinnedImg, "--spec-hash", specHash, "--", "true",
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
		"run", "--repo", repoDir, "--image", pinnedImg, "--spec-hash", specHash, "--", "true",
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
		"run", "--repo", t.TempDir(), "--image", pinnedImg, "--spec-hash", specHash, "--", "true",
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
	if f.exportFn == nil {
		return nil, nil
	}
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
			signFn: func(_ context.Context, p notaryipc.SignProofBundleParams) (*notaryipc.SignProofBundleResult, error) {
				return &notaryipc.SignProofBundleResult{
					DSSEEnvelope:      buildValidTestDSSEEnvelope(deviceID, p, nil, false),
					SigningDurationMs: 18,
					SessionReused:     false,
				}, nil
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

		code := Execute(context.Background(), []string{"run", "--repo", t.TempDir(), "--image", pinnedImg, "--spec-hash", specHash, "--", "true"}, deps)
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
				return &notaryipc.SignProofBundleResult{
					DSSEEnvelope:      buildValidTestDSSEEnvelope(deviceID, p, nil, false),
					SigningDurationMs: 12,
					SessionReused:     true,
				}, nil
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

		code := Execute(context.Background(), []string{"run", "--repo", t.TempDir(), "--image", pinnedImg, "--spec-hash", specHash, "--harness", "codex-cli", "--", "true"}, deps)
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
		// Passing run on unprovisioned Linux TPM calls UnlockSession then SignProofBundle,
		// persists an offline-verifiable linux_tpm2_v1 proof bundle, and logs device_id.
		linuxRootPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate linux root key: %v", err)
		}
		linuxRootSPKI, _ := x509.MarshalPKIXPublicKey(&linuxRootPriv.PublicKey)
		linuxRootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: linuxRootSPKI}))
		rtPass := makeLinuxRuntime(0)
		fake := &fakeNotaryClient{
			statusFn: func(_ context.Context) (*notaryipc.GetStatusResult, error) {
				return &notaryipc.GetStatusResult{
					Platform:        "linux",
					HardwareBackend: notaryipc.BackendLinuxTPM2,
					SessionState:    notaryipc.SessionStateUnprovisioned,
				}, nil
			},
			exportFn: func(_ context.Context, _ notaryipc.ExportIdentityParams) (*notaryipc.ExportIdentityResult, error) {
				return &notaryipc.ExportIdentityResult{
					DeviceID:           deviceID,
					HardwareBackend:    notaryipc.BackendLinuxTPM2,
					RootPublicKeyPEM:   linuxRootPEM,
					KeyFingerprintSHA256: notaryipc.SPKIFingerprint(linuxRootSPKI),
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
				return &notaryipc.SignProofBundleResult{
					DSSEEnvelope:      buildValidTestDSSEEnvelope(deviceID, p, linuxRootPriv, true),
					SigningDurationMs: 9,
					SessionReused:     false,
				}, nil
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
			Probe:          linuxProbe,
			Snapshotter:    stubSnapshotter{},
			NewRuntime:     func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return rtPass, nil },
			Notary:         fake,
			LockDir:        t.TempDir(),
			LogPath:        logPath,
		}

		if code := Execute(context.Background(), []string{"--json", "run", "--repo", t.TempDir(), "--image", pinnedImg, "--spec-hash", specHash, "--", "true"}, deps); code != 0 {
			t.Fatalf("expected Linux passing run to exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		if fake.unlockCalls != 1 || fake.signCalls != 1 {
			t.Fatalf("expected 1 unlock and 1 sign call, got unlock=%d sign=%d", fake.unlockCalls, fake.signCalls)
		}
		var summary cliui.RunSummary
		if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &summary); err != nil {
			t.Fatalf("unmarshal Linux RunSummary: %v (stdout=%q)", err, stdout.String())
		}
		if summary.DeviceID != deviceID || summary.ProofPath == "" {
			t.Fatalf("expected DeviceID=%q and non-empty ProofPath in Linux RunSummary, got %+v", deviceID, summary)
		}
		bundleBytes, err := os.ReadFile(summary.ProofPath)
		if err != nil {
			t.Fatalf("read persisted Linux proof bundle %q: %v", summary.ProofPath, err)
		}
		if _, err := attest.VerifyOffline(bundleBytes, &linuxRootPriv.PublicKey, time.Now().UTC()); err != nil {
			t.Fatalf("VerifyOffline on persisted Linux CLI bundle failed: %v", err)
		}
		rawLog, _ := os.ReadFile(logPath)
		if !strings.Contains(string(rawLog), `"device_id":"`+deviceID+`"`) {
			t.Fatalf("expected device_id %q in local run log, got:\n%s", deviceID, string(rawLog))
		}

		// Mid-run Linux SignProofBundle lockout error must fail closed with exit 2, never invoke interactive UnlockSession, and write zero proof.
		failOut := filepath.Join(t.TempDir(), "should-not-write.dsse.json")
		fakeMidErr := &fakeNotaryClient{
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
			unlockFn: func(_ context.Context, _ notaryipc.UnlockSessionParams) (*notaryipc.UnlockSessionResult, error) {
				return nil, errors.New("Linux must never invoke interactive re-auth unlock after SignProofBundle failure")
			},
			signFn: func(_ context.Context, _ notaryipc.SignProofBundleParams) (*notaryipc.SignProofBundleResult, error) {
				return nil, &notaryipc.RPCError{Code: notaryipc.CodeAuthLockout, Message: "TPM_RC_LOCKOUT mid-run", FallbackAllowed: true}
			},
		}
		stdout.Reset()
		stderr.Reset()
		deps.Notary = fakeMidErr
		if code := Execute(context.Background(), []string{"run", "--repo", t.TempDir(), "--output", failOut, "--image", pinnedImg, "--spec-hash", specHash, "--", "true"}, deps); code != 2 {
			t.Fatalf("expected exit 2 on mid-run Linux SignProofBundle lockout, got %d", code)
		}
		if fakeMidErr.unlockCalls != 0 {
			t.Fatalf("expected zero UnlockSession calls on Linux signing failure, got %d", fakeMidErr.unlockCalls)
		}
		var midEnv clierr.Envelope
		if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &midEnv); err != nil || midEnv.Code != clierr.CodeNotaryAuthLockout {
			t.Fatalf("expected %s JSON stderr on Linux mid-run lockout, got %q (err=%v)", clierr.CodeNotaryAuthLockout, stderr.String(), err)
		}
		if _, err := os.Stat(failOut); !os.IsNotExist(err) {
			t.Fatalf("expected zero proof file written on Linux mid-run signing failure")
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

func TestCLIProofPersistenceOfflineVerifySuppressionAndGitConfigImmunity(t *testing.T) {
	pinnedImg := "ghcr.io/acme/ci@sha256:" + strings.Repeat("a", 64)
	specHash := "sha256:" + strings.Repeat("b", 64)
	treeSHA := "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
	deviceID := "dev_019b1234-5678-7000-8000-000000000077"

	rootPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	makeNotary := func(linux bool) *fakeNotaryClient {
		return &fakeNotaryClient{
			statusFn: func(_ context.Context) (*notaryipc.GetStatusResult, error) {
				if linux {
					return &notaryipc.GetStatusResult{
						Platform:        "linux",
						HardwareBackend: notaryipc.BackendLinuxTPM2,
						DeviceID:        deviceID,
						KeyProvisioned:  true,
						SessionState:    notaryipc.SessionStateHardwareReady,
						AuthMethod:      notaryipc.AuthMethodTPMHardware,
					}, nil
				}
				return &notaryipc.GetStatusResult{
					Platform:        "darwin",
					HardwareBackend: notaryipc.BackendAppleSecureEnclave,
					DeviceID:        deviceID,
					KeyProvisioned:  true,
					SessionState:    notaryipc.SessionStateActive,
					AuthMethod:      notaryipc.AuthMethodTouchID,
				}, nil
			},
			signFn: func(_ context.Context, p notaryipc.SignProofBundleParams) (*notaryipc.SignProofBundleResult, error) {
				return &notaryipc.SignProofBundleResult{
					DSSEEnvelope:      buildValidTestDSSEEnvelope(deviceID, p, rootPriv, linux),
					SigningDurationMs: 14,
					SessionReused:     true,
				}, nil
			},
		}
	}

	makeRT := func(exitCode int) *stubRuntime {
		return &stubRuntime{
			kind:   sandbox.RuntimeAppleContainer,
			health: sandbox.RuntimeHealth{Driver: sandbox.RuntimeAppleContainer, Running: true, ProbeDurationMs: 6},
			execRes: &sandbox.ExecResult{
				ExitCode:            exitCode,
				TreeSHA:             treeSHA,
				HashAlgorithm:       sandbox.HashAlgorithmGitSHA1,
				SnapshotBytes:       1024,
				SnapshotFiles:       4,
				StartedAt:           time.Now().UTC().Add(-12 * time.Second),
				FinishedAt:          time.Now().UTC().Add(-2 * time.Second),
				SnapshotDurationMs:  15,
				ContainerDurationMs: 210,
				PlatformExecuted:    "linux/arm64",
				RuntimeDriver:       sandbox.RuntimeAppleContainer,
			},
		}
	}

	t.Run("default_path_resolves_git_toplevel_from_subdir_and_ignores_spoofed_git_config", func(t *testing.T) {
		repoDir := t.TempDir()
		runGit := func(args ...string) {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, string(out))
			}
		}
		runGit("init", "-q")
		// Spoof git config identity to confirm Proof Bundle ignores it.
		runGit("config", "user.name", "Spoofed Admin")
		runGit("config", "user.email", "ceo@example.com")
		subDir := filepath.Join(repoDir, "services", "api")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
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
			Snapshotter:    stubSnapshotter{digest: sandbox.SnapshotDigest{TreeSHA: treeSHA, HashAlgorithm: sandbox.HashAlgorithmGitSHA1}},
			NewRuntime:     func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return makeRT(0), nil },
			Notary:         makeNotary(false),
			LockDir:        t.TempDir(),
			LogPath:        logPath,
		}

		code := Execute(context.Background(), []string{
			"--json", "run", "--repo", subDir, "--image", pinnedImg, "--spec-hash", specHash, "--", "go", "test", "./...",
		}, deps)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}

		var summary cliui.RunSummary
		if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &summary); err != nil {
			t.Fatalf("unmarshal RunSummary: %v", err)
		}
		wantRepoTop, _ := filepath.EvalSymlinks(repoDir)
		wantPath := filepath.Join(wantRepoTop, ".semel", "proofs", treeSHA+".dsse.json")
		gotResolved, _ := filepath.EvalSymlinks(summary.ProofPath)
		if gotResolved != wantPath {
			t.Fatalf("expected proof persisted at %q, got %q (raw %q)", wantPath, gotResolved, summary.ProofPath)
		}

		fi, err := os.Lstat(summary.ProofPath)
		if err != nil || fi.Mode().Perm() != 0o644 {
			t.Fatalf("expected 0644 proof bundle file, got info=%v err=%v", fi, err)
		}
		bundleBytes, err := os.ReadFile(summary.ProofPath)
		if err != nil {
			t.Fatalf("ReadFile proof bundle: %v", err)
		}
		verified, err := attest.VerifyOffline(bundleBytes, &rootPriv.PublicKey, time.Now().UTC())
		if err != nil {
			t.Fatalf("VerifyOffline on persisted CLI bundle failed: %v", err)
		}
		if verified.Statement.Predicate.Identity.HumanIdentity != "unenrolled:"+deviceID {
			t.Fatalf("expected notary-owned human_identity ignoring git config, got %q", verified.Statement.Predicate.Identity.HumanIdentity)
		}
		if verified.TreeSHA != treeSHA || verified.Statement.Predicate.CISpecHash != specHash {
			t.Fatalf("unexpected verified bundle fields: tree=%s spec=%s", verified.TreeSHA, verified.Statement.Predicate.CISpecHash)
		}

		// Verify semel.jsonl permissions (0600) and overhead timing fields.
		logInfo, err := os.Lstat(logPath)
		if err != nil || logInfo.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 semel.jsonl, got info=%v err=%v", logInfo, err)
		}
		rawLog, _ := os.ReadFile(logPath)
		var rec map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(rawLog), &rec); err != nil {
			t.Fatalf("unmarshal semel.jsonl: %v", err)
		}
		if rec["snapshot_ms"] != float64(15) || rec["container_ms"] != float64(210) ||
			rec["sign_ms"] != float64(14) || rec["runtime"] != "apple-container" ||
			rec["session_reused"] != true || !strings.HasPrefix(rec["request_id"].(string), "req_") {
			t.Fatalf("missing or wrong local timing fields in semel.jsonl: %v", rec)
		}
	})

	t.Run("custom_output_path_and_nonzero_suppression", func(t *testing.T) {
		customOut := filepath.Join(t.TempDir(), "custom", "bundle.dsse.json")
		var stdout, stderr bytes.Buffer
		deps := Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			ForceTTYStdout: boolRef(false),
			ForceTTYStderr: boolRef(false),
			Getenv:         func(string) string { return "" },
			Probe:          stubProbe{goos: "darwin", goarch: "arm64", macVer: "27.2.1", bins: map[string]string{"container": "1.7.1"}},
			Snapshotter:    stubSnapshotter{},
			NewRuntime:     func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return makeRT(0), nil },
			Notary:         makeNotary(false),
			LockDir:        t.TempDir(),
			LogPath:        filepath.Join(t.TempDir(), "semel.jsonl"),
		}
		if code := Execute(context.Background(), []string{
			"--json", "run", "--repo", t.TempDir(), "--output", customOut, "--image", pinnedImg, "--spec-hash", specHash, "--", "true",
		}, deps); code != 0 {
			t.Fatalf("expected exit 0 for --output run, got %d (stderr=%s)", code, stderr.String())
		}
		var summary cliui.RunSummary
		_ = json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &summary)
		if summary.ProofPath != customOut {
			t.Fatalf("expected ProofPath=%q, got %q", customOut, summary.ProofPath)
		}
		if _, err := os.Stat(customOut); err != nil {
			t.Fatalf("expected custom output file at %q: %v", customOut, err)
		}

		// Non-zero container exit writes zero proof file and exits 1.
		failOut := filepath.Join(t.TempDir(), "should-not-exist.dsse.json")
		stdout.Reset()
		stderr.Reset()
		deps.NewRuntime = func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return makeRT(1), nil }
		if code := Execute(context.Background(), []string{
			"run", "--repo", t.TempDir(), "--output", failOut, "--image", pinnedImg, "--spec-hash", specHash, "--", "false",
		}, deps); code != 1 {
			t.Fatalf("expected exit 1 on failed container, got %d", code)
		}
		if _, err := os.Stat(failOut); !os.IsNotExist(err) {
			t.Fatalf("expected zero proof bundle written on exit 1, got err=%v", err)
		}
	})

	t.Run("invalid_envelope_and_symlink_or_dir_output_fail_with_exit_2", func(t *testing.T) {
		outTarget := filepath.Join(t.TempDir(), "bad.dsse.json")
		badNotary := makeNotary(false)
		badNotary.signFn = func(_ context.Context, _ notaryipc.SignProofBundleParams) (*notaryipc.SignProofBundleResult, error) {
			return &notaryipc.SignProofBundleResult{
				DSSEEnvelope: notaryipc.DSSEEnvelope{
					PayloadType: "application/octet-stream",
					Payload:     "e30=",
					Signatures:  []notaryipc.DSSESignature{{KeyID: "sha256:" + strings.Repeat("0", 64), Sig: "AAAA"}},
				},
			}, nil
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
			NewRuntime:     func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return makeRT(0), nil },
			Notary:         badNotary,
			LockDir:        t.TempDir(),
			LogPath:        filepath.Join(t.TempDir(), "semel.jsonl"),
		}
		if code := Execute(context.Background(), []string{
			"run", "--repo", t.TempDir(), "--output", outTarget, "--image", pinnedImg, "--spec-hash", specHash, "--", "true",
		}, deps); code != 2 {
			t.Fatalf("expected exit 2 on invalid DSSE envelope, got %d", code)
		}
		var env clierr.Envelope
		if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &env); err != nil || env.Code != clierr.CodeProofInvalid {
			t.Fatalf("expected %s JSON stderr, got %q (err=%v)", clierr.CodeProofInvalid, stderr.String(), err)
		}
		if _, err := os.Stat(outTarget); !os.IsNotExist(err) {
			t.Fatalf("expected zero file written on invalid envelope")
		}

		// Symlink leaf output fails in Step 1 BEFORE container starts with exit 2 and SEMEL_PROOF_WRITE_FAILED.
		rtSym := makeRT(0)
		deps.NewRuntime = func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return rtSym, nil }
		deps.Notary = makeNotary(false)
		dir := t.TempDir()
		victim := filepath.Join(dir, "victim.txt")
		_ = os.WriteFile(victim, []byte("keep"), 0o600)
		symOut := filepath.Join(dir, "sym.dsse.json")
		_ = os.Symlink(victim, symOut)
		stdout.Reset()
		stderr.Reset()
		if code := Execute(context.Background(), []string{
			"run", "--repo", t.TempDir(), "--output", symOut, "--image", pinnedImg, "--spec-hash", specHash, "--", "true",
		}, deps); code != 2 {
			t.Fatalf("expected exit 2 on symlink --output, got %d", code)
		}
		if rtSym.called {
			t.Fatalf("expected invalid --output to fail before container execution starts")
		}
		env = clierr.Envelope{}
		if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &env); err != nil || env.Code != clierr.CodeProofWriteFailed {
			t.Fatalf("expected %s JSON stderr, got %q (err=%v)", clierr.CodeProofWriteFailed, stderr.String(), err)
		}
		if got, _ := os.ReadFile(victim); string(got) != "keep" {
			t.Fatalf("symlink target modified: %q", string(got))
		}

		// Mismatched-binding bundle from notary (valid DSSE signature, wrong ci_spec_hash) fails with exit 2 and writes zero file.
		mismatchOut := filepath.Join(t.TempDir(), "mismatch.dsse.json")
		mismatchNotary := makeNotary(false)
		mismatchNotary.signFn = func(_ context.Context, p notaryipc.SignProofBundleParams) (*notaryipc.SignProofBundleResult, error) {
			tampered := p
			tampered.StatementInput.CISpecHash = "sha256:" + strings.Repeat("9", 64)
			return &notaryipc.SignProofBundleResult{
				DSSEEnvelope:      buildValidTestDSSEEnvelope(deviceID, tampered, rootPriv, false),
				SigningDurationMs: 10,
				SessionReused:     true,
			}, nil
		}
		deps.NewRuntime = func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return makeRT(0), nil }
		deps.Notary = mismatchNotary
		stdout.Reset()
		stderr.Reset()
		if code := Execute(context.Background(), []string{
			"run", "--repo", t.TempDir(), "--output", mismatchOut, "--image", pinnedImg, "--spec-hash", specHash, "--", "true",
		}, deps); code != 2 {
			t.Fatalf("expected exit 2 on mismatched bundle binding, got %d", code)
		}
		env = clierr.Envelope{}
		if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &env); err != nil || env.Code != clierr.CodeProofInvalid {
			t.Fatalf("expected %s JSON stderr on mismatched binding, got %q (err=%v)", clierr.CodeProofInvalid, stderr.String(), err)
		}
		if _, err := os.Stat(mismatchOut); !os.IsNotExist(err) {
			t.Fatalf("expected zero file written on mismatched bundle binding")
		}

		// Default-path symlinked .semel directory inside repo must be blocked by WriteProofBundleAtomicUnderRoot.
		outsideDir := t.TempDir()
		repoSym := t.TempDir()
		if err := os.Symlink(outsideDir, filepath.Join(repoSym, ".semel")); err != nil {
			t.Fatalf("symlink .semel: %v", err)
		}
		deps.NewRuntime = func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return makeRT(0), nil }
		deps.Notary = makeNotary(false)
		stdout.Reset()
		stderr.Reset()
		if code := Execute(context.Background(), []string{
			"run", "--repo", repoSym, "--image", pinnedImg, "--spec-hash", specHash, "--", "true",
		}, deps); code != 2 {
			t.Fatalf("expected exit 2 when default .semel dir is a symlink, got %d", code)
		}
		env = clierr.Envelope{}
		if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &env); err != nil || env.Code != clierr.CodeProofWriteFailed {
			t.Fatalf("expected %s JSON stderr on symlinked .semel dir, got %q (err=%v)", clierr.CodeProofWriteFailed, stderr.String(), err)
		}
		if entries, _ := os.ReadDir(outsideDir); len(entries) != 0 {
			t.Fatalf("symlinked .semel dir wrote proof outside repository: %v", entries)
		}

		// Forged root delegation signature is rejected pre-write when ExportIdentity supplies workstation root key.
		wrongRootPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		rootSPKI, _ := x509.MarshalPKIXPublicKey(&rootPriv.PublicKey)
		rootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rootSPKI}))
		forgedRootOut := filepath.Join(t.TempDir(), "forged-root.dsse.json")
		forgedRootNotary := makeNotary(false)
		forgedRootNotary.exportFn = func(_ context.Context, _ notaryipc.ExportIdentityParams) (*notaryipc.ExportIdentityResult, error) {
			return &notaryipc.ExportIdentityResult{
				DeviceID:          deviceID,
				HardwareBackend:   notaryipc.BackendAppleSecureEnclave,
				RootPublicKeyPEM:  rootPEM,
				KeyFingerprintSHA256: notaryipc.SPKIFingerprint(rootSPKI),
			}, nil
		}
		forgedRootNotary.signFn = func(_ context.Context, p notaryipc.SignProofBundleParams) (*notaryipc.SignProofBundleResult, error) {
			// Bundle signed under wrongRootPriv instead of workstation rootPriv.
			return &notaryipc.SignProofBundleResult{
				DSSEEnvelope:      buildValidTestDSSEEnvelope(deviceID, p, wrongRootPriv, false),
				SigningDurationMs: 10,
				SessionReused:     true,
			}, nil
		}
		deps.NewRuntime = func(sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) { return makeRT(0), nil }
		deps.Notary = forgedRootNotary
		stdout.Reset()
		stderr.Reset()
		if code := Execute(context.Background(), []string{
			"run", "--repo", t.TempDir(), "--output", forgedRootOut, "--image", pinnedImg, "--spec-hash", specHash, "--", "true",
		}, deps); code != 2 {
			t.Fatalf("expected exit 2 on forged root delegation signature, got %d", code)
		}
		env = clierr.Envelope{}
		if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &env); err != nil || env.Code != clierr.CodeProofInvalid {
			t.Fatalf("expected %s JSON stderr on forged root delegation signature, got %q (err=%v)", clierr.CodeProofInvalid, stderr.String(), err)
		}
		if _, err := os.Stat(forgedRootOut); !os.IsNotExist(err) {
			t.Fatalf("expected zero file written on forged root delegation signature")
		}
	})
}

func TestCmdSemelZeroNetHTTPImports(t *testing.T) {
	fset := token.NewFileSet()
	for _, dir := range []string{".", "../../internal/clierr", "../../internal/cliui", "../../internal/runlog", "../../pkg/attest", "../../pkg/notaryipc", "../../pkg/sandbox", "../../pkg/spec"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir(%s): %v", dir, err)
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			full := filepath.Join(dir, name)
			f, err := parser.ParseFile(fset, full, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse %s: %v", full, err)
			}
			for _, imp := range f.Imports {
				p := strings.Trim(imp.Path.Value, `"`)
				if p == "net/http" || strings.HasPrefix(p, "net/http/") {
					t.Fatalf("workstation CLI/library file %s must not import %q (zero default network egress)", full, p)
				}
			}
		}
	}
}
