package cliui

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/luke-moss-dev/semel/internal/clierr"
	"github.com/luke-moss-dev/semel/pkg/spec"
	"github.com/spf13/cobra"
)

func boolPtr(v bool) *bool { return &v }

func TestRenderErrorNonTTYWritesStrictJSONWithoutANSI(t *testing.T) {
	var out, errBuf bytes.Buffer
	ui := New(Options{
		Stdout:         &out,
		Stderr:         &errBuf,
		ForceTTYStdout: boolPtr(false),
		ForceTTYStderr: boolPtr(false),
	})

	e := clierr.NewNoFallback(
		clierr.CodeSandboxDockerSockForbidden,
		"host Docker socket mount is prohibited",
		"Remove /var/run/docker.sock from container mounts.",
	).WithRequestID("req_test123")

	if err := ui.RenderError(e); err != nil {
		t.Fatalf("RenderError failed: %v", err)
	}
	raw := errBuf.String()
	if strings.Contains(raw, "\x1b[") {
		t.Fatalf("expected zero ANSI escapes in non-TTY output, got %q", raw)
	}
	var env clierr.Envelope
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &env); err != nil {
		t.Fatalf("expected valid JSON envelope, got %q: %v", raw, err)
	}
	if env.Code != clierr.CodeSandboxDockerSockForbidden || env.FallbackAllowed || env.RequestID != "req_test123" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
}

func TestRenderErrorTTYWithJSONFlagWritesJSON(t *testing.T) {
	var errBuf bytes.Buffer
	ui := New(Options{
		Stderr:         &errBuf,
		JSONMode:       true,
		ForceTTYStderr: boolPtr(true),
	})
	e := clierr.New(clierr.CodeSandboxImageUnpinned, "unpinned image", "Pin @sha256 digest.").WithRequestID("req_json")
	if err := ui.RenderError(e); err != nil {
		t.Fatalf("RenderError failed: %v", err)
	}
	if strings.Contains(errBuf.String(), "\x1b[") {
		t.Fatalf("expected zero ANSI escapes in --json mode")
	}
	var env clierr.Envelope
	if err := json.Unmarshal([]byte(strings.TrimSpace(errBuf.String())), &env); err != nil {
		t.Fatalf("expected JSON in --json mode even on TTY, got %q: %v", errBuf.String(), err)
	}
}

func TestRenderErrorInteractiveTTYCardAndNoColor(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")

	var colored bytes.Buffer
	uiColor := New(Options{
		Stderr:         &colored,
		ForceTTYStderr: boolPtr(true),
	})
	e := clierr.New(clierr.CodeRuntimeDaemonStopped, "daemon stopped", "Run `container system start` and retry.").WithRequestID("req_tty")
	if err := uiColor.RenderError(e); err != nil {
		t.Fatalf("RenderError failed: %v", err)
	}
	if !strings.Contains(colored.String(), "\x1b[") {
		t.Fatalf("expected ANSI color styling on interactive TTY")
	}
	if !strings.Contains(colored.String(), "SEMEL_RUNTIME_DAEMON_STOPPED") || !strings.Contains(colored.String(), "container system start") {
		t.Fatalf("missing error details in TTY card: %s", colored.String())
	}

	var plain bytes.Buffer
	uiNoColor := New(Options{
		Stderr:         &plain,
		NoColor:        true,
		ForceTTYStderr: boolPtr(true),
	})
	if err := uiNoColor.RenderError(e); err != nil {
		t.Fatalf("RenderError failed: %v", err)
	}
	if strings.Contains(plain.String(), "\x1b[") {
		t.Fatalf("expected zero ANSI escapes when --no-color is set, got %q", plain.String())
	}
	if !strings.Contains(plain.String(), "SEMEL_RUNTIME_DAEMON_STOPPED") {
		t.Fatalf("expected error code in no-color card")
	}
}

func TestNoColorEnvDisablesColor(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	var out bytes.Buffer
	ui := New(Options{
		Stdout:         &out,
		ForceTTYStdout: boolPtr(true),
	})
	if ui.ColorStdout {
		t.Fatalf("expected NO_COLOR=1 to disable stdout color")
	}
	_ = ui.RenderStatus(StatusInfo{
		Runtime:         "apple-container",
		RuntimeRunning:  true,
		PlatformDefault: "linux/arm64",
		NotaryState:     "UNAVAILABLE",
		NotaryDetail:    "not installed",
	})
	if strings.Contains(out.String(), "\x1b[") {
		t.Fatalf("expected zero ANSI escapes when NO_COLOR=1, got %q", out.String())
	}
}

func TestRenderHelpGroupedCommands(t *testing.T) {
	var out bytes.Buffer
	ui := New(Options{
		Stdout:         &out,
		NoColor:        true,
		ForceTTYStdout: boolPtr(false),
	})

	root := &cobra.Command{Use: "semel", Short: "Hermetic runner"}
	root.AddGroup(&cobra.Group{ID: "core", Title: "Core Execution"})
	root.AddCommand(&cobra.Command{
		Use:     "run",
		Short:   "Run container",
		GroupID: "core",
		Run:     func(*cobra.Command, []string) {},
	})
	ui.ConfigureHelp(root)

	ui.RenderHelp(root)
	rendered := out.String()
	if strings.Contains(rendered, "\x1b[") {
		t.Fatalf("expected ANSI-free help when non-TTY/no-color")
	}
	if !strings.Contains(rendered, "CORE EXECUTION") || !strings.Contains(rendered, "run") {
		t.Fatalf("expected grouped command output, got:\n%s", rendered)
	}
}

func TestRenderNoticeSuppressedInJSONModeAndStatusShowsRosetta(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")

	var out, errBuf bytes.Buffer
	uiJSON := New(Options{
		Stdout:         &out,
		Stderr:         &errBuf,
		JSONMode:       true,
		ForceTTYStderr: boolPtr(false),
	})
	uiJSON.RenderNotice("runtime fallback", "falling back to colima")
	if errBuf.Len() != 0 {
		t.Fatalf("expected RenderNotice suppressed in --json mode, got %q", errBuf.String())
	}

	var statusOut bytes.Buffer
	uiTTY := New(Options{
		Stdout:         &statusOut,
		ForceTTYStdout: boolPtr(true),
	})
	if err := uiTTY.RenderStatus(StatusInfo{
		Runtime:          "apple-container",
		RuntimeRunning:   true,
		RuntimeVersion:   "1.7.1",
		PlatformDefault:  "linux/arm64",
		RosettaAvailable: true,
		NotaryState:      "UNAVAILABLE",
		NotaryDetail:     "not configured",
	}); err != nil {
		t.Fatalf("RenderStatus failed: %v", err)
	}
	rendered := statusOut.String()
	if !strings.Contains(rendered, "Rosetta") || !strings.Contains(rendered, "available") {
		t.Fatalf("expected Rosetta status line in RenderStatus output:\n%s", rendered)
	}
	// Verify plain label padding happens before ANSI wrapping ("Runtime         ").
	if !strings.Contains(rendered, "Runtime         ") {
		t.Fatalf("expected 16-char padded label inside ANSI styling, got:\n%s", rendered)
	}
}

func assertSymmetricBox(t *testing.T, name, raw string) {
	t.Helper()
	if !strings.HasPrefix(raw, "\n") || !strings.HasSuffix(raw, "\n\n") {
		t.Fatalf("%s: expected leading and trailing blank lines for breathing room, got %q", name, raw)
	}
	lines := strings.Split(strings.Trim(raw, "\n"), "\n")
	if len(lines) < 3 {
		t.Fatalf("%s: expected at least 3 box lines, got %d", name, len(lines))
	}
	wantWidth := visibleWidth(lines[0])
	for i, line := range lines {
		plain := ansiSeqPattern.ReplaceAllString(line, "")
		if gotWidth := visibleWidth(line); gotWidth != wantWidth {
			t.Fatalf("%s line %d width mismatch: got %d, want %d\nplain: %q", name, i, gotWidth, wantWidth, plain)
		}
		switch i {
		case 0:
			if !strings.HasPrefix(plain, "╭─ ") || !strings.HasSuffix(plain, "╮") {
				t.Fatalf("%s top border malformed: %q", name, plain)
			}
		case len(lines) - 1:
			if !strings.HasPrefix(plain, "╰") || !strings.HasSuffix(plain, "╯") {
				t.Fatalf("%s bottom border malformed: %q", name, plain)
			}
		default:
			if !strings.HasPrefix(plain, "│") || !strings.HasSuffix(plain, "│") {
				t.Fatalf("%s body line %d missing left/right borders: %q", name, i, plain)
			}
		}
	}
}

func TestBoxBordersSymmetricAndAligned(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")

	var buf bytes.Buffer
	ui := New(Options{
		Stderr:         &buf,
		ForceTTYStderr: boolPtr(true),
	})

	ui.RenderRunHeader(RunHeader{
		RequestID:   "req_01a27f0899f072dfb7a4173c1765187b",
		ImageDigest: "docker.io/library/alpine@sha256:" + strings.Repeat("a", 64),
		Runtime:     "apple-container",
		Platform:    "linux/arm64",
		Workdir:     "/workspace",
	})
	assertSymmetricBox(t, "RenderRunHeader", buf.String())

	buf.Reset()
	_ = ui.RenderRunSummary(RunSummary{
		Status:         "passed",
		ExitCode:       0,
		Runtime:        "apple-container",
		Platform:       "linux/arm64",
		TreeSHA:        "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
		HashAlgorithm:  "git-sha1",
		SnapshotFiles:  12,
		SnapshotBytes:  4096,
		RuntimeProbeMs: 18,
		SnapshotMs:     120,
		ContainerMs:    540,
		SignMs:         14,
		SessionReused:  true,
		ProofPath:      "/tmp/repo/.semel/proofs/4b825dc642cb6eb9a060e54bf8d69288fbee4904.dsse.json",
	})
	summaryOut := buf.String()
	assertSymmetricBox(t, "RenderRunSummary", summaryOut)
	if !strings.Contains(summaryOut, "sign 14ms") || !strings.Contains(summaryOut, "session reused") {
		t.Fatalf("expected signing timing and session reuse in TTY RunSummary, got:\n%s", summaryOut)
	}
	if !strings.Contains(summaryOut, "proof") || !strings.Contains(summaryOut, ".dsse.json") {
		t.Fatalf("expected proof path row in TTY RunSummary, got:\n%s", summaryOut)
	}

	buf.Reset()
	ui.RenderNotice("runtime fallback", "falling back to colima (macOS 15 precedes macOS 26)")
	assertSymmetricBox(t, "RenderNotice", buf.String())

	buf.Reset()
	_ = ui.RenderError(clierr.NewNoFallback(
		clierr.CodeSandboxDockerSockForbidden,
		"refusing forbidden host socket mount /var/run/docker.sock",
		"Remove host socket mounts.",
	).WithRequestID("req_01a27f0899f072dfb7a4173c1765187b"))
	assertSymmetricBox(t, "RenderError", buf.String())
}

func TestRenderNotaryUnlockLockAndIdentityExport(t *testing.T) {
	var out bytes.Buffer
	uiJSON := New(Options{
		Stdout:         &out,
		JSONMode:       true,
		ForceTTYStdout: boolPtr(false),
	})

	if err := uiJSON.RenderUnlock(UnlockInfo{
		SessionState:     "active",
		SessionID:        "ses_019b1234-5678-7000-8000-000000000020",
		DeviceID:         "dev_019b1234-5678-7000-8000-000000000010",
		AuthMethod:       "touch_id",
		ExpiresAt:        "2026-12-16T16:00:00Z",
		UnlockDurationMs: 420,
	}); err != nil {
		t.Fatalf("RenderUnlock JSON failed: %v", err)
	}
	var unlocked map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &unlocked); err != nil {
		t.Fatalf("unmarshal unlock JSON: %v", err)
	}
	if unlocked["session_state"] != "active" || unlocked["auth_method"] != "touch_id" {
		t.Fatalf("unexpected unlock JSON: %v", unlocked)
	}

	out.Reset()
	if err := uiJSON.RenderLock(LockInfo{
		Locked:           true,
		RevokedSessionID: "ses_019b1234-5678-7000-8000-000000000020",
	}); err != nil {
		t.Fatalf("RenderLock JSON failed: %v", err)
	}
	var locked map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &locked); err != nil {
		t.Fatalf("unmarshal lock JSON: %v", err)
	}
	if locked["locked"] != true {
		t.Fatalf("unexpected lock JSON: %v", locked)
	}

	out.Reset()
	uiText := New(Options{
		Stdout:         &out,
		NoColor:        true,
		ForceTTYStdout: boolPtr(false),
	})
	if err := uiText.RenderIdentityExport(IdentityExportInfo{
		DeviceID:             "dev_019b1234-5678-7000-8000-000000000010",
		HardwareBackend:      "apple_secure_enclave",
		KeyAlgorithm:         "ES256",
		RootPublicKeyPEM:     "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
		KeyFingerprintSHA256: "sha256:" + strings.Repeat("a", 64),
		ProvisionedAt:        "2026-12-16T12:00:00Z",
	}, "text"); err != nil {
		t.Fatalf("RenderIdentityExport text failed: %v", err)
	}
	if strings.Contains(out.String(), "\x1b[") {
		t.Fatalf("expected ANSI-free text identity output")
	}
	if !strings.Contains(out.String(), "BEGIN PUBLIC KEY") || !strings.Contains(out.String(), "dev_019b1234-5678-7000-8000-000000000010") {
		t.Fatalf("missing fields in text identity export: %s", out.String())
	}
	if strings.Contains(out.String(), "Attestation Key") || strings.Contains(out.String(), "Endorsement Key") {
		t.Fatalf("expected macOS identity export to omit Linux TPM sections: %s", out.String())
	}

	// Linux TPM identity export includes AK, certify info, and optional EK cert in both JSON and text.
	linuxInfo := IdentityExportInfo{
		DeviceID:             "dev_019b1234-5678-7000-8000-000000000030",
		HardwareBackend:      "linux_tpm2",
		KeyAlgorithm:         "ES256",
		RootPublicKeyPEM:     "-----BEGIN PUBLIC KEY-----\nSKKEY\n-----END PUBLIC KEY-----\n",
		KeyFingerprintSHA256: "sha256:" + strings.Repeat("b", 64),
		ProvisionedAt:        "2026-12-16T12:00:00Z",
		TPMAttestationKeyPEM: "-----BEGIN PUBLIC KEY-----\nAKKEY\n-----END PUBLIC KEY-----\n",
		TPMSKCertifyInfoB64:  "AQID",
		TPMSKCertifySigB64:   "BAUG",
		TPMEKCertPEM:         "-----BEGIN CERTIFICATE-----\nEKCERT\n-----END CERTIFICATE-----\n",
		ProvisionDurationMs:  85,
	}

	out.Reset()
	if err := uiJSON.RenderIdentityExport(linuxInfo, "json"); err != nil {
		t.Fatalf("RenderIdentityExport Linux JSON failed: %v", err)
	}
	var linuxMap map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &linuxMap); err != nil {
		t.Fatalf("unmarshal Linux identity export JSON: %v", err)
	}
	if linuxMap["tpm_attestation_key_pem"] == nil || linuxMap["tpm_sk_certify_info_b64"] != "AQID" || linuxMap["tpm_ek_cert_pem"] == nil {
		t.Fatalf("missing Linux TPM fields in JSON output: %v", linuxMap)
	}

	out.Reset()
	if err := uiText.RenderIdentityExport(linuxInfo, "text"); err != nil {
		t.Fatalf("RenderIdentityExport Linux text failed: %v", err)
	}
	if !strings.Contains(out.String(), "Attestation Key (AK):") || !strings.Contains(out.String(), "AKKEY") ||
		!strings.Contains(out.String(), "Endorsement Key Certificate (EK):") || !strings.Contains(out.String(), "EKCERT") ||
		!strings.Contains(out.String(), "TPM2_Certify") {
		t.Fatalf("missing Linux TPM sections in text output:\n%s", out.String())
	}

	// RenderStatus surfaces Simulated=true in both JSON and text output.
	out.Reset()
	if err := uiJSON.RenderStatus(StatusInfo{
		Runtime:         "linux-docker",
		RuntimeRunning:  true,
		PlatformDefault: "linux/amd64",
		NotaryState:     "hardware_ready",
		NotaryDetail:    "hardware notary ready",
		HardwareBackend: "linux_tpm2",
		Simulated:       true,
	}); err != nil {
		t.Fatalf("RenderStatus JSON failed: %v", err)
	}
	if !strings.Contains(out.String(), `"simulated":true`) {
		t.Fatalf("expected simulated:true in JSON status output, got %s", out.String())
	}

	out.Reset()
	if err := uiText.RenderStatus(StatusInfo{
		Runtime:         "linux-docker",
		RuntimeRunning:  true,
		PlatformDefault: "linux/amd64",
		NotaryState:     "hardware_ready",
		NotaryDetail:    "hardware notary ready",
		HardwareBackend: "linux_tpm2",
		Simulated:       true,
	}); err != nil {
		t.Fatalf("RenderStatus text failed: %v", err)
	}
	if !strings.Contains(out.String(), "Simulated") {
		t.Fatalf("expected Simulated warning in text status output, got:\n%s", out.String())
	}
}

func TestRenderSpecHash(t *testing.T) {
	info := SpecHashInfo{
		RepoRoot: "/repo/\x1b[31mevil\r\npath",
		Ref:      "main",
		Source:   "git_ref",
		Report: &spec.ParseReport{
			SchemaVersion:    spec.SchemaVersionV1,
			PolicyMode:       spec.PolicyModeAuto,
			FallbackMode:     spec.FallbackModeDispatch,
			Registry:         "ghcr.io",
			DispatchWorkflow: ".github/workflows/fallback.yml",
			Jobs: []spec.ParsedJob{
				{
					WorkflowPath: ".github/workflows/ci.yml",
					JobID:        "unit\x1b[2Jtest",
					MatrixLabel:  "go=1.26",
					CheckRunName: "semel / unit-test (go=1.26)",
					SecretTier:   spec.SecretTier1A,
					CISpecHash:   "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
					ImageDigest:  "golang@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
					Triggers: spec.WorkflowTriggers{
						PullRequest:      &spec.PullRequestTrigger{Enabled: true},
						WorkflowDispatch: &spec.DispatchTrigger{Enabled: true, HasSemelInputs: true},
					},
				},
				{
					WorkflowPath: ".github/workflows/ci.yml",
					JobID:        "hosted",
					SecretTier:   spec.SecretTierHostedOnly,
					Reasons:      []string{spec.ReasonContainerMissing},
				},
			},
			Summary: spec.CoverageSummary{
				TotalJobs:      2,
				EligibleTier1A: 1,
				HostedOnly:     1,
				ReasonCounts:   map[string]int{spec.ReasonContainerMissing: 1},
			},
		},
		TrustRoots: spec.TrustRootsReadiness{
			Status:         spec.TrustRootsStatusInvalid,
			Path:           spec.TrustRootsFilePath,
			Organization:   "acme\x1b[32m-org",
			TotalDevices:   1,
			ActiveDevices:  0,
			RevokedDevices: 1,
			Error:          "bad\x1b[31m\nentry",
		},
	}

	// 1. JSON mode: valid single-line JSON, zero ANSI escapes.
	var jsonBuf bytes.Buffer
	uiJSON := New(Options{Stdout: &jsonBuf, JSONMode: true, ForceTTYStdout: boolPtr(true)})
	if err := uiJSON.RenderSpecHash(info); err != nil {
		t.Fatalf("RenderSpecHash JSON: %v", err)
	}
	if strings.Count(strings.TrimRight(jsonBuf.String(), "\n"), "\n") != 0 {
		t.Fatalf("expected single-line JSON, got:\n%s", jsonBuf.String())
	}
	var decoded SpecHashInfo
	if err := json.Unmarshal(bytes.TrimSpace(jsonBuf.Bytes()), &decoded); err != nil {
		t.Fatalf("unmarshal SpecHashInfo: %v", err)
	}
	if decoded.Report.Summary.TotalJobs != 2 || decoded.TrustRoots.Status != spec.TrustRootsStatusInvalid {
		t.Fatalf("unexpected decoded JSON: %+v", decoded)
	}

	// 2. Plain / no-color mode: strips untrusted ANSI/control chars completely.
	var plainBuf bytes.Buffer
	uiPlain := New(Options{Stdout: &plainBuf, NoColor: true, ForceTTYStdout: boolPtr(true)})
	if err := uiPlain.RenderSpecHash(info); err != nil {
		t.Fatalf("RenderSpecHash plain: %v", err)
	}
	plain := plainBuf.String()
	if strings.Contains(plain, "\x1b") {
		t.Fatalf("expected all untrusted ESC bytes stripped in plain output, got %q", plain)
	}
	if !strings.Contains(plain, "workflow_dispatch(semel)") || !strings.Contains(plain, "CONTAINER_MISSING") {
		t.Fatalf("missing expected trigger/reason lines:\n%s", plain)
	}

	// 3. Colored TTY mode: emits our own ANSI styling while stripping untrusted control chars.
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	var ttyBuf bytes.Buffer
	uiTTY := New(Options{Stdout: &ttyBuf, ForceTTYStdout: boolPtr(true)})
	if err := uiTTY.RenderSpecHash(info); err != nil {
		t.Fatalf("RenderSpecHash TTY: %v", err)
	}
	if !strings.Contains(ttyBuf.String(), "\x1b[") {
		t.Fatalf("expected ANSI styling on interactive TTY")
	}
	if strings.Contains(ttyBuf.String(), "\x1b[2J") {
		t.Fatalf("untrusted clear-screen sequence leaked into TTY output")
	}

	// 4. PR vs non-PR breakdown and sanitized JobCondition line.
	info.Report.Jobs[0].JobCondition = "!(startsWith(github.head_ref, 'chore/'))\x1b[31m"
	var splitBuf bytes.Buffer
	uiSplit := New(Options{Stdout: &splitBuf, NoColor: true, ForceTTYStdout: boolPtr(true)})
	if err := uiSplit.RenderSpecHash(info); err != nil {
		t.Fatalf("RenderSpecHash split: %v", err)
	}
	splitOut := splitBuf.String()
	if !strings.Contains(splitOut, "1 PR · 1 non-PR") || !strings.Contains(splitOut, "1/1 PR jobs eligible") {
		t.Fatalf("expected PR vs non-PR coverage breakdown, got:\n%s", splitOut)
	}
	if !strings.Contains(splitOut, "if     !(startsWith(github.head_ref, 'chore/'))") || strings.Contains(splitOut, "\x1b") {
		t.Fatalf("expected sanitized job_condition line, got:\n%s", splitOut)
	}
}
