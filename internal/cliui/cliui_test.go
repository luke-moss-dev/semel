package cliui

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/luke-moss-dev/semel/internal/clierr"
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
	})
	assertSymmetricBox(t, "RenderRunSummary", buf.String())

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
