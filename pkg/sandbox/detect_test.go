package sandbox

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/luke-moss-dev/semel/internal/clierr"
)

type fakeProbe struct {
	goos        string
	goarch      string
	macVer      string
	macVerErr   error
	rosetta     bool
	binaries    map[string]string // bin -> version output
	binErrs     map[string]error
}

func (f fakeProbe) GOOS() string   { return f.goos }
func (f fakeProbe) GOARCH() string { return f.goarch }
func (f fakeProbe) MacOSProductVersion() (string, error) {
	return f.macVer, f.macVerErr
}
func (f fakeProbe) RosettaInstalled() bool { return f.rosetta }
func (f fakeProbe) LookPath(bin string) (string, error) {
	if _, ok := f.binaries[bin]; ok {
		return "/usr/local/bin/" + bin, nil
	}
	return "", errors.New("not found")
}
func (f fakeProbe) BinaryOutput(_ context.Context, bin string, _ ...string) (string, error) {
	if err, ok := f.binErrs[bin]; ok {
		return "", err
	}
	if out, ok := f.binaries[bin]; ok {
		return out, nil
	}
	return "", errors.New("not found")
}

func TestSelectRuntimePrecedenceAcrossOSVersions(t *testing.T) {
	ctx := context.Background()

	t.Run("macos26_arm64_selects_apple_container", func(t *testing.T) {
		p := fakeProbe{
			goos:   "darwin",
			goarch: "arm64",
			macVer: "26.0.1",
			binaries: map[string]string{
				"container": "container CLI version 1.7.1",
				"colima":    "colima version 0.10.3",
				"docker":    "Docker version 27.0.0",
			},
		}
		sel, err := SelectRuntime(ctx, "", p)
		if err != nil {
			t.Fatalf("SelectRuntime failed: %v", err)
		}
		if sel.Driver != RuntimeAppleContainer || sel.FallbackNotice != "" {
			t.Fatalf("expected apple-container without fallback, got %+v", sel)
		}
	})

	t.Run("macos15_falls_back_to_colima_with_notice", func(t *testing.T) {
		p := fakeProbe{
			goos:   "darwin",
			goarch: "arm64",
			macVer: "15.4.1",
			binaries: map[string]string{
				"colima": "colima version 0.10.3",
				"docker": "Docker version 27.0.0",
			},
		}
		sel, err := SelectRuntime(ctx, "", p)
		if err != nil {
			t.Fatalf("SelectRuntime failed: %v", err)
		}
		if sel.Driver != RuntimeColima || !strings.Contains(sel.FallbackNotice, "falling back to colima") {
			t.Fatalf("expected colima fallback with notice, got %+v", sel)
		}
	})

	t.Run("macos27_missing_container_falls_back_to_colima", func(t *testing.T) {
		p := fakeProbe{
			goos:   "darwin",
			goarch: "arm64",
			macVer: "27.2.1",
			binaries: map[string]string{
				"colima": "colima version 0.10.3",
				"docker": "Docker version 27.0.0",
			},
		}
		sel, err := SelectRuntime(ctx, "", p)
		if err != nil {
			t.Fatalf("SelectRuntime failed: %v", err)
		}
		if sel.Driver != RuntimeColima || !strings.Contains(sel.FallbackNotice, "falling back to colima") {
			t.Fatalf("expected colima fallback notice, got %+v", sel)
		}
	})

	t.Run("linux_prefers_docker_then_podman", func(t *testing.T) {
		pDocker := fakeProbe{
			goos:     "linux",
			goarch:   "amd64",
			binaries: map[string]string{"docker": "27.0.0", "podman": "5.0.0"},
		}
		sel, err := SelectRuntime(ctx, "", pDocker)
		if err != nil || sel.Driver != RuntimeLinuxDocker {
			t.Fatalf("expected linux-docker, got %+v (err=%v)", sel, err)
		}

		pPodman := fakeProbe{
			goos:     "linux",
			goarch:   "arm64",
			binaries: map[string]string{"podman": "5.0.0"},
		}
		sel, err = SelectRuntime(ctx, "", pPodman)
		if err != nil || sel.Driver != RuntimeLinuxPodman {
			t.Fatalf("expected linux-podman, got %+v (err=%v)", sel, err)
		}
	})

	t.Run("explicit_override_and_invalid_override", func(t *testing.T) {
		p := fakeProbe{
			goos:     "darwin",
			goarch:   "arm64",
			macVer:   "27.2.1",
			binaries: map[string]string{"container": "1.7.1", "colima": "0.10.3", "docker": "27.0.0"},
		}
		sel, err := SelectRuntime(ctx, "colima", p)
		if err != nil || sel.Driver != RuntimeColima {
			t.Fatalf("expected explicit colima override, got %+v (err=%v)", sel, err)
		}

		_, err = SelectRuntime(ctx, "invalid-rt", p)
		ce, ok := clierr.As(err)
		if !ok || ce.Code != clierr.CodeRuntimeUnavailable {
			t.Fatalf("expected %s on invalid override, got %+v", clierr.CodeRuntimeUnavailable, err)
		}
	})
}

func TestResolvePlatformAndRosettaPolicy(t *testing.T) {
	// Default on Apple Silicon macOS is linux/arm64.
	p27 := fakeProbe{goos: "darwin", goarch: "arm64", macVer: "27.2.1", rosetta: true}
	res, err := ResolvePlatform("", p27)
	if err != nil || res.Platform != "linux/arm64" || res.UsingRosetta {
		t.Fatalf("expected native linux/arm64 default, got %+v (err=%v)", res, err)
	}

	// macOS 14-27 with Rosetta installed allows linux/amd64 and emits AVX2 hint on exit 132.
	res, err = ResolvePlatform("linux/amd64", p27)
	if err != nil || res.Platform != "linux/amd64" || !res.UsingRosetta {
		t.Fatalf("expected Rosetta linux/amd64 allowed on macOS 27, got %+v (err=%v)", res, err)
	}
	if hint := RosettaAVX2Hint(res, 132); !strings.Contains(hint, "AVX2") {
		t.Fatalf("expected AVX2 hint on exit 132, got %q", hint)
	}
	if hint := RosettaAVX2Hint(res, 1); hint != "" {
		t.Fatalf("expected empty hint on exit 1, got %q", hint)
	}

	// macOS 27 without Rosetta rejects linux/amd64.
	pNoRosetta := fakeProbe{goos: "darwin", goarch: "arm64", macVer: "27.2.1", rosetta: false}
	_, err = ResolvePlatform("linux/amd64", pNoRosetta)
	if ce, ok := clierr.As(err); !ok || ce.Code != clierr.CodeRuntimeArchUnsupported {
		t.Fatalf("expected %s when Rosetta missing, got %+v", clierr.CodeRuntimeArchUnsupported, err)
	}

	// macOS 28+ always rejects linux/amd64 even if Rosetta flag were true.
	p28 := fakeProbe{goos: "darwin", goarch: "arm64", macVer: "28", rosetta: true}
	_, err = ResolvePlatform("linux/amd64", p28)
	if ce, ok := clierr.As(err); !ok || ce.Code != clierr.CodeRuntimeArchUnsupported {
		t.Fatalf("expected %s on macOS 28+, got %+v", clierr.CodeRuntimeArchUnsupported, err)
	}

	// Single-major version string "26" parses cleanly.
	p26Short := fakeProbe{
		goos:     "darwin",
		goarch:   "arm64",
		macVer:   "26",
		binaries: map[string]string{"container": "1"},
	}
	sel, err := SelectRuntime(context.Background(), "", p26Short)
	if err != nil || sel.Driver != RuntimeAppleContainer {
		t.Fatalf("expected apple-container for single-major version strings, got %+v (err=%v)", sel, err)
	}

	// Intel macOS rejects linux/arm64.
	pIntel := fakeProbe{goos: "darwin", goarch: "amd64", macVer: "15.4"}
	_, err = ResolvePlatform("linux/arm64", pIntel)
	if ce, ok := clierr.As(err); !ok || ce.Code != clierr.CodeRuntimeArchUnsupported {
		t.Fatalf("expected %s for linux/arm64 on darwin/amd64, got %+v", clierr.CodeRuntimeArchUnsupported, err)
	}

	// Cancelled context propagates immediately from SelectRuntime.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := SelectRuntime(cctx, "", p26Short); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled propagation, got %v", err)
	}
}
