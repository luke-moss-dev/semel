package sandbox

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/luke-moss-dev/semel/internal/clierr"
)

// SystemProbe abstracts host OS, architecture, macOS product version, Rosetta availability,
// and binary discovery so runtime/platform selection is deterministically testable cross-platform.
type SystemProbe interface {
	GOOS() string
	GOARCH() string
	MacOSProductVersion() (string, error)
	RosettaInstalled() bool
	LookPath(binary string) (string, error)
	BinaryOutput(ctx context.Context, binary string, args ...string) (string, error)
}

// HostProbe queries the live host operating system.
type HostProbe struct{}

// NewHostProbe returns a SystemProbe backed by the local workstation.
func NewHostProbe() HostProbe { return HostProbe{} }

func (HostProbe) GOOS() string   { return runtime.GOOS }
func (HostProbe) GOARCH() string { return runtime.GOARCH }

func (HostProbe) MacOSProductVersion() (string, error) {
	return hostMacOSProductVersion()
}

func (HostProbe) RosettaInstalled() bool {
	return hostRosettaInstalled()
}

func (HostProbe) LookPath(binary string) (string, error) {
	return exec.LookPath(binary)
}

func (HostProbe) BinaryOutput(ctx context.Context, binary string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, binary, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// RuntimeSelection describes the chosen local container runtime and any fallback notice.
type RuntimeSelection struct {
	Driver         RuntimeKind
	FallbackNotice string
}

// PlatformResolution describes the target Linux container platform and whether Rosetta translation is active.
type PlatformResolution struct {
	Platform     string
	UsingRosetta bool
}

// SelectRuntime applies Semel's deterministic runtime selection precedence:
//  1. Explicit SEMEL_RUNTIME override
//  2. macOS >= 26.0 on Apple Silicon with apple/container v1.0.0+ -> apple-container
//  3. macOS 14/15 or apple/container absent -> colima with fallback notice
//  4. Linux -> linux-docker if docker present, else linux-podman
func SelectRuntime(ctx context.Context, envOverride string, probe SystemProbe) (RuntimeSelection, error) {
	if probe == nil {
		probe = NewHostProbe()
	}

	override := strings.TrimSpace(envOverride)
	if override != "" {
		kind := RuntimeKind(override)
		if !ValidRuntimeKind(kind) {
			return RuntimeSelection{}, clierr.New(
				clierr.CodeRuntimeUnavailable,
				fmt.Sprintf("unsupported SEMEL_RUNTIME value %q", override),
				"Set SEMEL_RUNTIME to one of: apple-container, colima, linux-docker, linux-podman.",
			)
		}
		if err := ensureDriverBinaries(kind, probe); err != nil {
			return RuntimeSelection{}, err
		}
		return RuntimeSelection{Driver: kind}, nil
	}

	switch probe.GOOS() {
	case "darwin":
		return selectDarwinRuntime(ctx, probe)
	case "linux":
		return selectLinuxRuntime(probe)
	default:
		return RuntimeSelection{}, clierr.New(
			clierr.CodeRuntimeUnavailable,
			fmt.Sprintf("unsupported host operating system %q", probe.GOOS()),
			"Run semel on macOS Apple Silicon (macOS 14+) or Linux.",
		)
	}
}

func selectDarwinRuntime(ctx context.Context, probe SystemProbe) (RuntimeSelection, error) {
	if err := ctx.Err(); err != nil {
		return RuntimeSelection{}, err
	}
	verStr, verErr := probe.MacOSProductVersion()
	major, _, _ := parseSemver(verStr)

	fallbackReason := ""
	if probe.GOARCH() == "arm64" && verErr == nil && major >= 26 {
		if _, err := probe.LookPath("container"); err == nil {
			out, outErr := probe.BinaryOutput(ctx, "container", "--version")
			if ctxErr := ctx.Err(); ctxErr != nil {
				return RuntimeSelection{}, ctxErr
			}
			cMajor, _, cOk := parseSemver(out)
			if outErr == nil && cOk && cMajor >= 1 {
				return RuntimeSelection{Driver: RuntimeAppleContainer}, nil
			}
			fallbackReason = "apple/container CLI v1.0.0+ not detected"
		} else {
			fallbackReason = "apple/container binary not found"
		}
	} else if verErr != nil {
		fallbackReason = "unable to determine macOS product version"
	} else if probe.GOARCH() != "arm64" {
		fallbackReason = "non-Apple-Silicon macOS host"
	} else {
		fallbackReason = fmt.Sprintf("macOS %s precedes macOS 26", verStr)
	}

	if err := ensureDriverBinaries(RuntimeColima, probe); err != nil {
		remediation := "Install apple/container (`brew install container`) on macOS 26+ Apple Silicon, or install Colima (`brew install colima docker`)."
		if verErr == nil && major < 26 {
			remediation = "Install Colima and the Docker CLI (`brew install colima docker`) and run `colima start`."
		}
		return RuntimeSelection{}, clierr.New(
			clierr.CodeRuntimeUnavailable,
			"no supported macOS container runtime binary found (apple/container and colima are unavailable)",
			remediation,
		)
	}

	return RuntimeSelection{
		Driver:         RuntimeColima,
		FallbackNotice: fmt.Sprintf("falling back to colima (%s)", fallbackReason),
	}, nil
}

func selectLinuxRuntime(probe SystemProbe) (RuntimeSelection, error) {
	if _, err := probe.LookPath("docker"); err == nil {
		return RuntimeSelection{Driver: RuntimeLinuxDocker}, nil
	}
	if _, err := probe.LookPath("podman"); err == nil {
		return RuntimeSelection{Driver: RuntimeLinuxPodman}, nil
	}
	return RuntimeSelection{}, clierr.New(
		clierr.CodeRuntimeUnavailable,
		"no supported Linux OCI container runtime found (neither docker nor podman is installed)",
		"Install Docker (`docker`) or Podman (`podman`) and start its daemon service.",
	)
}

func ensureDriverBinaries(kind RuntimeKind, probe SystemProbe) error {
	switch kind {
	case RuntimeAppleContainer:
		if _, err := probe.LookPath("container"); err != nil {
			return clierr.New(
				clierr.CodeRuntimeUnavailable,
				"apple/container CLI binary `container` not found in PATH",
				"Install apple/container (`brew install container`) on macOS 26+ Apple Silicon and run `container system start`.",
			)
		}
	case RuntimeColima:
		if _, err := probe.LookPath("colima"); err != nil {
			return clierr.New(
				clierr.CodeRuntimeUnavailable,
				"colima binary not found in PATH",
				"Install Colima and Docker CLI (`brew install colima docker`) and run `colima start`.",
			)
		}
		if _, err := probe.LookPath("docker"); err != nil {
			return clierr.New(
				clierr.CodeRuntimeUnavailable,
				"docker CLI binary not found in PATH for colima runtime",
				"Install the Docker CLI (`brew install docker`) alongside Colima.",
			)
		}
	case RuntimeLinuxDocker:
		if _, err := probe.LookPath("docker"); err != nil {
			return clierr.New(
				clierr.CodeRuntimeUnavailable,
				"docker binary not found in PATH",
				"Install Docker and start the daemon (`sudo systemctl start docker`).",
			)
		}
	case RuntimeLinuxPodman:
		if _, err := probe.LookPath("podman"); err != nil {
			return clierr.New(
				clierr.CodeRuntimeUnavailable,
				"podman binary not found in PATH",
				"Install Podman and start the user socket (`systemctl --user start podman.socket`).",
			)
		}
	}
	return nil
}

// DefaultPlatform returns the native Linux container platform for the current host.
func DefaultPlatform(probe SystemProbe) string {
	if probe == nil {
		probe = NewHostProbe()
	}
	switch probe.GOARCH() {
	case "arm64":
		return "linux/arm64"
	default:
		return "linux/amd64"
	}
}

// ResolvePlatform validates the target container platform against host architecture and
// macOS Rosetta availability rules (supported on macOS 14 through 27, rejected on macOS 28+).
func ResolvePlatform(requested string, probe SystemProbe) (PlatformResolution, error) {
	if probe == nil {
		probe = NewHostProbe()
	}
	platform := strings.TrimSpace(requested)
	if platform == "" {
		platform = DefaultPlatform(probe)
	}
	if platform != "linux/arm64" && platform != "linux/amd64" {
		return PlatformResolution{}, clierr.New(
			clierr.CodeRuntimeArchUnsupported,
			fmt.Sprintf("unsupported container platform %q", platform),
			"Use `linux/arm64` or `linux/amd64`.",
		)
	}

	if probe.GOOS() == "darwin" && probe.GOARCH() == "amd64" && platform == "linux/arm64" {
		return PlatformResolution{}, clierr.New(
			clierr.CodeRuntimeArchUnsupported,
			"linux/arm64 container execution is unsupported on Intel (amd64) macOS hosts",
			"Pin a native `linux/amd64` container digest or fall back to hosted CI.",
		)
	}

	if probe.GOOS() == "darwin" && probe.GOARCH() == "arm64" && platform == "linux/amd64" {
		verStr, err := probe.MacOSProductVersion()
		if err != nil {
			return PlatformResolution{}, clierr.New(
				clierr.CodeRuntimeArchUnsupported,
				"unable to determine macOS product version to validate Rosetta linux/amd64 support",
				"Use a native `linux/arm64` pinned image digest or fall back to hosted CI.",
			).WithCause(err)
		}
		major, _, ok := parseSemver(verStr)
		if !ok {
			return PlatformResolution{}, clierr.New(
				clierr.CodeRuntimeArchUnsupported,
				fmt.Sprintf("unparseable macOS product version %q", verStr),
				"Use a native `linux/arm64` pinned image digest or fall back to hosted CI.",
			)
		}
		if major >= 28 {
			return PlatformResolution{}, clierr.New(
				clierr.CodeRuntimeArchUnsupported,
				fmt.Sprintf("linux/amd64 containers require Rosetta 2, which is unavailable on macOS %s (macOS 28+)", verStr),
				"Pin a multi-arch or native `linux/arm64` container digest, or let hosted CI execute this job.",
			)
		}
		if major < 14 || !probe.RosettaInstalled() {
			return PlatformResolution{}, clierr.New(
				clierr.CodeRuntimeArchUnsupported,
				fmt.Sprintf("linux/amd64 container execution on Apple Silicon macOS %s requires Rosetta for Linux, which is not installed", verStr),
				"Install Rosetta (`softwareupdate --install-rosetta --agree-to-license`) or pin a native `linux/arm64` container digest.",
			)
		}
		return PlatformResolution{
			Platform:     platform,
			UsingRosetta: true,
		}, nil
	}

	return PlatformResolution{
		Platform:     platform,
		UsingRosetta: false,
	}, nil
}

// RosettaAVX2Hint returns a targeted remediation diagnostic when a Rosetta-translated
// linux/amd64 container terminates with exit code 132 (128 + SIGILL).
func RosettaAVX2Hint(res PlatformResolution, exitCode int) string {
	if !res.UsingRosetta || exitCode != 132 {
		return ""
	}
	return "Container exited with status 132 (SIGILL) under Rosetta 2 linux/amd64 translation, which typically indicates an unsupported AVX/AVX2 CPU instruction. Pin a multi-arch or native linux/arm64 image digest, or fall back to hosted CI."
}

var semverPattern = regexp.MustCompile(`(\d+)(?:\.(\d+))?(?:\.(\d+))?`)

func parseSemver(input string) (major, minor int, ok bool) {
	m := semverPattern.FindStringSubmatch(input)
	if len(m) < 2 {
		return 0, 0, false
	}
	maj, err1 := strconv.Atoi(m[1])
	if err1 != nil {
		return 0, 0, false
	}
	var min int
	if m[2] != "" {
		var err2 error
		min, err2 = strconv.Atoi(m[2])
		if err2 != nil {
			return 0, 0, false
		}
	}
	return maj, min, true
}
