package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/luke-moss-dev/semel/internal/clierr"
)

// RuntimeKind identifies the concrete local container runtime driver.
type RuntimeKind string

const (
	RuntimeAppleContainer RuntimeKind = "apple-container"
	RuntimeColima         RuntimeKind = "colima"
	RuntimeLinuxDocker    RuntimeKind = "linux-docker"
	RuntimeLinuxPodman    RuntimeKind = "linux-podman"
)

// HashAlgorithm values reported by SnapshotDigest and ExecResult.
const (
	HashAlgorithmGitSHA1   = "git-sha1"
	HashAlgorithmGitSHA256 = "git-sha256"
)

// Default sandbox resource and path bounds.
const (
	DefaultSnapshotMaxBytes  int64 = 2 * 1024 * 1024 * 1024 // 2 GiB
	DefaultMaxConcurrentRuns       = 2
	DefaultRunTimeout              = 15 * time.Minute
	DefaultWorkdir                 = "/workspace"
)

// ValidRuntimeKind reports whether k is one of the supported runtime identifiers.
func ValidRuntimeKind(k RuntimeKind) bool {
	switch k {
	case RuntimeAppleContainer, RuntimeColima, RuntimeLinuxDocker, RuntimeLinuxPodman:
		return true
	default:
		return false
	}
}

// StartHintFor returns the operator start command for a stopped runtime daemon.
func StartHintFor(k RuntimeKind) string {
	switch k {
	case RuntimeAppleContainer:
		return "Run `container system start` and retry."
	case RuntimeColima:
		return "Run `colima start` and retry."
	case RuntimeLinuxDocker:
		return "Run `sudo systemctl start docker` and retry."
	case RuntimeLinuxPodman:
		return "Run `systemctl --user start podman.socket` and retry."
	default:
		return "Start the configured container runtime daemon and retry."
	}
}

// SnapshotOptions configures workspace snapshot capture limits.
type SnapshotOptions struct {
	MaxBytes int64
}

// SnapshotDigest summarizes a finalized workspace snapshot after tar streaming completes.
type SnapshotDigest struct {
	TreeSHA           string
	HashAlgorithm     string
	TotalBytes        int64
	FileCount         int
	CaptureDurationMs int64
}

// SnapshotStream streams an uncompressed deterministic POSIX tar once while computing
// the Git-compatible tree SHA. Result blocks until TarStream finishes or errors.
type SnapshotStream struct {
	TarStream io.ReadCloser

	done   chan struct{}
	once   sync.Once
	digest SnapshotDigest
	err    error
}

// NewSnapshotStream constructs a SnapshotStream paired with a completion setter.
func NewSnapshotStream(r io.ReadCloser) (*SnapshotStream, func(SnapshotDigest, error)) {
	s := &SnapshotStream{
		TarStream: r,
		done:      make(chan struct{}),
	}
	finish := func(d SnapshotDigest, err error) {
		s.once.Do(func() {
			s.digest = d
			s.err = err
			close(s.done)
		})
	}
	return s, finish
}

// Result blocks until the tar stream reaches EOF or fails, returning the finalized digest.
func (s *SnapshotStream) Result() (SnapshotDigest, error) {
	if s == nil {
		return SnapshotDigest{}, clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			"snapshot stream is nil",
			"Retry the run from a valid Git repository.",
		)
	}
	<-s.done
	return s.digest, s.err
}

// RuntimeHealth describes the readiness of a detected container runtime.
type RuntimeHealth struct {
	Driver           RuntimeKind
	Running          bool
	Version          string
	RosettaAvailable bool
	ProbeDurationMs  int64
	StartHint        string
}

// MountSpec configures an explicit extra bind mount (validated against forbidden host sockets).
type MountSpec struct {
	Source   string
	Target   string
	ReadOnly bool
}

// NetworkConfig defines container networking parameters, including future egress hooks.
type NetworkConfig struct {
	SubnetCIDR   string
	InternalOnly bool
	DNSServers   []string
}

// ExecSpec describes a single pinned container execution against a workspace snapshot.
type ExecSpec struct {
	ImageDigest string
	Platform    string
	Command     []string
	Workdir     string
	Env         map[string]string
	Timeout     time.Duration
	Network     NetworkConfig
	ExtraMounts []MountSpec
	Stdout      io.Writer
	Stderr      io.Writer
}

// ExecResult reports the completed container execution outcome and snapshot metadata.
type ExecResult struct {
	ExitCode            int
	TreeSHA             string
	HashAlgorithm       string
	SnapshotBytes       int64
	SnapshotFiles       int
	StartedAt           time.Time
	FinishedAt          time.Time
	SnapshotDurationMs  int64
	ContainerDurationMs int64
	PlatformExecuted    string
	RuntimeDriver       RuntimeKind
}

// Snapshotter captures a Git workspace into an immutable deterministic tar stream and tree hash.
type Snapshotter interface {
	Capture(ctx context.Context, repoRoot string, opts SnapshotOptions) (*SnapshotStream, error)
}

// ContainerRuntime executes pinned Linux containers against immutable container-local snapshots.
type ContainerRuntime interface {
	Name() RuntimeKind
	Probe(ctx context.Context) (RuntimeHealth, error)
	EnsureNetwork(ctx context.Context, cfg NetworkConfig) (networkID string, err error)
	RunSnapshot(ctx context.Context, snap *SnapshotStream, spec ExecSpec) (*ExecResult, error)
}

var (
	pinnedImagePattern = regexp.MustCompile(`^[^\s@]+@sha256:[0-9a-f]{64}$`)
	specHashPattern    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ValidateImageDigest enforces immutable @sha256:<64-hex> image digest pinning,
// rejecting leading dashes (flag injection) and untrimmed whitespace.
func ValidateImageDigest(image string) error {
	if image != strings.TrimSpace(image) || strings.HasPrefix(image, "-") || !pinnedImagePattern.MatchString(image) {
		return clierr.New(
			clierr.CodeSandboxImageUnpinned,
			fmt.Sprintf("container image %q must be pinned to an immutable @sha256:<64-hex> digest", image),
			"Resolve the image digest (for example, `docker buildx imagetools inspect <image>`) and pass `--image <repo>@sha256:<64-hex>`.",
		)
	}
	return nil
}

// ValidateSpecHash enforces the sha256:<64-hex> format without leading or trailing whitespace.
func ValidateSpecHash(specHash string) error {
	if specHash != strings.TrimSpace(specHash) || !specHashPattern.MatchString(specHash) {
		return clierr.New(
			clierr.CodeSandboxInvalidSpec,
			fmt.Sprintf("spec hash %q must match sha256:<64-hex>", specHash),
			"Supply `--spec-hash sha256:<64-lowercase-hex-chars>`.",
		)
	}
	return nil
}

// ValidateSubnetCIDR validates an optional IPv4/IPv6 CIDR network override.
func ValidateSubnetCIDR(cidr string) error {
	if strings.TrimSpace(cidr) == "" {
		return nil
	}
	if _, _, err := net.ParseCIDR(strings.TrimSpace(cidr)); err != nil {
		return clierr.New(
			clierr.CodeSandboxInvalidSpec,
			fmt.Sprintf("invalid container subnet CIDR %q", cidr),
			"Set SEMEL_CONTAINER_SUBNET to a valid CIDR such as 10.89.0.0/24.",
		).WithCause(err)
	}
	return nil
}

// Forbidden host socket paths that must never be mounted into attested containers.
var forbiddenSocketPaths = []string{
	"/var/run/docker.sock",
	"/run/docker.sock",
	"/run/podman/podman.sock",
	"/run/semel/notary.sock",
}

// Ancestor directories whose direct mount would expose one of the forbidden sockets.
var forbiddenSocketAncestors = map[string]struct{}{
	"/":           {},
	"/private":    {},
	"/var":        {},
	"/var/run":    {},
	"/run":        {},
	"/run/podman": {},
	"/run/semel":  {},
	"/run/user":   {},
}

const maxMountSymlinkHops = 40

// ValidateMounts refuses malformed mounts (CSV option injection via commas, control characters,
// empty/relative targets) and any mount targeting a forbidden host container or notary socket,
// including rootless Podman sockets, cleaned paths, macOS /private/var aliases, symlinked parent
// directories, symlink loops (> 40 hops), or socket parent directories.
func ValidateMounts(mounts []MountSpec) error {
	for _, m := range mounts {
		if m.Source == "" || m.Target == "" {
			return clierr.New(
				clierr.CodeSandboxInvalidSpec,
				fmt.Sprintf("mount specification %q -> %q must specify non-empty source and target paths", m.Source, m.Target),
				"Pass mounts with non-empty source and absolute container target paths.",
			)
		}
		if containsForbiddenMountChars(m.Source) || containsForbiddenMountChars(m.Target) {
			return clierr.New(
				clierr.CodeSandboxInvalidSpec,
				fmt.Sprintf("mount specification %q -> %q contains prohibited delimiter or control characters", m.Source, m.Target),
				"Remove commas, NUL bytes, and newlines from mount source and target paths.",
			)
		}
		if m.Source != strings.TrimSpace(m.Source) || !filepath.IsAbs(m.Source) {
			return clierr.New(
				clierr.CodeSandboxInvalidSpec,
				fmt.Sprintf("mount source %q must be a clean absolute host path", m.Source),
				"Pass mounts with clean absolute host source paths without leading or trailing whitespace.",
			)
		}
		if m.Target != strings.TrimSpace(m.Target) || !strings.HasPrefix(m.Target, "/") {
			return clierr.New(
				clierr.CodeSandboxInvalidSpec,
				fmt.Sprintf("mount target %q must be a clean absolute path inside the container", m.Target),
				"Use an absolute container target path such as `/etc/ssl/certs/custom.crt`.",
			)
		}

		srcCandidates, err := expandMountCandidates(m.Source)
		if err != nil {
			return clierr.NewNoFallback(
				clierr.CodeSandboxDockerSockForbidden,
				fmt.Sprintf("unable to safely resolve mount source %q: %v", m.Source, err),
				"Use a clean, non-looping host path that does not resolve to a container or notary socket.",
			).WithCause(err)
		}
		for _, candidate := range srcCandidates {
			if isForbiddenSocketOrAncestor(candidate) {
				return clierr.NewNoFallback(
					clierr.CodeSandboxDockerSockForbidden,
					fmt.Sprintf("refusing forbidden host socket mount %q -> %q", m.Source, m.Target),
					"Remove all mounts targeting host container or notary sockets (/var/run/docker.sock, /run/docker.sock, /run/podman/podman.sock, /run/user/*/podman/podman.sock, /run/semel/notary.sock).",
				)
			}
		}

		dstCandidates, err := expandMountCandidates(m.Target)
		if err != nil {
			return clierr.NewNoFallback(
				clierr.CodeSandboxDockerSockForbidden,
				fmt.Sprintf("unable to safely resolve mount target %q: %v", m.Target, err),
				"Use a clean absolute container target path.",
			).WithCause(err)
		}
		for _, candidate := range dstCandidates {
			if isForbiddenSocketExact(candidate) {
				return clierr.NewNoFallback(
					clierr.CodeSandboxDockerSockForbidden,
					fmt.Sprintf("refusing mount onto forbidden socket target %q", m.Target),
					"Remove mounts targeting container or notary socket paths.",
				)
			}
		}
	}
	return nil
}

func containsForbiddenMountChars(s string) bool {
	return strings.ContainsAny(s, ",\x00\r\n")
}

func configuredNotarySocketPath() string {
	raw := strings.TrimSpace(os.Getenv("SEMEL_NOTARY_SOCKET"))
	if raw == "" || !filepath.IsAbs(raw) {
		return ""
	}
	return normalizeDarwinPrivatePrefix(raw)
}

func isForbiddenSocketExact(cleanPath string) bool {
	norm := normalizeDarwinPrivatePrefix(cleanPath)
	for _, forbidden := range forbiddenSocketPaths {
		if norm == forbidden {
			return true
		}
	}
	if custom := configuredNotarySocketPath(); custom != "" && norm == custom {
		return true
	}
	// Rootless Podman socket: /run/user/<uid>/podman/podman.sock
	// Rootless Docker socket: /run/user/<uid>/docker.sock
	parts := strings.Split(norm, "/")
	if len(parts) == 6 && parts[0] == "" && parts[1] == "run" && parts[2] == "user" && parts[3] != "" && parts[4] == "podman" && parts[5] == "podman.sock" {
		return true
	}
	if len(parts) == 5 && parts[0] == "" && parts[1] == "run" && parts[2] == "user" && parts[3] != "" && parts[4] == "docker.sock" {
		return true
	}
	return false
}

func isForbiddenSocketOrAncestor(cleanPath string) bool {
	norm := normalizeDarwinPrivatePrefix(cleanPath)
	if isForbiddenSocketExact(norm) {
		return true
	}
	if _, blocked := forbiddenSocketAncestors[norm]; blocked {
		return true
	}
	if custom := configuredNotarySocketPath(); custom != "" && norm == filepath.ToSlash(filepath.Dir(custom)) {
		return true
	}
	// Rootless socket ancestor directories: /run/user/<uid> and /run/user/<uid>/podman
	parts := strings.Split(norm, "/")
	if len(parts) == 4 && parts[0] == "" && parts[1] == "run" && parts[2] == "user" && parts[3] != "" {
		return true
	}
	if len(parts) == 5 && parts[0] == "" && parts[1] == "run" && parts[2] == "user" && parts[3] != "" && parts[4] == "podman" {
		return true
	}
	return false
}

func normalizeDarwinPrivatePrefix(p string) string {
	cleaned := filepath.ToSlash(filepath.Clean(p))
	if cleaned == "/private/var" || strings.HasPrefix(cleaned, "/private/var/") {
		return strings.TrimPrefix(cleaned, "/private")
	}
	return cleaned
}

// expandMountCandidates returns cleaned forms of rawPath plus component-by-component
// symlink-resolved paths (resolving existing symlinked parent prefixes even when the leaf
// does not exist on disk, and failing closed when symlink depth exceeds maxMountSymlinkHops).
func expandMountCandidates(rawPath string) ([]string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return nil, nil
	}
	seen := make(map[string]struct{}, 8)
	var out []string
	add := func(p string) {
		if p == "" {
			return
		}
		c := filepath.ToSlash(filepath.Clean(p))
		if _, ok := seen[c]; !ok {
			seen[c] = struct{}{}
			out = append(out, c)
		}
	}

	cleaned := filepath.Clean(trimmed)
	add(cleaned)

	absPath := cleaned
	if !filepath.IsAbs(absPath) {
		if a, err := filepath.Abs(absPath); err == nil {
			absPath = a
			add(absPath)
		}
	}

	resolved, intermediates, err := resolvePathComponents(absPath, maxMountSymlinkHops)
	if err != nil {
		return nil, err
	}
	for _, p := range intermediates {
		add(p)
	}
	add(resolved)
	return out, nil
}

// resolvePathComponents walks an absolute path component-by-component, resolving any
// symlinked ancestor or leaf components that exist on disk while preserving any non-existent
// trailing suffix lexically. Fails closed if symlink hops exceed maxHops.
func resolvePathComponents(absPath string, maxHops int) (string, []string, error) {
	clean := filepath.Clean(absPath)
	if !filepath.IsAbs(clean) {
		return clean, nil, nil
	}

	var intermediates []string
	resolved := "/"
	queue := splitPathSegments(clean)
	hops := 0

	for len(queue) > 0 {
		seg := queue[0]
		queue = queue[1:]

		switch seg {
		case "", ".":
			continue
		case "..":
			resolved = filepath.Dir(resolved)
			continue
		}

		candidate := filepath.Join(resolved, seg)
		fi, err := os.Lstat(candidate)
		if err != nil {
			if os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR) {
				// Leaf or deeper parent does not exist on disk; finish remaining segments lexically.
				rest := append([]string{candidate}, queue...)
				resolved = filepath.Clean(filepath.Join(rest...))
				return resolved, intermediates, nil
			}
			// Fail closed on unexpected stat errors (e.g., ELOOP or permission denial).
			return "", nil, err
		}

		if fi.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxHops {
				return "", nil, fmt.Errorf("symlink resolution depth exceeded %d hops", maxHops)
			}
			target, err := os.Readlink(candidate)
			if err != nil {
				return "", nil, err
			}
			var combined string
			if filepath.IsAbs(target) {
				combined = filepath.Clean(filepath.Join(append([]string{target}, queue...)...))
				intermediates = append(intermediates, combined)
				resolved = "/"
				queue = append(splitPathSegments(target), queue...)
			} else {
				combined = filepath.Clean(filepath.Join(append([]string{resolved, target}, queue...)...))
				intermediates = append(intermediates, combined)
				queue = append(splitPathSegments(target), queue...)
			}
			continue
		}

		resolved = candidate
	}

	return resolved, intermediates, nil
}

func splitPathSegments(p string) []string {
	trimmed := strings.TrimPrefix(filepath.ToSlash(p), "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}
