package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luke-moss-dev/semel/internal/clierr"
)

func TestValidateImageDigest(t *testing.T) {
	valid := "ghcr.io/acme/ci:v1@sha256:" + strings.Repeat("a", 64)
	if err := ValidateImageDigest(valid); err != nil {
		t.Fatalf("expected valid pinned digest, got %v", err)
	}

	invalidCases := []string{
		"",
		"alpine:latest",
		"ghcr.io/acme/ci@sha256:short",
		"ghcr.io/acme/ci@sha256:" + strings.Repeat("A", 64), // uppercase rejected
		"@sha256:" + strings.Repeat("0", 64),
		"-flag@sha256:" + strings.Repeat("a", 64),          // leading dash rejected
		" " + valid,                                        // untrimmed leading whitespace
		valid + "\n",                                       // untrimmed trailing whitespace
	}
	for _, img := range invalidCases {
		err := ValidateImageDigest(img)
		if err == nil {
			t.Fatalf("expected unpinned image %q to fail", img)
		}
		ce, ok := clierr.As(err)
		if !ok || ce.Code != clierr.CodeSandboxImageUnpinned || !ce.FallbackAllowed {
			t.Fatalf("unexpected error for %q: %+v", img, err)
		}
	}

	validSpec := "sha256:" + strings.Repeat("f", 64)
	if err := ValidateSpecHash(validSpec); err != nil {
		t.Fatalf("expected valid spec hash, got %v", err)
	}
	for _, badSpec := range []string{" " + validSpec, validSpec + " ", validSpec + "\n", "sha256:123"} {
		if err := ValidateSpecHash(badSpec); err == nil {
			t.Fatalf("expected invalid spec hash %q to fail", badSpec)
		}
	}
}

func TestValidateMountsBlocksForbiddenSocketsAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	symlinkToDocker := filepath.Join(dir, "alias.sock")
	if err := os.Symlink("/var/run/docker.sock", symlinkToDocker); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	// Symlinked parent directory pointing to /var/run where leaf does not exist on disk.
	symlinkParent := filepath.Join(dir, "run-alias")
	if err := os.Symlink("/var/run", symlinkParent); err != nil {
		t.Fatalf("create parent symlink: %v", err)
	}

	// Self-referential symlink loop exceeding 40 hops must fail closed.
	loopA := filepath.Join(dir, "loopA")
	loopB := filepath.Join(dir, "loopB")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatalf("create loopA: %v", err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatalf("create loopB: %v", err)
	}

	forbidden := []MountSpec{
		{Source: "/var/run/docker.sock", Target: "/var/run/docker.sock"},
		{Source: "/var/run//docker.sock", Target: "/tmp/sock"},
		{Source: "/private/var/run/docker.sock", Target: "/tmp/sock"},
		{Source: "/run/docker.sock", Target: "/tmp/sock"},
		{Source: "/run/podman/podman.sock", Target: "/tmp/sock"},
		{Source: "/run/user/1000/podman/podman.sock", Target: "/tmp/sock"},
		{Source: "/run/user/1000/docker.sock", Target: "/tmp/sock"},
		{Source: "/run/user/1000/podman", Target: "/tmp/podman"},
		{Source: "/run/user/1000", Target: "/tmp/user-dir"},
		{Source: "/run/user", Target: "/tmp/user"},
		{Source: "/private", Target: "/tmp/private"},
		{Source: "/run/semel/notary.sock", Target: "/tmp/sock"},
		{Source: "/var/run", Target: "/host-run"},
		{Source: "/run/semel", Target: "/host-notary"},
		{Source: symlinkToDocker, Target: "/tmp/sock"},
		{Source: filepath.Join(symlinkParent, "docker.sock"), Target: "/tmp/sock"},
		{Source: loopA, Target: "/tmp/loop"},
		{Source: "/tmp/cert.pem", Target: "/var/run/docker.sock"},
		{Source: "/tmp/cert.pem", Target: "/run/user/1000/podman/podman.sock"},
	}

	for _, m := range forbidden {
		err := ValidateMounts([]MountSpec{m})
		if err == nil {
			t.Fatalf("expected mount %+v to be forbidden", m)
		}
		ce, ok := clierr.As(err)
		if !ok || ce.Code != clierr.CodeSandboxDockerSockForbidden || ce.FallbackAllowed {
			t.Fatalf("expected hard-denied %s for %+v, got %+v", clierr.CodeSandboxDockerSockForbidden, m, err)
		}
	}

	malformed := []MountSpec{
		{Source: "/tmp/a,source=/var/run/docker.sock", Target: "/tmp/x"},
		{Source: "/tmp/a", Target: "/tmp/x,readonly=false"},
		{Source: "/tmp/a\x00b", Target: "/tmp/x"},
		{Source: "/tmp/a\nb", Target: "/tmp/x"},
		{Source: "/tmp/a", Target: "relative/path"},
		{Source: "relative/host/path", Target: "/tmp/x"},
		{Source: " /tmp/a", Target: "/tmp/x"},
		{Source: "", Target: "/tmp/x"},
		{Source: "/tmp/a", Target: ""},
	}
	for _, m := range malformed {
		err := ValidateMounts([]MountSpec{m})
		if err == nil {
			t.Fatalf("expected malformed mount %+v to fail", m)
		}
		ce, ok := clierr.As(err)
		if !ok || ce.Code != clierr.CodeSandboxInvalidSpec {
			t.Fatalf("expected %s for malformed mount %+v, got %+v", clierr.CodeSandboxInvalidSpec, m, err)
		}
	}

	allowed := []MountSpec{
		{Source: filepath.Join(dir, "ca.crt"), Target: "/etc/ssl/certs/semel-ca.crt", ReadOnly: true},
	}
	if err := ValidateMounts(allowed); err != nil {
		t.Fatalf("expected normal read-only cert mount to succeed, got %v", err)
	}
}
