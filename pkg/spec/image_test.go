package spec

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeImageDigest(t *testing.T) {
	digestUpper := "SHA256:" + strings.Repeat("AB", 32)
	digestLower := "sha256:" + strings.Repeat("ab", 32)

	valid := []struct {
		in   string
		want string
	}{
		{"golang:1.26@" + digestUpper, "golang@" + digestLower},
		{"golang@" + digestLower, "golang@" + digestLower},
		{"GHCR.IO/Acme-Org/Service_Img:v1.2.3@" + digestUpper, "ghcr.io/acme-org/service_img@" + digestLower},
		{"localhost:5000/team/runner:latest@" + digestLower, "localhost:5000/team/runner@" + digestLower},
		{"localhost:5000/team/runner@" + digestLower, "localhost:5000/team/runner@" + digestLower},
		{"registry.internal:8443/ci/go-base@" + digestUpper, "registry.internal:8443/ci/go-base@" + digestLower},
	}

	for _, tc := range valid {
		got, err := NormalizeImageDigest(tc.in)
		if err != nil {
			t.Fatalf("NormalizeImageDigest(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("NormalizeImageDigest(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"   ",
		"golang:1.26",
		"golang:latest",
		"golang@sha256:short",
		"golang@sha512:" + strings.Repeat("a", 128),
		"golang@sha256:" + strings.Repeat("z", 64),
		"@sha256:" + strings.Repeat("a", 64),
		"golang:1.26@sha256:" + strings.Repeat("a", 64) + "@extra",
		"golang 1.26@sha256:" + strings.Repeat("a", 64),
		"/leading/slash@sha256:" + strings.Repeat("a", 64),
		"bad//path@sha256:" + strings.Repeat("a", 64),
		"a..b/img@sha256:" + strings.Repeat("a", 64),
		".../img@sha256:" + strings.Repeat("a", 64),
		":5000/img@sha256:" + strings.Repeat("a", 64),
		"localhost:0/img@sha256:" + strings.Repeat("a", 64),
		"localhost:080/img@sha256:" + strings.Repeat("a", 64),
		"localhost:99999/img@sha256:" + strings.Repeat("a", 64),
		"-bad.host/img@sha256:" + strings.Repeat("a", 64),
	}

	for _, in := range invalid {
		if got, err := NormalizeImageDigest(in); err == nil {
			t.Fatalf("NormalizeImageDigest(%q) succeeded with %q, want error", in, got)
		} else if !errors.Is(err, ErrInvalidImageRef) {
			t.Fatalf("NormalizeImageDigest(%q) error %v does not wrap ErrInvalidImageRef", in, err)
		}
	}
}
