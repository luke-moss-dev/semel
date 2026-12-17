package spec

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	ociTagPattern           = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	dnsLabelPattern         = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	ociRepoComponentPattern = regexp.MustCompile(`^[a-z0-9]+(([._]|__|[-]+)[a-z0-9]+)*$`)
)

// validateRegistryHostPort enforces valid DNS-label registry hostnames and
// optional TCP ports in the range 1..65535 (no consecutive dots, empty host,
// leading-zero port, or out-of-range port).
func validateRegistryHostPort(hostPort string) bool {
	if hostPort == "" {
		return false
	}
	host := hostPort
	if colonIdx := strings.IndexByte(hostPort, ':'); colonIdx != -1 {
		if strings.IndexByte(hostPort[colonIdx+1:], ':') != -1 {
			return false
		}
		host = hostPort[:colonIdx]
		portStr := hostPort[colonIdx+1:]
		if len(portStr) == 0 || len(portStr) > 5 || portStr[0] == '0' {
			return false
		}
		for i := 0; i < len(portStr); i++ {
			if portStr[i] < '0' || portStr[i] > '9' {
				return false
			}
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	}
	if host == "" {
		return false
	}
	labels := strings.Split(host, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || !dnsLabelPattern.MatchString(lbl) {
			return false
		}
	}
	return true
}

// NormalizeImageDigest validates that ref carries an immutable SHA-256 digest,
// lowercases the registry and repository path, strips any redundant ":tag"
// preceding "@sha256:", and lowercases the 64-hex digest.
//
// Example: "golang:1.26@sha256:AB..." -> "golang@sha256:ab..."
func NormalizeImageDigest(ref string) (string, error) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty container image reference", ErrInvalidImageRef)
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return "", fmt.Errorf("%w: container image reference contains whitespace", ErrInvalidImageRef)
	}
	if strings.Count(trimmed, "@") != 1 {
		return "", fmt.Errorf("%w: container image reference must contain exactly one @sha256 digest", ErrInvalidImageRef)
	}

	atIdx := strings.IndexByte(trimmed, '@')
	namePart := trimmed[:atIdx]
	digestPart := trimmed[atIdx+1:]
	if namePart == "" {
		return "", fmt.Errorf("%w: missing image repository name before digest", ErrInvalidImageRef)
	}

	// Validate immutable sha256:<64-hex> digest.
	colonIdx := strings.IndexByte(digestPart, ':')
	if colonIdx <= 0 {
		return "", fmt.Errorf("%w: digest must use sha256:<64-hex> format", ErrInvalidImageRef)
	}
	alg := strings.ToLower(digestPart[:colonIdx])
	hexVal := digestPart[colonIdx+1:]
	if alg != "sha256" || len(hexVal) != 64 || !isHexString(hexVal) {
		return "", fmt.Errorf("%w: digest must be sha256 followed by 64 hexadecimal characters", ErrInvalidImageRef)
	}
	normDigest := "sha256:" + strings.ToLower(hexVal)

	// Strip optional :tag only when ':' occurs after the last '/' (so registry ports stay intact).
	lastSlash := strings.LastIndexByte(namePart, '/')
	lastColon := strings.LastIndexByte(namePart, ':')
	repoPart := namePart
	if lastColon > lastSlash {
		tag := namePart[lastColon+1:]
		if !ociTagPattern.MatchString(tag) {
			return "", fmt.Errorf("%w: invalid image tag %q", ErrInvalidImageRef, tag)
		}
		repoPart = namePart[:lastColon]
	}

	repoLower := strings.ToLower(repoPart)
	if repoLower == "" || strings.HasPrefix(repoLower, "/") || strings.HasSuffix(repoLower, "/") {
		return "", fmt.Errorf("%w: invalid repository path %q", ErrInvalidImageRef, repoPart)
	}

	segments := strings.Split(repoLower, "/")
	pathStart := 0
	if len(segments) > 1 && (strings.ContainsAny(segments[0], ".:") || segments[0] == "localhost") {
		if !validateRegistryHostPort(segments[0]) {
			return "", fmt.Errorf("%w: invalid registry host %q", ErrInvalidImageRef, segments[0])
		}
		pathStart = 1
	}
	if pathStart >= len(segments) {
		return "", fmt.Errorf("%w: missing repository path in %q", ErrInvalidImageRef, repoPart)
	}
	for _, seg := range segments[pathStart:] {
		if !ociRepoComponentPattern.MatchString(seg) {
			return "", fmt.Errorf("%w: invalid repository path segment %q", ErrInvalidImageRef, seg)
		}
	}

	return repoLower + "@" + normDigest, nil
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
