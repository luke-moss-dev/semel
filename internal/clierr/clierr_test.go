package clierr

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestNewRequestIDFormatAndUniqueness(t *testing.T) {
	seen := make(map[string]struct{}, 64)
	for range 64 {
		id := NewRequestID()
		if !strings.HasPrefix(id, "req_") {
			t.Fatalf("expected req_ prefix, got %q", id)
		}
		if len(id) != 4+32 {
			t.Fatalf("expected 36-char request ID, got %d (%q)", len(id), id)
		}
		// Version 7 nibble sits at hex index 12 (byte 6 high nibble).
		hexPart := strings.TrimPrefix(id, "req_")
		if hexPart[12] != '7' {
			t.Fatalf("expected UUIDv7 version nibble '7', got %q in %q", hexPart[12], id)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate request ID generated: %q", id)
		}
		seen[id] = struct{}{}
	}
}

func TestWriteJSONSingleLineEnvelope(t *testing.T) {
	err := NewNoFallback(
		CodeSandboxDockerSockForbidden,
		"mounting /var/run/docker.sock is prohibited",
		"Remove the host socket mount from the container configuration.",
	).WithRequestID("req_019b1234567870008000000000000001")

	var buf bytes.Buffer
	if werr := WriteJSON(&buf, err); werr != nil {
		t.Fatalf("WriteJSON failed: %v", werr)
	}

	line := buf.String()
	if !strings.HasSuffix(line, "\n") {
		t.Fatalf("expected trailing newline, got %q", line)
	}
	trimmed := strings.TrimSuffix(line, "\n")
	if strings.Contains(trimmed, "\n") {
		t.Fatalf("expected single-line JSON output, got %q", line)
	}

	var decoded map[string]any
	if jerr := json.Unmarshal([]byte(trimmed), &decoded); jerr != nil {
		t.Fatalf("invalid JSON envelope: %v", jerr)
	}
	if decoded["code"] != CodeSandboxDockerSockForbidden {
		t.Fatalf("unexpected code: %v", decoded["code"])
	}
	if decoded["fallback_allowed"] != false {
		t.Fatalf("expected fallback_allowed=false, got %v", decoded["fallback_allowed"])
	}
	if decoded["request_id"] != "req_019b1234567870008000000000000001" {
		t.Fatalf("unexpected request_id: %v", decoded["request_id"])
	}
	if len(decoded) != 5 {
		t.Fatalf("expected exactly 5 JSON fields, got %d: %v", len(decoded), decoded)
	}
}

func TestNormalizeAndUnwrap(t *testing.T) {
	rootCause := errors.New("permission denied")
	wrapped := New(CodeRuntimeUnavailable, "runtime binary missing", "Install Docker or Podman.").WithCause(rootCause)

	if !errors.Is(wrapped, rootCause) {
		t.Fatalf("expected errors.Is to match wrapped cause")
	}
	got, ok := As(wrapped)
	if !ok || got.Code != CodeRuntimeUnavailable {
		t.Fatalf("expected As to extract %s, got %v", CodeRuntimeUnavailable, got)
	}

	plain := Normalize(rootCause, CodeSandboxSnapshotFailed, "req_fixed")
	if plain.Code != CodeSandboxSnapshotFailed {
		t.Fatalf("expected fallback code %s, got %s", CodeSandboxSnapshotFailed, plain.Code)
	}
	if plain.ExitCode != ExitPolicyOrFault {
		t.Fatalf("expected exit code 2, got %d", plain.ExitCode)
	}
	if plain.RequestID != "req_fixed" {
		t.Fatalf("expected request ID req_fixed, got %s", plain.RequestID)
	}
}

func TestNilErrorSafety(t *testing.T) {
	var nilErr *Error
	env := nilErr.Envelope()
	if !strings.HasPrefix(env.RequestID, "req_") {
		t.Fatalf("expected generated request ID for nil receiver, got %+v", env)
	}

	var typedNil error = nilErr
	if got, ok := As(typedNil); ok || got != nil {
		t.Fatalf("expected As(typedNil) to return (nil, false), got (%v, %v)", got, ok)
	}
}
