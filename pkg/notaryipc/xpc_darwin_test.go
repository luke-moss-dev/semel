//go:build darwin

package notaryipc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestBuildNotaryPeerRequirementFailsClosedOnInvalidTeamID(t *testing.T) {
	for _, bad := range []string{"", "short", "lowercase1", "TEAMID_123", `A1B2C3D4E5" or true`} {
		if _, err := BuildNotaryPeerRequirement(bad); err == nil {
			t.Fatalf("expected BuildNotaryPeerRequirement(%q) to fail closed", bad)
		}
	}

	req, err := BuildNotaryPeerRequirement("A1B2C3D4E5")
	if err != nil {
		t.Fatalf("expected valid Team ID to succeed: %v", err)
	}
	want := `anchor apple generic and identifier "dev.semel.notary" and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.13] and certificate leaf[subject.OU] = "A1B2C3D4E5"`
	if req != want {
		t.Fatalf("unexpected peer requirement:\ngot:  %s\nwant: %s", req, want)
	}
}

func TestXPCClientFailsClosedWhenTeamIDUnset(t *testing.T) {
	orig := TeamID
	TeamID = ""
	t.Cleanup(func() { TeamID = orig })

	client := NewXPCClient(XPCConfig{})
	_, err := client.GetStatus(context.Background())
	if err == nil {
		t.Fatalf("expected error when TeamID is unset")
	}
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) {
		t.Fatalf("expected *RPCError, got %T: %v", err, err)
	}
	if rpcErr.Code != CodeUnreachable {
		t.Fatalf("expected %s, got %s", CodeUnreachable, rpcErr.Code)
	}
	if !strings.Contains(rpcErr.Remediation, "SEMEL_TEAM_ID") {
		t.Fatalf("expected Team ID remediation, got %q", rpcErr.Remediation)
	}
}

func TestXPCClientUnreachableMachServiceReturnsStructuredError(t *testing.T) {
	client := NewXPCClient(XPCConfig{
		ServiceName: "dev.semel.notary.nonexistent.test.xpc",
		TeamID:      "A1B2C3D4E5",
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err := client.GetStatus(ctx)
	if err == nil {
		t.Fatalf("expected error contacting nonexistent Mach service")
	}
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) {
		t.Fatalf("expected *RPCError, got %T: %v", err, err)
	}
	if rpcErr.Code != CodeUnreachable {
		t.Fatalf("expected %s, got %s (%s)", CodeUnreachable, rpcErr.Code, rpcErr.Message)
	}
	if !IsValidRequestID(rpcErr.RequestID) {
		t.Fatalf("expected valid UUIDv7 request_id on error, got %q", rpcErr.RequestID)
	}
}

func TestXPCClientRejectsInvalidTTLBeforeTransport(t *testing.T) {
	client := NewXPCClient(XPCConfig{
		ServiceName: "dev.semel.notary.nonexistent.test.xpc",
		TeamID:      "A1B2C3D4E5",
	})
	_, err := client.UnlockSession(context.Background(), UnlockSessionParams{TTLSeconds: 3599})
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) || rpcErr.Code != CodeInvalidTTL || rpcErr.FallbackAllowed {
		t.Fatalf("expected non-fallback %s before transport, got %+v", CodeInvalidTTL, err)
	}
}

func TestXPCClientRespectsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	client := NewXPCClient(XPCConfig{
		ServiceName: "dev.semel.notary.nonexistent.test.xpc",
		TeamID:      "A1B2C3D4E5",
	})

	// Non-unlock cancellation maps to SEMEL_NOTARY_UNREACHABLE.
	_, err := client.GetStatus(ctx)
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) || rpcErr.Code != CodeUnreachable {
		t.Fatalf("expected %s on canceled non-unlock context, got %+v", CodeUnreachable, err)
	}

	// Interactive UnlockSession cancellation maps to SEMEL_NOTARY_AUTH_CANCELLED.
	_, err = client.UnlockSession(ctx, UnlockSessionParams{TTLSeconds: 14400})
	if !errors.As(err, &rpcErr) || rpcErr.Code != CodeAuthCancelled {
		t.Fatalf("expected %s on canceled unlock context, got %+v", CodeAuthCancelled, err)
	}
}

func TestMapXPCStatusAndTimeoutHelpers(t *testing.T) {
	if e := mapXPCStatus(2, MachServiceName, false); e.Code != CodeUnauthorizedCaller {
		t.Fatalf("expected requirement rejection -> %s, got %+v", CodeUnauthorizedCaller, e)
	}
	if e := mapXPCStatus(3, MachServiceName, false); e.Code != CodeUnreachable {
		t.Fatalf("expected unreachable -> %s, got %+v", CodeUnreachable, e)
	}
	if e := mapXPCStatus(4, MachServiceName, false); e.Code != CodeUnreachable {
		t.Fatalf("expected non-unlock timeout -> %s, got %+v", CodeUnreachable, e)
	}
	if e := mapXPCStatus(4, MachServiceName, true); e.Code != CodeAuthCancelled {
		t.Fatalf("expected unlock timeout -> %s, got %+v", CodeAuthCancelled, e)
	}
	if e := mapXPCStatus(7, MachServiceName, false); e.Code != CodeUnreachable {
		t.Fatalf("expected non-unlock cancel -> %s, got %+v", CodeUnreachable, e)
	}
	if e := mapXPCStatus(7, MachServiceName, true); e.Code != CodeAuthCancelled {
		t.Fatalf("expected unlock cancel -> %s, got %+v", CodeAuthCancelled, e)
	}
	if e := mapXPCStatus(5, MachServiceName, false); e.Code != CodeInvalidRequest {
		t.Fatalf("expected protocol error -> %s, got %+v", CodeInvalidRequest, e)
	}

	// Sub-millisecond durations clamp to 1ms instead of truncating to 0.
	if got := clampTimeoutMilliseconds(250 * time.Microsecond); got != 1 {
		t.Fatalf("expected sub-ms duration to clamp to 1ms, got %d", got)
	}
	if got := clampTimeoutMilliseconds(5 * time.Second); got != 5000 {
		t.Fatalf("expected 5000ms, got %d", got)
	}

	// Context deadline shorter than fallback overrides fallback.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if got := effectiveCallTimeout(ctx, 5*time.Second); got <= 0 || got > 250*time.Millisecond {
		t.Fatalf("expected effectiveCallTimeout near 200ms, got %v", got)
	}
	if got := effectiveCallTimeout(context.Background(), 0); got != DefaultRPCTimeout {
		t.Fatalf("expected zero fallback to default to %v, got %v", DefaultRPCTimeout, got)
	}
}
