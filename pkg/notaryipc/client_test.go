package notaryipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRPCClientRoundTripsRequestIDPropagationAndTimeouts(t *testing.T) {
	callerReqID := NewRequestID()
	var seenMethod string
	var seenTimeout time.Duration
	var seenReqID string

	client := &rpcClient{
		send: func(_ context.Context, method string, payload []byte, timeout time.Duration) ([]byte, error) {
			seenMethod = method
			seenTimeout = timeout

			var req RequestEnvelope
			if err := json.Unmarshal(payload, &req); err != nil {
				t.Fatalf("unmarshal request: %v", err)
			}
			seenReqID = req.RequestID

			var result any
			switch method {
			case MethodGetStatus:
				result = GetStatusResult{Platform: "darwin", HardwareBackend: BackendAppleSecureEnclave, DeviceID: NewDeviceID(), KeyProvisioned: true, SessionState: SessionStateActive, AuthMethod: AuthMethodTouchID}
			case MethodExportIdentity:
				result = ExportIdentityResult{DeviceID: NewDeviceID(), HardwareBackend: BackendAppleSecureEnclave, KeyAlgorithm: KeyAlgorithmES256, RootPublicKeyPEM: "PEM", KeyFingerprintSHA256: "sha256:" + strings.Repeat("a", 64), ProvisionedAt: "2026-12-16T12:00:00Z", ProvisionDurationMs: 12}
			case MethodUnlockSession:
				result = UnlockSessionResult{SessionState: SessionStateActive, SessionID: NewSessionID(), DeviceID: NewDeviceID(), IssuedAt: "2026-12-16T12:00:00Z", ExpiresAt: "2026-12-16T16:00:00Z", AuthMethod: AuthMethodTouchID, UnlockDurationMs: 80}
			case MethodLockSession:
				result = LockSessionResult{Locked: true, RevokedSessionID: NewSessionID()}
			case MethodSignProofBundle:
				result = SignProofBundleResult{DSSEEnvelope: DSSEEnvelope{PayloadType: DSSEPayloadTypeInToto, Payload: "e30=", Signatures: []DSSESignature{{KeyID: "sha256:" + strings.Repeat("a", 64), Sig: "AAAA"}}}, SigningDurationMs: 9, SessionReused: true}
			case MethodSignHardwareQuote:
				result = SignHardwareQuoteResult{QuoteVersion: QuoteVersion1, HardwareBackend: BackendAppleSecureEnclave, DeviceID: NewDeviceID(), NonceB64: EncodeBase64(make([]byte, 16)), Purpose: QuotePurposeDeviceEnrollment, IssuedAt: "2026-12-16T12:00:00Z", QuotePayloadB64: "e30=", SignatureB64: "AAAA", KeyAlgorithm: KeyAlgorithmES256, SignerPublicKeyPEM: "PEM"}
			default:
				t.Fatalf("unexpected method %s", method)
			}
			rawRes, _ := json.Marshal(result)
			resp, _ := json.Marshal(ResponseEnvelope{
				ProtocolVersion: ProtocolVersion,
				RequestID:       req.RequestID,
				OK:              true,
				Result:          rawRes,
			})
			return resp, nil
		},
	}

	ctx := WithRequestID(context.Background(), callerReqID)

	if st, err := client.GetStatus(ctx); err != nil || st.SessionState != SessionStateActive {
		t.Fatalf("GetStatus failed: %+v %v", st, err)
	}
	if seenMethod != MethodGetStatus || seenTimeout != DefaultRPCTimeout || seenReqID != callerReqID {
		t.Fatalf("unexpected GetStatus transport args: method=%s timeout=%v reqID=%s", seenMethod, seenTimeout, seenReqID)
	}

	if _, err := client.ExportIdentity(ctx, ExportIdentityParams{AutoProvision: BoolPtr(true)}); err != nil {
		t.Fatalf("ExportIdentity failed: %v", err)
	}
	if seenTimeout != DefaultRPCTimeout || seenReqID != callerReqID {
		t.Fatalf("unexpected ExportIdentity args: timeout=%v reqID=%s", seenTimeout, seenReqID)
	}

	if _, err := client.UnlockSession(ctx, UnlockSessionParams{TTLSeconds: 14400}); err != nil {
		t.Fatalf("UnlockSession failed: %v", err)
	}
	if seenMethod != MethodUnlockSession || seenTimeout != InteractiveUnlockTimeout || seenReqID != callerReqID {
		t.Fatalf("expected 60s timeout for UnlockSession, got %v (reqID=%s)", seenTimeout, seenReqID)
	}

	if _, err := client.LockSession(ctx); err != nil {
		t.Fatalf("LockSession failed: %v", err)
	}

	if _, err := client.SignProofBundle(ctx, SignProofBundleParams{
		StatementInput: StatementInput{
			TreeSHA:             strings.Repeat("a", 40),
			TreeHashAlgorithm:   "git-sha1",
			CISpecHash:          "sha256:" + strings.Repeat("b", 64),
			ContainerDigest:     "ghcr.io/acme/ci@sha256:" + strings.Repeat("c", 64),
			ContainerPlatform:   "linux/arm64",
			SecretTier:          "Tier-1A",
			AgentHarnessID:      "cli",
			RuntimeDriver:       "apple-container",
			ExecutionStartedAt:  "2026-12-16T12:00:00Z",
			ExecutionFinishedAt: "2026-12-16T12:00:05Z",
			ExitCode:            0,
		},
	}); err != nil {
		t.Fatalf("SignProofBundle failed: %v", err)
	}

	if _, err := client.SignHardwareQuote(ctx, SignHardwareQuoteParams{
		NonceB64: EncodeBase64(make([]byte, 16)),
		Purpose:  QuotePurposeDeviceEnrollment,
	}); err != nil {
		t.Fatalf("SignHardwareQuote failed: %v", err)
	}
}

func TestRPCClientErrorsAndMalformedResponses(t *testing.T) {
	callerReqID := NewRequestID()
	ctx := WithRequestID(context.Background(), callerReqID)

	t.Run("wrapped_rpc_error_extracted_via_errors_as", func(t *testing.T) {
		wrapped := fmt.Errorf("transport wrap: %w", &RPCError{Code: CodeUnauthorizedCaller, Message: "peer rejected", FallbackAllowed: true})
		c := &rpcClient{
			send: func(context.Context, string, []byte, time.Duration) ([]byte, error) {
				return nil, wrapped
			},
		}
		_, err := c.GetStatus(ctx)
		var rpcErr *RPCError
		if !errors.As(err, &rpcErr) || rpcErr.Code != CodeUnauthorizedCaller || rpcErr.RequestID != callerReqID {
			t.Fatalf("expected %s with caller request_id, got %+v", CodeUnauthorizedCaller, err)
		}
	})

	t.Run("plain_transport_error_maps_to_unreachable", func(t *testing.T) {
		c := &rpcClient{
			send: func(context.Context, string, []byte, time.Duration) ([]byte, error) {
				return nil, errors.New("socket closed")
			},
		}
		_, err := c.GetStatus(ctx)
		var rpcErr *RPCError
		if !errors.As(err, &rpcErr) || rpcErr.Code != CodeUnreachable || rpcErr.RequestID != callerReqID {
			t.Fatalf("expected %s, got %+v", CodeUnreachable, err)
		}
	})

	t.Run("mismatched_request_id_and_malformed_envelopes_rejected", func(t *testing.T) {
		badReplies := []string{
			`not-json`,
			`{"protocol_version":1,"request_id":"req_019b1234-5678-7000-8000-000000000099","ok":true,"result":{}}`,
			fmt.Sprintf(`{"protocol_version":1,"request_id":%q,"ok":true,"result":null}`, callerReqID),
			fmt.Sprintf(`{"protocol_version":1,"request_id":%q,"ok":true,"result":{},"error":{"code":"SEMEL_NOTARY_UNREACHABLE","message":"x","fallback_allowed":true,"request_id":%q}}`, callerReqID, callerReqID),
			fmt.Sprintf(`{"protocol_version":1,"request_id":%q,"ok":false,"result":{},"error":{"code":"SEMEL_NOTARY_UNREACHABLE","message":"x","fallback_allowed":true,"request_id":%q}}`, callerReqID, callerReqID),
			fmt.Sprintf(`{"protocol_version":1,"request_id":%q,"ok":false,"error":{"code":"SEMEL_NOTARY_UNREACHABLE","message":"","fallback_allowed":true,"request_id":%q}}`, callerReqID, callerReqID),
		}
		for _, reply := range badReplies {
			c := &rpcClient{
				send: func(context.Context, string, []byte, time.Duration) ([]byte, error) {
					return []byte(reply), nil
				},
			}
			_, err := c.GetStatus(ctx)
			var rpcErr *RPCError
			if !errors.As(err, &rpcErr) || rpcErr.Code != CodeInvalidRequest {
				t.Fatalf("expected %s for reply %s, got %+v", CodeInvalidRequest, reply, err)
			}
		}
	})

	t.Run("oversized_reply_rejected", func(t *testing.T) {
		c := &rpcClient{
			send: func(context.Context, string, []byte, time.Duration) ([]byte, error) {
				return make([]byte, MaxMessageBytes+1), nil
			},
		}
		_, err := c.GetStatus(ctx)
		var rpcErr *RPCError
		if !errors.As(err, &rpcErr) || rpcErr.Code != CodeInvalidRequest {
			t.Fatalf("expected %s for oversized reply, got %+v", CodeInvalidRequest, err)
		}
	})
}
