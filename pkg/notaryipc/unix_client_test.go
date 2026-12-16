package notaryipc

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFrameRoundTripAndBounds(t *testing.T) {
	t.Run("round_trip_valid_payload", func(t *testing.T) {
		var buf bytes.Buffer
		want := []byte(`{"protocol_version":1,"ok":true}`)
		if err := WriteFrame(&buf, want); err != nil {
			t.Fatalf("WriteFrame failed: %v", err)
		}
		if gotLen := binary.BigEndian.Uint32(buf.Bytes()[:4]); gotLen != uint32(len(want)) {
			t.Fatalf("header length = %d, want %d", gotLen, len(want))
		}
		got, err := ReadFrame(&buf)
		if err != nil {
			t.Fatalf("ReadFrame failed: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("payload mismatch: got %q, want %q", got, want)
		}
	})

	t.Run("exact_max_message_bytes_accepted", func(t *testing.T) {
		var buf bytes.Buffer
		payload := bytes.Repeat([]byte("a"), MaxMessageBytes)
		if err := WriteFrame(&buf, payload); err != nil {
			t.Fatalf("WriteFrame at exact limit failed: %v", err)
		}
		got, err := ReadFrame(&buf)
		if err != nil {
			t.Fatalf("ReadFrame at exact limit failed: %v", err)
		}
		if len(got) != MaxMessageBytes {
			t.Fatalf("got %d bytes, want %d", len(got), MaxMessageBytes)
		}
	})

	t.Run("reject_empty_and_oversized_on_write", func(t *testing.T) {
		var buf bytes.Buffer
		if err := WriteFrame(&buf, nil); err == nil {
			t.Fatalf("expected WriteFrame(nil) to fail")
		}
		if err := WriteFrame(&buf, make([]byte, MaxMessageBytes+1)); err == nil {
			t.Fatalf("expected WriteFrame(>MaxMessageBytes) to fail")
		}
	})

	t.Run("reject_zero_and_oversized_header_before_allocation", func(t *testing.T) {
		var zeroHdr [4]byte
		if _, err := ReadFrame(bytes.NewReader(zeroHdr[:])); err == nil {
			t.Fatalf("expected zero-length header to fail")
		} else {
			var rpcErr *RPCError
			if !errors.As(err, &rpcErr) || rpcErr.Code != CodeInvalidRequest {
				t.Fatalf("expected %s, got %v", CodeInvalidRequest, err)
			}
		}

		// Advertise 2 GiB in header with zero body bytes; must fail before allocation.
		var hugeHdr [4]byte
		binary.BigEndian.PutUint32(hugeHdr[:], 0x7fffffff)
		if _, err := ReadFrame(bytes.NewReader(hugeHdr[:])); err == nil {
			t.Fatalf("expected oversized header to fail")
		} else {
			var rpcErr *RPCError
			if !errors.As(err, &rpcErr) || rpcErr.Code != CodeInvalidRequest {
				t.Fatalf("expected %s, got %v", CodeInvalidRequest, err)
			}
		}
	})

	t.Run("truncated_header_and_body_return_eof", func(t *testing.T) {
		if _, err := ReadFrame(bytes.NewReader([]byte{0x00, 0x00})); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("expected ErrUnexpectedEOF on short header, got %v", err)
		}
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], 10)
		if _, err := ReadFrame(bytes.NewReader(append(hdr[:], []byte("short")...))); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("expected ErrUnexpectedEOF on short body, got %v", err)
		}
	})
}

func startTestUnixServer(t *testing.T, handler func(conn net.Conn)) string {
	t.Helper()
	// Use short temp path under /tmp so macOS/Linux 104-byte sun_path limits are never hit.
	dir, err := os.MkdirTemp("/tmp", "semel-ipc-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sockPath := filepath.Join(dir, "notary.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				handler(c)
			}(conn)
		}
	}()
	return sockPath
}

func TestUnixClientAllSixMethodsAndErrors(t *testing.T) {
	deviceID := NewDeviceID()
	specHash := "sha256:" + strings.Repeat("a", 64)
	nonceB64 := EncodeBase64(bytes.Repeat([]byte{0x11}, 32))

	sockPath := startTestUnixServer(t, func(conn net.Conn) {
		rawReq, err := ReadFrame(conn)
		if err != nil {
			return
		}
		var req RequestEnvelope
		if err := json.Unmarshal(rawReq, &req); err != nil {
			return
		}

		var result any
		switch req.Method {
		case MethodGetStatus:
			result = GetStatusResult{
				Platform:        "linux",
				HardwareBackend: BackendLinuxTPM2,
				DeviceID:        deviceID,
				KeyProvisioned:  true,
				SessionState:    SessionStateHardwareReady,
				AuthMethod:      AuthMethodTPMHardware,
				Simulated:       false,
			}
		case MethodExportIdentity:
			result = ExportIdentityResult{
				DeviceID:             deviceID,
				HardwareBackend:      BackendLinuxTPM2,
				KeyAlgorithm:         KeyAlgorithmES256,
				RootPublicKeyPEM:     "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n",
				KeyFingerprintSHA256: "sha256:" + strings.Repeat("b", 64),
				ProvisionedAt:        "2026-12-16T12:00:00Z",
				TPMAttestationKeyPEM: "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n",
				TPMSKCertifyInfoB64:  EncodeBase64([]byte("certify-info")),
				TPMSKCertifySigB64:   EncodeBase64([]byte("certify-sig")),
				ProvisionDurationMs:  42,
			}
		case MethodUnlockSession:
			result = UnlockSessionResult{
				SessionState:     SessionStateHardwareReady,
				DeviceID:         deviceID,
				AuthMethod:       AuthMethodTPMHardware,
				UnlockDurationMs: 12,
			}
		case MethodLockSession:
			result = LockSessionResult{Locked: true, RevokedSessionID: ""}
		case MethodSignProofBundle:
			result = SignProofBundleResult{
				DSSEEnvelope: DSSEEnvelope{
					PayloadType: DSSEPayloadTypeInToto,
					Payload:     EncodeBase64([]byte(`{}`)),
					Signatures:  []DSSESignature{{KeyID: "sha256:" + strings.Repeat("b", 64), Sig: EncodeBase64([]byte("sig"))}},
				},
				SigningDurationMs: 19,
				SessionReused:     true,
			}
		case MethodSignHardwareQuote:
			result = SignHardwareQuoteResult{
				QuoteVersion:       QuoteVersion1,
				HardwareBackend:    BackendLinuxTPM2,
				DeviceID:           deviceID,
				NonceB64:           nonceB64,
				Purpose:            QuotePurposeTier1BLease,
				CISpecHash:         specHash,
				IssuedAt:           "2026-12-16T12:00:05Z",
				QuotePayloadB64:    EncodeBase64([]byte("tpms-attest")),
				SignatureB64:       EncodeBase64([]byte("der-sig")),
				KeyAlgorithm:       KeyAlgorithmES256,
				SignerPublicKeyPEM: "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n",
				TPMPCRValues:       map[string]string{"0": strings.Repeat("0", 64), "7": strings.Repeat("7", 64)},
			}
		}

		rawRes, _ := json.Marshal(result)
		resp, _ := json.Marshal(ResponseEnvelope{
			ProtocolVersion: ProtocolVersion,
			RequestID:       req.RequestID,
			OK:              true,
			Result:          rawRes,
		})
		_ = WriteFrame(conn, resp)
	})

	client := NewUnixClient(sockPath)
	ctx := WithRequestID(context.Background(), NewRequestID())

	st, err := client.GetStatus(ctx)
	if err != nil || st.SessionState != SessionStateHardwareReady || st.HardwareBackend != BackendLinuxTPM2 {
		t.Fatalf("GetStatus unexpected: st=%+v err=%v", st, err)
	}

	exp, err := client.ExportIdentity(ctx, ExportIdentityParams{AutoProvision: BoolPtr(true)})
	if err != nil || exp.DeviceID != deviceID || exp.TPMSKCertifyInfoB64 == "" {
		t.Fatalf("ExportIdentity unexpected: exp=%+v err=%v", exp, err)
	}

	un, err := client.UnlockSession(ctx, UnlockSessionParams{TTLSeconds: DefaultSessionTTLSeconds})
	if err != nil || un.SessionState != SessionStateHardwareReady || un.AuthMethod != AuthMethodTPMHardware {
		t.Fatalf("UnlockSession unexpected: un=%+v err=%v", un, err)
	}

	lk, err := client.LockSession(ctx)
	if err != nil || !lk.Locked || lk.RevokedSessionID != "" {
		t.Fatalf("LockSession unexpected: lk=%+v err=%v", lk, err)
	}

	sp, err := client.SignProofBundle(ctx, SignProofBundleParams{
		StatementInput: StatementInput{
			TreeSHA:             strings.Repeat("a", 40),
			TreeHashAlgorithm:   "git-sha1",
			CISpecHash:          specHash,
			ContainerDigest:     "ghcr.io/acme/ci@sha256:" + strings.Repeat("c", 64),
			ContainerPlatform:   "linux/amd64",
			SecretTier:          "Tier-1A",
			AgentHarnessID:      "cli",
			RuntimeDriver:       "linux-docker",
			ExecutionStartedAt:  "2026-12-16T12:00:00Z",
			ExecutionFinishedAt: "2026-12-16T12:00:05Z",
			ExitCode:            0,
		},
	})
	if err != nil || sp.DSSEEnvelope.PayloadType != DSSEPayloadTypeInToto {
		t.Fatalf("SignProofBundle unexpected: sp=%+v err=%v", sp, err)
	}

	q, err := client.SignHardwareQuote(ctx, SignHardwareQuoteParams{
		NonceB64:     nonceB64,
		Purpose:      QuotePurposeTier1BLease,
		CISpecHash:   specHash,
		PCRSelection: []int{0, 7},
	})
	if err != nil || q.HardwareBackend != BackendLinuxTPM2 || q.TPMPCRValues["7"] == "" {
		t.Fatalf("SignHardwareQuote unexpected: q=%+v err=%v", q, err)
	}
}

func TestUnixClientErrorConditions(t *testing.T) {
	t.Run("missing_socket_returns_unreachable", func(t *testing.T) {
		client := NewUnixClient(filepath.Join(t.TempDir(), "does-not-exist.sock"))
		_, err := client.GetStatus(context.Background())
		var rpcErr *RPCError
		if !errors.As(err, &rpcErr) || rpcErr.Code != CodeUnreachable || !rpcErr.FallbackAllowed {
			t.Fatalf("expected unreachable RPCError, got %v", err)
		}
		if !strings.Contains(rpcErr.Remediation, "semel-notary.service") {
			t.Fatalf("expected systemd remediation, got %q", rpcErr.Remediation)
		}
	})

	t.Run("server_structured_error_propagates", func(t *testing.T) {
		sockPath := startTestUnixServer(t, func(conn net.Conn) {
			rawReq, err := ReadFrame(conn)
			if err != nil {
				return
			}
			var req RequestEnvelope
			_ = json.Unmarshal(rawReq, &req)
			resp, _ := json.Marshal(ResponseEnvelope{
				ProtocolVersion: ProtocolVersion,
				RequestID:       req.RequestID,
				OK:              false,
				Error: &RPCError{
					Code:            CodeSimulatedKeyRejected,
					Message:         "simulated TPM rejected",
					Remediation:     "use real hardware TPM 2.0",
					FallbackAllowed: false,
					RequestID:       req.RequestID,
				},
			})
			_ = WriteFrame(conn, resp)
		})

		client := NewUnixClient(sockPath)
		_, err := client.GetStatus(context.Background())
		var rpcErr *RPCError
		if !errors.As(err, &rpcErr) || rpcErr.Code != CodeSimulatedKeyRejected || rpcErr.FallbackAllowed {
			t.Fatalf("expected non-fallback %s, got %+v", CodeSimulatedKeyRejected, err)
		}
	})

	t.Run("timeout_returns_unreachable", func(t *testing.T) {
		sockPath := startTestUnixServer(t, func(conn net.Conn) {
			_, _ = ReadFrame(conn)
			time.Sleep(500 * time.Millisecond)
		})

		client := NewUnixClient(sockPath)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		_, err := client.GetStatus(ctx)
		var rpcErr *RPCError
		if !errors.As(err, &rpcErr) || rpcErr.Code != CodeUnreachable {
			t.Fatalf("expected timeout mapped to %s, got %v", CodeUnreachable, err)
		}
	})

	t.Run("live_context_cancellation_unblocks_blocked_read", func(t *testing.T) {
		sockPath := startTestUnixServer(t, func(conn net.Conn) {
			_, _ = ReadFrame(conn)
			time.Sleep(2 * time.Second)
		})

		client := NewUnixClient(sockPath)
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(40 * time.Millisecond)
			cancel()
		}()
		start := time.Now()
		_, err := client.GetStatus(ctx)
		if err == nil {
			t.Fatalf("expected error on cancelled context")
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("live context cancellation took %v (expected immediate unblock)", elapsed)
		}
	})

	t.Run("eacces_permission_denied_remediation_not_retryable", func(t *testing.T) {
		err := mapUnixDialError("/run/semel/notary.sock", os.ErrPermission)
		var rpcErr *RPCError
		if !errors.As(err, &rpcErr) {
			t.Fatalf("expected *RPCError, got %v", err)
		}
		if rpcErr.Code != CodeUnreachable || !rpcErr.FallbackAllowed || rpcErr.Retryable {
			t.Fatalf("expected non-retryable fallback-allowed %s, got %+v", CodeUnreachable, rpcErr)
		}
		if !strings.Contains(rpcErr.Remediation, "usermod -aG semel") {
			t.Fatalf("expected `usermod -aG semel` remediation, got %q", rpcErr.Remediation)
		}
	})
}
