package notaryipc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUUIDv7GeneratorsMatchContractPatterns(t *testing.T) {
	for range 32 {
		if id := NewRequestID(); !IsValidRequestID(id) {
			t.Fatalf("invalid request ID: %q", id)
		}
		if id := NewDeviceID(); !IsValidDeviceID(id) {
			t.Fatalf("invalid device ID: %q", id)
		}
		if id := NewSessionID(); !IsValidSessionID(id) {
			t.Fatalf("invalid session ID: %q", id)
		}
	}
	if IsValidRequestID("req_019b1234567870008000000000000001") {
		t.Fatalf("expected unhyphenated UUIDv7 to be rejected")
	}
	if IsValidRequestID("dev_019b1234-5678-7000-8000-000000000001") {
		t.Fatalf("expected mismatched prefix to be rejected")
	}
}

func TestBase64StrictEncodingAndDecoding(t *testing.T) {
	raw := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	enc := EncodeBase64(raw)
	if enc != "AQIDBAUGBwgJCgsMDQ4PEA==" {
		t.Fatalf("expected padded RFC 4648 base64, got %q", enc)
	}
	dec, err := DecodeBase64Strict(enc)
	if err != nil {
		t.Fatalf("DecodeBase64Strict failed: %v", err)
	}
	if !bytes.Equal(dec, raw) {
		t.Fatalf("decoded bytes mismatch")
	}

	// Reject unpadded, URL-safe, whitespace, and empty strings.
	for _, bad := range []string{
		"",
		"AQIDBAUGBwgJCgsMDQ4PEA",      // unpadded
		"AQID-AUGBwgJCgsMDQ4PEA==",    // url-safe dash
		"AQID_AUGBwgJCgsMDQ4PEA==",    // url-safe underscore
		"AQIDBAUGBwgJCgsMDQ4PEA==\n",  // trailing newline
		"AQIDBAUGBwgJCgsMDQ4PEB==",    // non-canonical trailing bits
	} {
		if _, err := DecodeBase64Strict(bad); err == nil {
			t.Fatalf("expected DecodeBase64Strict(%q) to fail", bad)
		}
	}
}

func TestGoldenFixturesConformance(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "contract_golden.json"))
	if err != nil {
		t.Fatalf("read golden fixture: %v", err)
	}

	var fixture struct {
		ProtocolVersion int `json:"protocol_version"`
		DSSEPAEVector   struct {
			PayloadType     string `json:"payload_type"`
			PayloadUTF8     string `json:"payload_utf8"`
			ExpectedPAEUTF8 string `json:"expected_pae_utf8"`
		} `json:"dsse_pae_vector"`
		Requests                      map[string]json.RawMessage `json:"requests"`
		Responses                     map[string]json.RawMessage `json:"responses"`
		DelegationPayload             json.RawMessage            `json:"delegation_payload"`
		MacOSSEQuotePayload           json.RawMessage            `json:"macos_se_quote_payload"`
		LinuxTPMQualifyingDataVector  struct {
			NonceB64          string `json:"nonce_b64"`
			DeviceID          string `json:"device_id"`
			Purpose           string `json:"purpose"`
			CISpecHash        string `json:"ci_spec_hash"`
			ExpectedSHA256Hex string `json:"expected_sha256_hex"`
		} `json:"linux_tpm_qualifying_data_vector"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("unmarshal golden fixture: %v", err)
	}

	// Verify DSSE PAE exact byte framing.
	pae := DSSEPAE(fixture.DSSEPAEVector.PayloadType, []byte(fixture.DSSEPAEVector.PayloadUTF8))
	if string(pae) != fixture.DSSEPAEVector.ExpectedPAEUTF8 {
		t.Fatalf("DSSE PAE mismatch:\ngot:  %q\nwant: %q", string(pae), fixture.DSSEPAEVector.ExpectedPAEUTF8)
	}

	// Verify every golden request decodes strictly and passes validation.
	for name, reqRaw := range fixture.Requests {
		var env RequestEnvelope
		if err := json.Unmarshal(reqRaw, &env); err != nil {
			t.Fatalf("unmarshal request %s: %v", name, err)
		}
		if verr := ValidateRequest(env); verr != nil {
			t.Fatalf("ValidateRequest(%s) failed: %v", name, verr)
		}
		switch env.Method {
		case MethodUnlockSession:
			var p UnlockSessionParams
			if err := json.Unmarshal(env.Params, &p); err != nil {
				t.Fatalf("unmarshal UnlockSession params: %v", err)
			}
			if verr := ValidateUnlockParams(p, env.RequestID); verr != nil {
				t.Fatalf("ValidateUnlockParams failed: %v", verr)
			}
		case MethodSignProofBundle:
			var p SignProofBundleParams
			if err := json.Unmarshal(env.Params, &p); err != nil {
				t.Fatalf("unmarshal SignProofBundle params: %v", err)
			}
			if verr := ValidateSignProofBundleParams(p, env.RequestID); verr != nil {
				t.Fatalf("ValidateSignProofBundleParams failed: %v", verr)
			}
		case MethodSignHardwareQuote:
			var p SignHardwareQuoteParams
			if err := json.Unmarshal(env.Params, &p); err != nil {
				t.Fatalf("unmarshal SignHardwareQuote params: %v", err)
			}
			if verr := ValidateSignHardwareQuoteParams(p, env.RequestID); verr != nil {
				t.Fatalf("ValidateSignHardwareQuoteParams failed: %v", verr)
			}
		}
	}

	// Verify golden responses decode and validate.
	for name, respRaw := range fixture.Responses {
		var env ResponseEnvelope
		if err := json.Unmarshal(respRaw, &env); err != nil {
			t.Fatalf("unmarshal response %s: %v", name, err)
		}
		if verr := ValidateResponse(env, env.RequestID); verr != nil {
			t.Fatalf("ValidateResponse(%s) failed: %v", name, verr)
		}
		if name == "get_status_active" {
			var st GetStatusResult
			if err := json.Unmarshal(env.Result, &st); err != nil {
				t.Fatalf("unmarshal GetStatusResult: %v", err)
			}
			if st.HardwareBackend != BackendAppleSecureEnclave || st.SessionState != SessionStateActive || st.AuthMethod != AuthMethodTouchID {
				t.Fatalf("unexpected GetStatusResult: %+v", st)
			}
		}
		if name == "get_status_linux_ready" {
			var st GetStatusResult
			if err := json.Unmarshal(env.Result, &st); err != nil {
				t.Fatalf("unmarshal Linux GetStatusResult: %v", err)
			}
			if st.Platform != "linux" || st.HardwareBackend != BackendLinuxTPM2 || st.SessionState != SessionStateHardwareReady || st.AuthMethod != AuthMethodTPMHardware {
				t.Fatalf("unexpected Linux GetStatusResult: %+v", st)
			}
		}
	}

	// Verify Linux TPM QualifyingData golden vector.
	nonceBytes, err := DecodeBase64Strict(fixture.LinuxTPMQualifyingDataVector.NonceB64)
	if err != nil {
		t.Fatalf("decode golden qualifying data nonce: %v", err)
	}
	qd := LinuxTPMQualifyingData(
		nonceBytes,
		fixture.LinuxTPMQualifyingDataVector.DeviceID,
		fixture.LinuxTPMQualifyingDataVector.Purpose,
		fixture.LinuxTPMQualifyingDataVector.CISpecHash,
	)
	if got := hex.EncodeToString(qd[:]); got != fixture.LinuxTPMQualifyingDataVector.ExpectedSHA256Hex {
		t.Fatalf("LinuxTPMQualifyingData mismatch:\ngot:  %s\nwant: %s", got, fixture.LinuxTPMQualifyingDataVector.ExpectedSHA256Hex)
	}

	// Verify AppleSEDelegationPayload and MacOSSEQuotePayload round-trip cleanly.
	var del AppleSEDelegationPayload
	if err := json.Unmarshal(fixture.DelegationPayload, &del); err != nil {
		t.Fatalf("unmarshal delegation_payload: %v", err)
	}
	if del.Domain != DelegationDomainV1 || !IsValidDeviceID(del.DeviceID) || !IsValidSessionID(del.SessionID) {
		t.Fatalf("unexpected delegation_payload: %+v", del)
	}

	var quote MacOSSEQuotePayload
	if err := json.Unmarshal(fixture.MacOSSEQuotePayload, &quote); err != nil {
		t.Fatalf("unmarshal macos_se_quote_payload: %v", err)
	}
	if quote.Domain != MacOSQuoteDomainV1 || quote.Purpose != QuotePurposeTier1BLease {
		t.Fatalf("unexpected macos_se_quote_payload: %+v", quote)
	}
}

func TestValidationRejectsInvalidInputsAndOversizedFrames(t *testing.T) {
	reqID := NewRequestID()

	// Out-of-range TTLs.
	for _, ttl := range []int{-1, 1, 3599, 28801, 86400} {
		err := ValidateUnlockParams(UnlockSessionParams{TTLSeconds: ttl}, reqID)
		if err == nil || err.Code != CodeInvalidTTL || err.FallbackAllowed {
			t.Fatalf("expected non-fallback %s for ttl=%d, got %+v", CodeInvalidTTL, ttl, err)
		}
	}
	// Boundary TTLs accepted.
	for _, ttl := range []int{0, 3600, 14400, 28800} {
		if err := ValidateUnlockParams(UnlockSessionParams{TTLSeconds: ttl}, reqID); err != nil {
			t.Fatalf("expected ttl=%d to be valid, got %+v", ttl, err)
		}
	}

	// Non-zero exit code rejected on SignProofBundle.
	validProof := SignProofBundleParams{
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
	}
	if err := ValidateSignProofBundleParams(validProof, reqID); err != nil {
		t.Fatalf("expected valid proof params, got %v", err)
	}
	badExit := validProof
	badExit.StatementInput.ExitCode = 1
	if err := ValidateSignProofBundleParams(badExit, reqID); err == nil || err.Code != CodeInvalidRequest {
		t.Fatalf("expected non-zero exit_code rejection, got %v", err)
	}

	// Quote purpose + ci_spec_hash rules and nonce bounds.
	nonce16 := EncodeBase64(bytes.Repeat([]byte{0x42}, 16))
	nonce15 := EncodeBase64(bytes.Repeat([]byte{0x42}, 15))
	nonce65 := EncodeBase64(bytes.Repeat([]byte{0x42}, 65))
	specHash := "sha256:" + strings.Repeat("d", 64)

	if err := ValidateSignHardwareQuoteParams(SignHardwareQuoteParams{NonceB64: nonce15, Purpose: QuotePurposeDeviceEnrollment}, reqID); err == nil {
		t.Fatalf("expected 15-byte nonce to be rejected")
	}
	if err := ValidateSignHardwareQuoteParams(SignHardwareQuoteParams{NonceB64: nonce65, Purpose: QuotePurposeDeviceEnrollment}, reqID); err == nil {
		t.Fatalf("expected 65-byte nonce to be rejected")
	}
	if err := ValidateSignHardwareQuoteParams(SignHardwareQuoteParams{NonceB64: nonce16, Purpose: QuotePurposeDeviceEnrollment, CISpecHash: specHash}, reqID); err == nil {
		t.Fatalf("expected device_enrollment with ci_spec_hash to be rejected")
	}
	if err := ValidateSignHardwareQuoteParams(SignHardwareQuoteParams{NonceB64: nonce16, Purpose: QuotePurposeTier1BLease}, reqID); err == nil {
		t.Fatalf("expected tier1b_lease without ci_spec_hash to be rejected")
	}
	if err := ValidateSignHardwareQuoteParams(SignHardwareQuoteParams{NonceB64: nonce16, Purpose: QuotePurposeTier1BLease, CISpecHash: specHash}, reqID); err != nil {
		t.Fatalf("expected valid tier1b_lease quote params, got %v", err)
	}

	// 65536-byte frame ceiling.
	if err := ValidateFrameSize(make([]byte, MaxMessageBytes)); err != nil {
		t.Fatalf("expected exact 65536-byte frame to pass, got %v", err)
	}
	if err := ValidateFrameSize(make([]byte, MaxMessageBytes+1)); err == nil {
		t.Fatalf("expected 65537-byte frame to be rejected")
	}

	// Non-object params rejected on ValidateRequest.
	for _, rawParams := range []string{`[]`, `null`, `"str"`, `123`} {
		err := ValidateRequest(RequestEnvelope{
			ProtocolVersion: ProtocolVersion,
			RequestID:       reqID,
			Method:          MethodGetStatus,
			Params:          json.RawMessage(rawParams),
		})
		if err == nil || err.Code != CodeInvalidRequest {
			t.Fatalf("expected non-object params %s to fail ValidateRequest, got %v", rawParams, err)
		}
	}

	// RFC3339Nano fractional timestamps accepted; finished < started rejected.
	nanoProof := validProof
	nanoProof.StatementInput.ExecutionStartedAt = "2026-12-16T12:00:00.123456Z"
	nanoProof.StatementInput.ExecutionFinishedAt = "2026-12-16T12:00:00.654321Z"
	if err := ValidateSignProofBundleParams(nanoProof, reqID); err != nil {
		t.Fatalf("expected RFC3339Nano timestamps to pass, got %v", err)
	}
	reversedTime := validProof
	reversedTime.StatementInput.ExecutionStartedAt = "2026-12-16T12:00:10Z"
	reversedTime.StatementInput.ExecutionFinishedAt = "2026-12-16T12:00:05Z"
	if err := ValidateSignProofBundleParams(reversedTime, reqID); err == nil || err.Code != CodeInvalidRequest {
		t.Fatalf("expected finished < started to fail, got %v", err)
	}
}
