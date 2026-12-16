package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"strconv"
	"strings"
	"testing"
	"time"
)

func buildSyntheticTPMSAttestQuote(t *testing.T, extraData []byte, pcrs []int, pcrValues map[int][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, uint32(tpmGeneratedValue))
	_ = binary.Write(&buf, binary.BigEndian, uint16(tpmSTAttestQuote))

	// qualifiedSigner: TPM2B_NAME (4-byte dummy name)
	qSigner := []byte{0x00, 0x0b, 0xaa, 0xbb}
	_ = binary.Write(&buf, binary.BigEndian, uint16(len(qSigner)))
	buf.Write(qSigner)

	// extraData: TPM2B_DATA
	_ = binary.Write(&buf, binary.BigEndian, uint16(len(extraData)))
	buf.Write(extraData)

	// TPMS_CLOCK_INFO
	_ = binary.Write(&buf, binary.BigEndian, uint64(123456))
	_ = binary.Write(&buf, binary.BigEndian, uint32(1))
	_ = binary.Write(&buf, binary.BigEndian, uint32(2))
	_ = binary.Write(&buf, binary.BigEndian, uint8(1))

	// firmwareVersion
	_ = binary.Write(&buf, binary.BigEndian, uint64(0x0007005500000000))

	// TPML_PCR_SELECTION (1 SHA-256 selection, 3-byte bitmap for 24 PCRs)
	_ = binary.Write(&buf, binary.BigEndian, uint32(1))
	_ = binary.Write(&buf, binary.BigEndian, uint16(tpmAlgSHA256))
	_ = binary.Write(&buf, binary.BigEndian, uint8(3))
	var bitmap [3]byte
	h := sha256.New()
	for _, idx := range pcrs {
		bitmap[idx/8] |= 1 << (idx % 8)
		_, _ = h.Write(pcrValues[idx])
	}
	buf.Write(bitmap[:])

	// pcrDigest: TPM2B_DIGEST
	digest := h.Sum(nil)
	_ = binary.Write(&buf, binary.BigEndian, uint16(len(digest)))
	buf.Write(digest)

	return buf.Bytes()
}

func makeMacOSQuoteJSON(t *testing.T, rootPriv, sessionPriv *ecdsa.PrivateKey, nonce []byte, purpose, specHash string, now time.Time) []byte {
	t.Helper()
	del := makeAppleSEDelegation(t, rootPriv, sessionPriv, testDeviceID, testSessionID, AuthMethodTouchID, now.Add(-5*time.Minute), now.Add(4*time.Hour-5*time.Minute))
	nonceB64 := base64.StdEncoding.EncodeToString(nonce)
	issuedAtStr := now.UTC().Format(time.RFC3339)

	inner := MacOSSEQuotePayload{
		Domain:     MacOSQuoteDomainV1,
		DeviceID:   testDeviceID,
		NonceB64:   nonceB64,
		Purpose:    purpose,
		CISpecHash: specHash,
		IssuedAt:   issuedAtStr,
	}
	innerBytes, err := json.Marshal(inner)
	if err != nil {
		t.Fatalf("marshal inner quote: %v", err)
	}
	sig := mustSignECDSA(t, sessionPriv, innerBytes)

	q := HardwareQuote{
		QuoteVersion:       QuoteVersion1,
		HardwareBackend:    BackendAppleSecureEnclave,
		DeviceID:           testDeviceID,
		NonceB64:           nonceB64,
		Purpose:            purpose,
		CISpecHash:         specHash,
		IssuedAt:           issuedAtStr,
		QuotePayloadB64:    base64.StdEncoding.EncodeToString(innerBytes),
		SignatureB64:       base64.StdEncoding.EncodeToString(sig),
		KeyAlgorithm:       KeyAlgorithmES256,
		SignerPublicKeyPEM: del.SessionPublicKeyPEM,
		SessionDelegation:  del,
	}
	raw, err := json.Marshal(q)
	if err != nil {
		t.Fatalf("marshal macOS quote: %v", err)
	}
	return raw
}

func makeLinuxTPMQuoteJSON(t *testing.T, akPriv *ecdsa.PrivateKey, nonce []byte, purpose, specHash string, pcrs []int, now time.Time) []byte {
	t.Helper()
	akSPKI, _ := x509.MarshalPKIXPublicKey(&akPriv.PublicKey)
	akPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: akSPKI}))
	nonceB64 := base64.StdEncoding.EncodeToString(nonce)
	qd := LinuxTPMQualifyingData(nonce, testDeviceID, purpose, specHash)

	rawPCRs := make(map[int][]byte, len(pcrs))
	hexPCRs := make(map[string]string, len(pcrs))
	for _, idx := range pcrs {
		val := sha256.Sum256([]byte("pcr-" + strconv.Itoa(idx)))
		rawPCRs[idx] = val[:]
		hexPCRs[strconv.Itoa(idx)] = hex.EncodeToString(val[:])
	}

	attestBytes := buildSyntheticTPMSAttestQuote(t, qd[:], pcrs, rawPCRs)
	sig := mustSignECDSA(t, akPriv, attestBytes)

	q := HardwareQuote{
		QuoteVersion:       QuoteVersion1,
		HardwareBackend:    BackendLinuxTPM2,
		DeviceID:           testDeviceID,
		NonceB64:           nonceB64,
		Purpose:            purpose,
		CISpecHash:         specHash,
		IssuedAt:           now.UTC().Format(time.RFC3339),
		QuotePayloadB64:    base64.StdEncoding.EncodeToString(attestBytes),
		SignatureB64:       base64.StdEncoding.EncodeToString(sig),
		KeyAlgorithm:       KeyAlgorithmES256,
		SignerPublicKeyPEM: akPEM,
		TPMPCRValues:       hexPCRs,
	}
	raw, err := json.Marshal(q)
	if err != nil {
		t.Fatalf("marshal Linux TPM quote: %v", err)
	}
	return raw
}

func TestVerifyHardwareQuoteMacOSAndLinuxHappyPath(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	nonce := bytes.Repeat([]byte{0x5a}, 32)

	t.Run("macos_device_enrollment_and_tier1b_lease", func(t *testing.T) {
		rootPriv, _, _ := mustGenerateP256(t)
		sessionPriv, _, _ := mustGenerateP256(t)

		enrollRaw := makeMacOSQuoteJSON(t, rootPriv, sessionPriv, nonce, QuotePurposeDeviceEnrollment, "", now)
		vq, err := VerifyHardwareQuote(enrollRaw, &rootPriv.PublicKey, QuoteVerifyOptions{
			Now:              now,
			ExpectedNonce:    nonce,
			ExpectedPurpose:  QuotePurposeDeviceEnrollment,
			ExpectedDeviceID: testDeviceID,
		})
		if err != nil {
			t.Fatalf("VerifyHardwareQuote(macOS enrollment) failed: %v", err)
		}
		if vq.MacOSPayload == nil || vq.MacOSPayload.Purpose != QuotePurposeDeviceEnrollment || vq.MacOSPayload.CISpecHash != "" {
			t.Fatalf("unexpected macOS enrollment quote payload: %+v", vq.MacOSPayload)
		}

		leaseRaw := makeMacOSQuoteJSON(t, rootPriv, sessionPriv, nonce, QuotePurposeTier1BLease, testSpecHash, now)
		vqLease, err := VerifyHardwareQuote(leaseRaw, &rootPriv.PublicKey, QuoteVerifyOptions{
			Now:                now,
			ExpectedNonce:      nonce,
			ExpectedPurpose:    QuotePurposeTier1BLease,
			ExpectedCISpecHash: testSpecHash,
			ExpectedDeviceID:   testDeviceID,
		})
		if err != nil {
			t.Fatalf("VerifyHardwareQuote(macOS tier1b_lease) failed: %v", err)
		}
		if vqLease.MacOSPayload.CISpecHash != testSpecHash {
			t.Fatalf("unexpected macOS lease ci_spec_hash: %q", vqLease.MacOSPayload.CISpecHash)
		}
	})

	t.Run("linux_tpm2_enrollment_and_tier1b_lease_multi_pcr", func(t *testing.T) {
		akPriv, _, _ := mustGenerateP256(t)

		enrollRaw := makeLinuxTPMQuoteJSON(t, akPriv, nonce, QuotePurposeDeviceEnrollment, "", []int{0, 7}, now)
		vq, err := VerifyHardwareQuote(enrollRaw, &akPriv.PublicKey, QuoteVerifyOptions{
			Now:              now,
			ExpectedNonce:    nonce,
			ExpectedPurpose:  QuotePurposeDeviceEnrollment,
			ExpectedDeviceID: testDeviceID,
			ExpectedPCRs:     []int{0, 7},
		})
		if err != nil {
			t.Fatalf("VerifyHardwareQuote(Linux enrollment) failed: %v", err)
		}
		if vq.TPMAttest == nil || len(vq.TPMAttest.SelectedPCRs) != 2 {
			t.Fatalf("unexpected Linux TPMS_ATTEST: %+v", vq.TPMAttest)
		}

		tenPCRs := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
		leaseRaw := makeLinuxTPMQuoteJSON(t, akPriv, nonce, QuotePurposeTier1BLease, testSpecHash, tenPCRs, now)
		vqLease, err := VerifyHardwareQuote(leaseRaw, &akPriv.PublicKey, QuoteVerifyOptions{
			Now:                now,
			ExpectedNonce:      nonce,
			ExpectedPurpose:    QuotePurposeTier1BLease,
			ExpectedCISpecHash: testSpecHash,
			ExpectedPCRs:       tenPCRs,
		})
		if err != nil {
			t.Fatalf("VerifyHardwareQuote(Linux 10 PCRs) failed: %v", err)
		}
		if len(vqLease.TPMAttest.SelectedPCRs) != 10 {
			t.Fatalf("expected 10 selected PCRs, got %v", vqLease.TPMAttest.SelectedPCRs)
		}
	})
}

func TestVerifyHardwareQuoteRejections(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	nonce := bytes.Repeat([]byte{0x42}, 32)
	rootPriv, _, _ := mustGenerateP256(t)
	sessionPriv, _, _ := mustGenerateP256(t)
	akPriv, _, _ := mustGenerateP256(t)
	attackerPriv, _, _ := mustGenerateP256(t)

	t.Run("macos_explicit_empty_ci_spec_hash_on_enrollment_rejected", func(t *testing.T) {
		raw := makeMacOSQuoteJSON(t, rootPriv, sessionPriv, nonce, QuotePurposeDeviceEnrollment, "", now)
		// Inject `"ci_spec_hash":""` into outer JSON.
		injected := strings.Replace(string(raw), `"purpose":"device_enrollment"`, `"purpose":"device_enrollment","ci_spec_hash":""`, 1)
		if _, err := VerifyHardwareQuote([]byte(injected), &rootPriv.PublicKey, QuoteVerifyOptions{Now: now, ExpectedNonce: nonce}); err == nil {
			t.Fatalf("expected explicit empty ci_spec_hash on device_enrollment to fail")
		}
	})

	t.Run("macos_forged_signature_and_nonce_mismatch", func(t *testing.T) {
		raw := makeMacOSQuoteJSON(t, rootPriv, sessionPriv, nonce, QuotePurposeDeviceEnrollment, "", now)
		if _, err := VerifyHardwareQuote(raw, &attackerPriv.PublicKey, QuoteVerifyOptions{Now: now, ExpectedNonce: nonce}); err == nil {
			t.Fatalf("expected wrong root key to fail")
		}
		wrongNonce := bytes.Repeat([]byte{0x99}, 32)
		if _, err := VerifyHardwareQuote(raw, &rootPriv.PublicKey, QuoteVerifyOptions{Now: now, ExpectedNonce: wrongNonce}); err == nil {
			t.Fatalf("expected nonce mismatch to fail")
		}
		// Empty or out-of-range ExpectedNonce must fail closed even on a valid quote.
		if _, err := VerifyHardwareQuote(raw, &rootPriv.PublicKey, QuoteVerifyOptions{Now: now}); err == nil {
			t.Fatalf("expected empty ExpectedNonce to fail closed")
		}
		if _, err := VerifyHardwareQuote(raw, &rootPriv.PublicKey, QuoteVerifyOptions{Now: now, ExpectedNonce: []byte("too-short")}); err == nil {
			t.Fatalf("expected short ExpectedNonce (<16 bytes) to fail closed")
		}
	})

	t.Run("linux_tampered_pcr_value_fails_digest_check", func(t *testing.T) {
		raw := makeLinuxTPMQuoteJSON(t, akPriv, nonce, QuotePurposeDeviceEnrollment, "", []int{0, 7}, now)
		var q HardwareQuote
		_ = json.Unmarshal(raw, &q)
		q.TPMPCRValues["0"] = strings.Repeat("0", 64)
		tampered, _ := json.Marshal(q)
		if _, err := VerifyHardwareQuote(tampered, &akPriv.PublicKey, QuoteVerifyOptions{Now: now, ExpectedNonce: nonce}); err == nil {
			t.Fatalf("expected tampered PCR value to fail digest check")
		}
	})

	t.Run("linux_wrong_qualifying_data_fails", func(t *testing.T) {
		akSPKI, _ := x509.MarshalPKIXPublicKey(&akPriv.PublicKey)
		akPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: akSPKI}))
		badQD := bytes.Repeat([]byte{0xee}, 32)
		p0 := sha256.Sum256([]byte("pcr-0"))
		attestBytes := buildSyntheticTPMSAttestQuote(t, badQD, []int{0}, map[int][]byte{0: p0[:]})
		sig := mustSignECDSA(t, akPriv, attestBytes)
		q := HardwareQuote{
			QuoteVersion:       QuoteVersion1,
			HardwareBackend:    BackendLinuxTPM2,
			DeviceID:           testDeviceID,
			NonceB64:           base64.StdEncoding.EncodeToString(nonce),
			Purpose:            QuotePurposeDeviceEnrollment,
			IssuedAt:           now.UTC().Format(time.RFC3339),
			QuotePayloadB64:    base64.StdEncoding.EncodeToString(attestBytes),
			SignatureB64:       base64.StdEncoding.EncodeToString(sig),
			KeyAlgorithm:       KeyAlgorithmES256,
			SignerPublicKeyPEM: akPEM,
			TPMPCRValues:       map[string]string{"0": hex.EncodeToString(p0[:])},
		}
		raw, _ := json.Marshal(q)
		if _, err := VerifyHardwareQuote(raw, &akPriv.PublicKey, QuoteVerifyOptions{Now: now, ExpectedNonce: nonce}); err == nil {
			t.Fatalf("expected wrong QualifyingData extraData to fail")
		}
	})

	t.Run("tpms_attest_parser_malformed_inputs", func(t *testing.T) {
		p0 := sha256.Sum256([]byte("pcr-0"))
		valid := buildSyntheticTPMSAttestQuote(t, make([]byte, 32), []int{0}, map[int][]byte{0: p0[:]})

		// Bad magic.
		badMagic := append([]byte(nil), valid...)
		badMagic[0] ^= 0xff
		if _, err := ParseTPMSAttestQuote(badMagic); err == nil {
			t.Fatalf("expected bad magic to fail")
		}

		// Bad type (TPM_ST_ATTEST_CERTIFY = 0x8017 instead of 0x8018).
		badType := append([]byte(nil), valid...)
		binary.BigEndian.PutUint16(badType[4:6], 0x8017)
		if _, err := ParseTPMSAttestQuote(badType); err == nil {
			t.Fatalf("expected non-quote attest type to fail")
		}

		// Trailing garbage bytes.
		withTrailing := append(append([]byte(nil), valid...), 0x00)
		if _, err := ParseTPMSAttestQuote(withTrailing); err == nil {
			t.Fatalf("expected trailing bytes to fail")
		}

		// Truncated input.
		if _, err := ParseTPMSAttestQuote(valid[:10]); err == nil {
			t.Fatalf("expected truncated TPMS_ATTEST to fail")
		}

		// Empty qualifiedSigner must fail.
		var emptyQS bytes.Buffer
		_ = binary.Write(&emptyQS, binary.BigEndian, uint32(tpmGeneratedValue))
		_ = binary.Write(&emptyQS, binary.BigEndian, uint16(tpmSTAttestQuote))
		_ = binary.Write(&emptyQS, binary.BigEndian, uint16(0)) // empty qualifiedSigner
		_ = binary.Write(&emptyQS, binary.BigEndian, uint16(32))
		emptyQS.Write(make([]byte, 32))
		_ = binary.Write(&emptyQS, binary.BigEndian, uint64(1))
		_ = binary.Write(&emptyQS, binary.BigEndian, uint32(1))
		_ = binary.Write(&emptyQS, binary.BigEndian, uint32(1))
		_ = binary.Write(&emptyQS, binary.BigEndian, uint8(1))
		_ = binary.Write(&emptyQS, binary.BigEndian, uint64(1))
		_ = binary.Write(&emptyQS, binary.BigEndian, uint32(1))
		_ = binary.Write(&emptyQS, binary.BigEndian, uint16(tpmAlgSHA256))
		_ = binary.Write(&emptyQS, binary.BigEndian, uint8(3))
		emptyQS.Write([]byte{0x01, 0x00, 0x00})
		_ = binary.Write(&emptyQS, binary.BigEndian, uint16(32))
		emptyQS.Write(make([]byte, 32))
		if _, err := ParseTPMSAttestQuote(emptyQS.Bytes()); err == nil {
			t.Fatalf("expected empty qualifiedSigner to fail")
		}

		// Non-SHA-256 zero-bitmap PCR selection must fail.
		var nonSHA256 bytes.Buffer
		_ = binary.Write(&nonSHA256, binary.BigEndian, uint32(tpmGeneratedValue))
		_ = binary.Write(&nonSHA256, binary.BigEndian, uint16(tpmSTAttestQuote))
		_ = binary.Write(&nonSHA256, binary.BigEndian, uint16(4))
		nonSHA256.Write([]byte{0x00, 0x0b, 0xaa, 0xbb})
		_ = binary.Write(&nonSHA256, binary.BigEndian, uint16(32))
		nonSHA256.Write(make([]byte, 32))
		_ = binary.Write(&nonSHA256, binary.BigEndian, uint64(1))
		_ = binary.Write(&nonSHA256, binary.BigEndian, uint32(1))
		_ = binary.Write(&nonSHA256, binary.BigEndian, uint32(1))
		_ = binary.Write(&nonSHA256, binary.BigEndian, uint8(1))
		_ = binary.Write(&nonSHA256, binary.BigEndian, uint64(1))
		_ = binary.Write(&nonSHA256, binary.BigEndian, uint32(2))
		_ = binary.Write(&nonSHA256, binary.BigEndian, uint16(0x0004)) // TPM_ALG_SHA1 with zero bitmap
		_ = binary.Write(&nonSHA256, binary.BigEndian, uint8(3))
		nonSHA256.Write([]byte{0x00, 0x00, 0x00})
		_ = binary.Write(&nonSHA256, binary.BigEndian, uint16(tpmAlgSHA256))
		_ = binary.Write(&nonSHA256, binary.BigEndian, uint8(3))
		nonSHA256.Write([]byte{0x01, 0x00, 0x00})
		_ = binary.Write(&nonSHA256, binary.BigEndian, uint16(32))
		nonSHA256.Write(make([]byte, 32))
		if _, err := ParseTPMSAttestQuote(nonSHA256.Bytes()); err == nil {
			t.Fatalf("expected non-SHA-256 zero-bitmap PCR selection to fail")
		}
	})

	t.Run("macos_valid_delegation_forged_quote_sig_and_inner_outer_tampering", func(t *testing.T) {
		raw := makeMacOSQuoteJSON(t, rootPriv, sessionPriv, nonce, QuotePurposeTier1BLease, testSpecHash, now)
		var q HardwareQuote
		_ = json.Unmarshal(raw, &q)

		// Valid delegation, forged quote signature (signed by attacker).
		payloadBytes, _ := base64.StdEncoding.DecodeString(q.QuotePayloadB64)
		forgedSig := q
		forgedSig.SignatureB64 = base64.StdEncoding.EncodeToString(mustSignECDSA(t, attackerPriv, payloadBytes))
		forgedSigRaw, _ := json.Marshal(forgedSig)
		if _, err := VerifyHardwareQuote(forgedSigRaw, &rootPriv.PublicKey, QuoteVerifyOptions{Now: now, ExpectedNonce: nonce}); err == nil {
			t.Fatalf("expected forged macOS quote signature under valid delegation to fail")
		}

		// Inner vs outer tampering signed by sessionPriv: mismatching nonce_b64, purpose, ci_spec_hash, device_id, issued_at, domain.
		innerTamperCases := []struct {
			name   string
			mutate func(*MacOSSEQuotePayload)
		}{
			{"nonce", func(p *MacOSSEQuotePayload) { p.NonceB64 = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x01}, 32)) }},
			{"purpose", func(p *MacOSSEQuotePayload) { p.Purpose = QuotePurposeDeviceEnrollment; p.CISpecHash = "" }},
			{"ci_spec_hash", func(p *MacOSSEQuotePayload) { p.CISpecHash = "sha256:" + strings.Repeat("1", 64) }},
			{"device_id", func(p *MacOSSEQuotePayload) { p.DeviceID = "dev_019b1234-5678-7000-8000-000000000099" }},
			{"issued_at", func(p *MacOSSEQuotePayload) { p.IssuedAt = now.Add(-1 * time.Second).UTC().Format(time.RFC3339) }},
			{"domain", func(p *MacOSSEQuotePayload) { p.Domain = "semel.se.quote.v2" }},
		}
		for _, tc := range innerTamperCases {
			t.Run("inner_"+tc.name, func(t *testing.T) {
				var inner MacOSSEQuotePayload
				_ = json.Unmarshal(payloadBytes, &inner)
				tc.mutate(&inner)
				innerRaw, _ := json.Marshal(inner)
				tampered := q
				tampered.QuotePayloadB64 = base64.StdEncoding.EncodeToString(innerRaw)
				tampered.SignatureB64 = base64.StdEncoding.EncodeToString(mustSignECDSA(t, sessionPriv, innerRaw))
				tamperedRaw, _ := json.Marshal(tampered)
				if _, err := VerifyHardwareQuote(tamperedRaw, &rootPriv.PublicKey, QuoteVerifyOptions{Now: now, ExpectedNonce: nonce}); err == nil {
					t.Fatalf("expected inner-vs-outer %s mismatch to fail", tc.name)
				}
			})
		}
	})

	t.Run("linux_forged_sig_wrong_ak_and_multi_selection_pcr_order", func(t *testing.T) {
		raw := makeLinuxTPMQuoteJSON(t, akPriv, nonce, QuotePurposeTier1BLease, testSpecHash, []int{0, 7}, now)
		var q HardwareQuote
		_ = json.Unmarshal(raw, &q)
		attestBytes, _ := base64.StdEncoding.DecodeString(q.QuotePayloadB64)

		// Wrong AK trusted key.
		if _, err := VerifyHardwareQuote(raw, &attackerPriv.PublicKey, QuoteVerifyOptions{Now: now, ExpectedNonce: nonce}); err == nil {
			t.Fatalf("expected wrong AK trusted key to fail")
		}
		// Forged Linux quote signature.
		forged := q
		forged.SignatureB64 = base64.StdEncoding.EncodeToString(mustSignECDSA(t, attackerPriv, attestBytes))
		forgedRaw, _ := json.Marshal(forged)
		if _, err := VerifyHardwareQuote(forgedRaw, &akPriv.PublicKey, QuoteVerifyOptions{Now: now, ExpectedNonce: nonce}); err == nil {
			t.Fatalf("expected forged Linux quote signature to fail")
		}

		// Multi-selection TPML_PCR_SELECTION where selection 1 has PCR [7] and selection 2 has PCR [0]:
		// PCRDigest = SHA256(pcr7 || pcr0) (NOT sorted [0, 7]).
		akSPKI, _ := x509.MarshalPKIXPublicKey(&akPriv.PublicKey)
		akPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: akSPKI}))
		qd := LinuxTPMQualifyingData(nonce, testDeviceID, QuotePurposeDeviceEnrollment, "")
		p0 := sha256.Sum256([]byte("pcr-0"))
		p7 := sha256.Sum256([]byte("pcr-7"))
		var multi bytes.Buffer
		_ = binary.Write(&multi, binary.BigEndian, uint32(tpmGeneratedValue))
		_ = binary.Write(&multi, binary.BigEndian, uint16(tpmSTAttestQuote))
		_ = binary.Write(&multi, binary.BigEndian, uint16(4))
		multi.Write([]byte{0x00, 0x0b, 0xaa, 0xbb})
		_ = binary.Write(&multi, binary.BigEndian, uint16(len(qd)))
		multi.Write(qd[:])
		_ = binary.Write(&multi, binary.BigEndian, uint64(1))
		_ = binary.Write(&multi, binary.BigEndian, uint32(1))
		_ = binary.Write(&multi, binary.BigEndian, uint32(1))
		_ = binary.Write(&multi, binary.BigEndian, uint8(1))
		_ = binary.Write(&multi, binary.BigEndian, uint64(1))
		_ = binary.Write(&multi, binary.BigEndian, uint32(2)) // two selections
		// Selection 0: PCR 7
		_ = binary.Write(&multi, binary.BigEndian, uint16(tpmAlgSHA256))
		_ = binary.Write(&multi, binary.BigEndian, uint8(3))
		multi.Write([]byte{1 << 7, 0, 0})
		// Selection 1: PCR 0
		_ = binary.Write(&multi, binary.BigEndian, uint16(tpmAlgSHA256))
		_ = binary.Write(&multi, binary.BigEndian, uint8(3))
		multi.Write([]byte{1 << 0, 0, 0})
		h := sha256.New()
		_, _ = h.Write(p7[:])
		_, _ = h.Write(p0[:])
		dig := h.Sum(nil)
		_ = binary.Write(&multi, binary.BigEndian, uint16(len(dig)))
		multi.Write(dig)

		multiAttest := multi.Bytes()
		multiQuote := HardwareQuote{
			QuoteVersion:       QuoteVersion1,
			HardwareBackend:    BackendLinuxTPM2,
			DeviceID:           testDeviceID,
			NonceB64:           base64.StdEncoding.EncodeToString(nonce),
			Purpose:            QuotePurposeDeviceEnrollment,
			IssuedAt:           now.UTC().Format(time.RFC3339),
			QuotePayloadB64:    base64.StdEncoding.EncodeToString(multiAttest),
			SignatureB64:       base64.StdEncoding.EncodeToString(mustSignECDSA(t, akPriv, multiAttest)),
			KeyAlgorithm:       KeyAlgorithmES256,
			SignerPublicKeyPEM: akPEM,
			TPMPCRValues: map[string]string{
				"0": hex.EncodeToString(p0[:]),
				"7": hex.EncodeToString(p7[:]),
			},
		}
		multiRaw, _ := json.Marshal(multiQuote)
		vq, err := VerifyHardwareQuote(multiRaw, &akPriv.PublicKey, QuoteVerifyOptions{
			Now:           now,
			ExpectedNonce: nonce,
			ExpectedPCRs:  []int{0, 7},
		})
		if err != nil {
			t.Fatalf("expected multi-selection PCR order [7, 0] to verify, got: %v", err)
		}
		if len(vq.TPMAttest.SelectedPCRs) != 2 || vq.TPMAttest.SelectedPCRs[0] != 7 || vq.TPMAttest.SelectedPCRs[1] != 0 {
			t.Fatalf("expected SelectedPCRs=[7, 0] preserving selection order, got %v", vq.TPMAttest.SelectedPCRs)
		}
	})

	t.Run("freshness_expected_options_size_null_case_and_nil_key_safety", func(t *testing.T) {
		// Stale quote fails when Now/MaxAge/MaxFutureSkew default fail-closed.
		staleTime := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
		staleRaw := makeMacOSQuoteJSON(t, rootPriv, sessionPriv, nonce, QuotePurposeDeviceEnrollment, "", staleTime)
		if _, err := VerifyHardwareQuote(staleRaw, &rootPriv.PublicKey, QuoteVerifyOptions{ExpectedNonce: nonce}); err == nil {
			t.Fatalf("expected default QuoteVerifyOptions to reject stale quote fail-closed")
		}

		// Future quote (>60s) fails.
		freshRaw := makeLinuxTPMQuoteJSON(t, akPriv, nonce, QuotePurposeTier1BLease, testSpecHash, []int{0, 7}, now)
		if _, err := VerifyHardwareQuote(freshRaw, &akPriv.PublicKey, QuoteVerifyOptions{Now: now.Add(-61 * time.Second), ExpectedNonce: nonce}); err == nil {
			t.Fatalf("expected future quote (>60s) to fail")
		}
		if _, err := VerifyHardwareQuote(freshRaw, &akPriv.PublicKey, QuoteVerifyOptions{Now: now.Add(24*time.Hour + time.Second), ExpectedNonce: nonce}); err == nil {
			t.Fatalf("expected stale quote (>24h) to fail")
		}

		// Mismatched ExpectedPurpose, ExpectedCISpecHash, ExpectedDeviceID, ExpectedPCRs.
		if _, err := VerifyHardwareQuote(freshRaw, &akPriv.PublicKey, QuoteVerifyOptions{Now: now, ExpectedNonce: nonce, ExpectedPurpose: QuotePurposeDeviceEnrollment}); err == nil {
			t.Fatalf("expected ExpectedPurpose mismatch to fail")
		}
		if _, err := VerifyHardwareQuote(freshRaw, &akPriv.PublicKey, QuoteVerifyOptions{Now: now, ExpectedNonce: nonce, ExpectedCISpecHash: "sha256:" + strings.Repeat("1", 64)}); err == nil {
			t.Fatalf("expected ExpectedCISpecHash mismatch to fail")
		}
		if _, err := VerifyHardwareQuote(freshRaw, &akPriv.PublicKey, QuoteVerifyOptions{Now: now, ExpectedNonce: nonce, ExpectedDeviceID: "dev_019b1234-5678-7000-8000-000000000099"}); err == nil {
			t.Fatalf("expected ExpectedDeviceID mismatch to fail")
		}
		if _, err := VerifyHardwareQuote(freshRaw, &akPriv.PublicKey, QuoteVerifyOptions{Now: now, ExpectedNonce: nonce, ExpectedPCRs: []int{0, 1}}); err == nil {
			t.Fatalf("expected ExpectedPCRs mismatch to fail")
		}

		// Oversized quote (> 65536 bytes) rejected.
		if _, err := VerifyHardwareQuote(bytes.Repeat([]byte(" "), MaxQuoteBytes+1), &akPriv.PublicKey, QuoteVerifyOptions{Now: now, ExpectedNonce: nonce}); err == nil {
			t.Fatalf("expected oversized quote >65536B to fail")
		}

		// Case-variant and null cross-platform fields rejected.
		upperSpec := strings.Replace(string(freshRaw), `"ci_spec_hash"`, `"CI_SPEC_HASH"`, 1)
		if _, err := VerifyHardwareQuote([]byte(upperSpec), &akPriv.PublicKey, QuoteVerifyOptions{Now: now, ExpectedNonce: nonce}); err == nil {
			t.Fatalf("expected case-variant CI_SPEC_HASH to fail")
		}
		nullDelOnLinux := strings.Replace(string(freshRaw), `"hardware_backend":"linux_tpm2"`, `"hardware_backend":"linux_tpm2","session_delegation":null`, 1)
		if _, err := VerifyHardwareQuote([]byte(nullDelOnLinux), &akPriv.PublicKey, QuoteVerifyOptions{Now: now, ExpectedNonce: nonce}); err == nil {
			t.Fatalf("expected session_delegation:null on Linux quote to fail")
		}
		macEnrollRaw := makeMacOSQuoteJSON(t, rootPriv, sessionPriv, nonce, QuotePurposeDeviceEnrollment, "", now)
		nullPCROnMac := strings.Replace(string(macEnrollRaw), `"hardware_backend":"apple_secure_enclave"`, `"hardware_backend":"apple_secure_enclave","tpm_pcr_values":null`, 1)
		if _, err := VerifyHardwareQuote([]byte(nullPCROnMac), &rootPriv.PublicKey, QuoteVerifyOptions{Now: now, ExpectedNonce: nonce}); err == nil {
			t.Fatalf("expected tpm_pcr_values:null on macOS quote to fail")
		}

		// Nil-coordinate public key returns error without panicking.
		badKey := &ecdsa.PublicKey{Curve: elliptic.P256()}
		if _, err := VerifyHardwareQuote(freshRaw, badKey, QuoteVerifyOptions{Now: now, ExpectedNonce: nonce}); err == nil {
			t.Fatalf("expected uninitialized P-256 public key with nil X/Y to return error")
		}
	})
}
