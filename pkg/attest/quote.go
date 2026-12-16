package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"
)

const (
	tpmGeneratedValue uint32 = 0xFF544347
	tpmSTAttestQuote  uint16 = 0x8018
	tpmAlgSHA256      uint16 = 0x000B
	maxPCRSelections  uint32 = 16
	maxPCRSelectBytes uint8  = 8
)

// LinuxTPMQualifyingData computes the canonical 32-byte QualifyingData digest passed to TPM2_Quote:
// SHA256("semel.tpm.quote.v1\x00" || decoded_nonce_bytes || "\x00" || device_id || "\x00" || purpose || "\x00" || ci_spec_hash_or_empty).
func LinuxTPMQualifyingData(decodedNonce []byte, deviceID, purpose, ciSpecHash string) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(LinuxTPMQuoteDomainV1))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(decodedNonce)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(deviceID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(purpose))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(ciSpecHash))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ParseTPMSAttestQuote parses a raw TPM 2.0 TPMS_ATTEST binary structure for TPM2_Quote
// without external TPM library dependencies. SelectedPCRs preserves exact TPML_PCR_SELECTION
// order so callers hash PCR values in the identical order used by the TPM to compute PCRDigest.
func ParseTPMSAttestQuote(raw []byte) (*TPMSAttestQuote, error) {
	r := &tpmReader{buf: raw}

	magic, err := r.readUint32()
	if err != nil {
		return nil, fmt.Errorf("read TPMS_ATTEST magic: %w", err)
	}
	if magic != tpmGeneratedValue {
		return nil, fmt.Errorf("invalid TPMS_ATTEST magic 0x%08x (expected 0x%08x)", magic, tpmGeneratedValue)
	}

	attestType, err := r.readUint16()
	if err != nil {
		return nil, fmt.Errorf("read TPMS_ATTEST type: %w", err)
	}
	if attestType != tpmSTAttestQuote {
		return nil, fmt.Errorf("unexpected TPMS_ATTEST type 0x%04x (expected 0x%04x TPM_ST_ATTEST_QUOTE)", attestType, tpmSTAttestQuote)
	}

	qualifiedSigner, err := r.readSizedBytes()
	if err != nil {
		return nil, fmt.Errorf("read TPMS_ATTEST qualifiedSigner: %w", err)
	}
	if len(qualifiedSigner) == 0 {
		return nil, errors.New("TPMS_ATTEST qualifiedSigner is empty")
	}
	extraData, err := r.readSizedBytes()
	if err != nil {
		return nil, fmt.Errorf("read TPMS_ATTEST extraData: %w", err)
	}

	// TPMS_CLOCK_INFO: clock (uint64), resetCount (uint32), restartCount (uint32), safe (uint8).
	clockVal, err := r.readUint64()
	if err != nil {
		return nil, fmt.Errorf("read TPMS_CLOCK_INFO.clock: %w", err)
	}
	resetCount, err := r.readUint32()
	if err != nil {
		return nil, fmt.Errorf("read TPMS_CLOCK_INFO.resetCount: %w", err)
	}
	restartCount, err := r.readUint32()
	if err != nil {
		return nil, fmt.Errorf("read TPMS_CLOCK_INFO.restartCount: %w", err)
	}
	safeByte, err := r.readUint8()
	if err != nil {
		return nil, fmt.Errorf("read TPMS_CLOCK_INFO.safe: %w", err)
	}
	if safeByte != 0 && safeByte != 1 {
		return nil, fmt.Errorf("invalid TPMS_CLOCK_INFO.safe value %d (expected 0 or 1)", safeByte)
	}

	fwVersion, err := r.readUint64()
	if err != nil {
		return nil, fmt.Errorf("read TPMS_ATTEST firmwareVersion: %w", err)
	}

	// TPMS_QUOTE_INFO: TPML_PCR_SELECTION + TPM2B_DIGEST.
	selCount, err := r.readUint32()
	if err != nil {
		return nil, fmt.Errorf("read TPML_PCR_SELECTION.count: %w", err)
	}
	if selCount == 0 || selCount > maxPCRSelections {
		return nil, fmt.Errorf("invalid TPML_PCR_SELECTION.count %d", selCount)
	}

	seenPCR := make(map[int]struct{})
	var selectedPCRs []int
	for i := uint32(0); i < selCount; i++ {
		hashAlg, err := r.readUint16()
		if err != nil {
			return nil, fmt.Errorf("read TPMS_PCR_SELECTION[%d].hash: %w", i, err)
		}
		if hashAlg != tpmAlgSHA256 {
			return nil, fmt.Errorf("unsupported PCR bank hash algorithm 0x%04x (expected 0x%04x SHA-256)", hashAlg, tpmAlgSHA256)
		}
		sizeOfSelect, err := r.readUint8()
		if err != nil {
			return nil, fmt.Errorf("read TPMS_PCR_SELECTION[%d].sizeofSelect: %w", i, err)
		}
		if sizeOfSelect == 0 || sizeOfSelect > maxPCRSelectBytes {
			return nil, fmt.Errorf("invalid TPMS_PCR_SELECTION[%d].sizeofSelect %d", i, sizeOfSelect)
		}
		bitmap, err := r.readN(int(sizeOfSelect))
		if err != nil {
			return nil, fmt.Errorf("read TPMS_PCR_SELECTION[%d].pcrSelect: %w", i, err)
		}

		for byteIdx, mask := range bitmap {
			for bit := 0; bit < 8; bit++ {
				if (mask & (1 << bit)) == 0 {
					continue
				}
				idx := byteIdx*8 + bit
				if idx < 0 || idx > 23 {
					return nil, fmt.Errorf("PCR index %d is outside allowed range [0, 23]", idx)
				}
				if _, dup := seenPCR[idx]; dup {
					return nil, fmt.Errorf("duplicate PCR index %d in TPML_PCR_SELECTION", idx)
				}
				seenPCR[idx] = struct{}{}
				selectedPCRs = append(selectedPCRs, idx)
			}
		}
	}
	if len(selectedPCRs) == 0 {
		return nil, errors.New("TPMS_QUOTE_INFO contains zero selected SHA-256 PCRs")
	}

	pcrDigest, err := r.readSizedBytes()
	if err != nil {
		return nil, fmt.Errorf("read TPMS_QUOTE_INFO.pcrDigest: %w", err)
	}
	if len(pcrDigest) != sha256.Size {
		return nil, fmt.Errorf("unexpected TPMS_QUOTE_INFO.pcrDigest length %d (expected %d)", len(pcrDigest), sha256.Size)
	}

	if r.remaining() != 0 {
		return nil, fmt.Errorf("TPMS_ATTEST contains %d unexpected trailing bytes", r.remaining())
	}

	return &TPMSAttestQuote{
		Magic:           magic,
		Type:            attestType,
		QualifiedSigner: qualifiedSigner,
		ExtraData:       extraData,
		Clock:           clockVal,
		ResetCount:      resetCount,
		RestartCount:    restartCount,
		ClockSafe:       safeByte == 1,
		FirmwareVersion: fwVersion,
		SelectedPCRs:    selectedPCRs,
		PCRDigest:       pcrDigest,
	}, nil
}

// VerifyHardwareQuote verifies a serialized hardware quote offline against trustedPubKey.
// For macOS Secure Enclave quotes (`apple_secure_enclave`), trustedPubKey is the enrolled
// root Secure Enclave public key; verification validates the embedded session delegation
// and then the delegated session key's signature over `macos_se_quote_json`.
// For Linux TPM 2.0 quotes (`linux_tpm2`), trustedPubKey is the enrolled restricted TPM
// Attestation Key (AK) public key; verification validates the AK signature over `TPMS_ATTEST`,
// 32-byte QualifyingData binding, and PCR digest consistency.
// Freshness bounds (24h max age / 60s future skew) are always enforced fail-closed.
func VerifyHardwareQuote(quoteJSON []byte, trustedPubKey *ecdsa.PublicKey, opts QuoteVerifyOptions) (*VerifiedQuote, error) {
	if _, err := validateP256PublicKey(trustedPubKey); err != nil {
		return nil, fmt.Errorf("invalid trusted public key: %w", err)
	}
	if len(quoteJSON) == 0 {
		return nil, errors.New("hardware quote JSON is empty")
	}
	if len(quoteJSON) > MaxQuoteBytes {
		return nil, fmt.Errorf("hardware quote size %d exceeds maximum %d bytes", len(quoteJSON), MaxQuoteBytes)
	}

	quoteRequired := []string{
		"quote_version", "hardware_backend", "device_id", "nonce_b64", "purpose",
		"issued_at", "quote_payload_b64", "signature_b64", "key_algorithm", "signer_public_key_pem",
	}
	quoteAllowed := append(append([]string(nil), quoteRequired...), "ci_spec_hash", "session_delegation", "tpm_pcr_values")
	rawQuoteMap, err := parseStrictJSONObject(quoteJSON, "hardware quote", quoteRequired, quoteAllowed)
	if err != nil {
		return nil, err
	}

	if delRaw, ok := rawQuoteMap["session_delegation"]; ok {
		delFields := []string{
			"session_id", "session_public_key_pem", "issued_at", "expires_at",
			"auth_method", "delegation_payload_b64", "root_signature_b64",
		}
		if _, err := parseStrictJSONObject(delRaw, "hardware quote session_delegation", delFields, delFields); err != nil {
			return nil, err
		}
	}
	if pcrRaw, ok := rawQuoteMap["tpm_pcr_values"]; ok {
		if _, err := parseStrictJSONObject(pcrRaw, "hardware quote tpm_pcr_values", nil, nil); err != nil {
			return nil, err
		}
	}

	var q HardwareQuote
	if err := decodeStrictJSON(quoteJSON, &q); err != nil {
		return nil, fmt.Errorf("decode hardware quote: %w", err)
	}

	if q.QuoteVersion != QuoteVersion1 {
		return nil, fmt.Errorf("unsupported quote_version %q (expected %q)", q.QuoteVersion, QuoteVersion1)
	}
	if q.KeyAlgorithm != KeyAlgorithmES256 {
		return nil, fmt.Errorf("unsupported key_algorithm %q (expected %q)", q.KeyAlgorithm, KeyAlgorithmES256)
	}
	if !deviceIDPattern.MatchString(q.DeviceID) {
		return nil, fmt.Errorf("invalid quote device_id %q", q.DeviceID)
	}

	nonceBytes, err := decodeBase64Strict(q.NonceB64)
	if err != nil {
		return nil, fmt.Errorf("decode quote nonce_b64: %w", err)
	}
	if len(nonceBytes) < 16 || len(nonceBytes) > 64 {
		return nil, fmt.Errorf("decoded quote nonce length %d must be between 16 and 64 bytes", len(nonceBytes))
	}

	switch q.Purpose {
	case QuotePurposeDeviceEnrollment:
		if _, hasKey := rawQuoteMap["ci_spec_hash"]; hasKey {
			return nil, errors.New("ci_spec_hash must be omitted when purpose is device_enrollment")
		}
	case QuotePurposeTier1BLease:
		if !sha256PrefixedPattern.MatchString(q.CISpecHash) {
			return nil, errors.New("ci_spec_hash matching sha256:<64-lowercase-hex> is required when purpose is tier1b_lease")
		}
	default:
		return nil, fmt.Errorf("unsupported quote purpose %q", q.Purpose)
	}

	issuedAt, err := time.Parse(time.RFC3339Nano, q.IssuedAt)
	if err != nil {
		return nil, fmt.Errorf("invalid quote issued_at: %w", err)
	}

	// Always enforce freshness bounds fail-closed (defaulting to current UTC, 24h age, 60s skew).
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	maxAge := opts.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultMaxBundleAge
	}
	maxSkew := opts.MaxFutureSkew
	if maxSkew <= 0 {
		maxSkew = DefaultMaxFutureSkew
	}
	if now.Sub(issuedAt) > maxAge {
		return nil, fmt.Errorf("quote issued_at %s exceeds maximum age %s", issuedAt.UTC().Format(time.RFC3339), maxAge)
	}
	if issuedAt.Sub(now) > maxSkew {
		return nil, fmt.Errorf("quote issued_at %s exceeds future clock-skew tolerance %s", issuedAt.UTC().Format(time.RFC3339), maxSkew)
	}

	// Enforce mandatory freshness nonce and caller-supplied expected bindings.
	// Requiring ExpectedNonce fails closed against replays rewriting unsigned outer timestamps.
	if len(opts.ExpectedNonce) < 16 || len(opts.ExpectedNonce) > 64 {
		return nil, fmt.Errorf("expected freshness nonce must be 16..64 bytes (got %d)", len(opts.ExpectedNonce))
	}
	if !bytes.Equal(nonceBytes, opts.ExpectedNonce) {
		return nil, errors.New("quote nonce does not match expected freshness nonce")
	}
	if opts.ExpectedPurpose != "" && q.Purpose != opts.ExpectedPurpose {
		return nil, fmt.Errorf("quote purpose %q does not match expected %q", q.Purpose, opts.ExpectedPurpose)
	}
	if opts.ExpectedCISpecHash != "" && q.CISpecHash != opts.ExpectedCISpecHash {
		return nil, fmt.Errorf("quote ci_spec_hash %q does not match expected %q", q.CISpecHash, opts.ExpectedCISpecHash)
	}
	if opts.ExpectedDeviceID != "" && q.DeviceID != opts.ExpectedDeviceID {
		return nil, fmt.Errorf("quote device_id %q does not match expected %q", q.DeviceID, opts.ExpectedDeviceID)
	}

	payloadBytes, err := decodeBase64Strict(q.QuotePayloadB64)
	if err != nil {
		return nil, fmt.Errorf("decode quote_payload_b64: %w", err)
	}
	sigDER, err := decodeBase64Strict(q.SignatureB64)
	if err != nil {
		return nil, fmt.Errorf("decode signature_b64: %w", err)
	}

	signerPub, signerSPKI, err := ParsePublicKeyPEM(q.SignerPublicKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse signer_public_key_pem: %w", err)
	}

	payloadDigest := sha256.Sum256(payloadBytes)
	_, hasDelKey := rawQuoteMap["session_delegation"]
	_, hasPCRKey := rawQuoteMap["tpm_pcr_values"]

	switch q.HardwareBackend {
	case BackendAppleSecureEnclave:
		if !hasDelKey || q.SessionDelegation == nil {
			return nil, errors.New("apple_secure_enclave quote requires session_delegation")
		}
		if hasPCRKey {
			return nil, errors.New("apple_secure_enclave quote must not include tpm_pcr_values")
		}
		sessionPub, err := verifyAppleSEDelegation(q.SessionDelegation, trustedPubKey, q.DeviceID, issuedAt)
		if err != nil {
			return nil, err
		}
		if q.SignerPublicKeyPEM != q.SessionDelegation.SessionPublicKeyPEM || !signerPub.Equal(sessionPub) {
			return nil, errors.New("quote signer_public_key_pem does not match session_delegation.session_public_key_pem")
		}
		if !ecdsa.VerifyASN1(sessionPub, payloadDigest[:], sigDER) {
			return nil, errors.New("macOS Secure Enclave quote signature verification failed")
		}

		innerRequired := []string{"domain", "device_id", "nonce_b64", "purpose", "issued_at"}
		innerAllowed := append(append([]string(nil), innerRequired...), "ci_spec_hash")
		rawInner, err := parseStrictJSONObject(payloadBytes, "macOS SE quote payload", innerRequired, innerAllowed)
		if err != nil {
			return nil, err
		}
		var inner MacOSSEQuotePayload
		if err := decodeStrictJSON(payloadBytes, &inner); err != nil {
			return nil, fmt.Errorf("decode macOS SE quote payload: %w", err)
		}
		if inner.Domain != MacOSQuoteDomainV1 {
			return nil, fmt.Errorf("unexpected macOS SE quote domain %q (expected %q)", inner.Domain, MacOSQuoteDomainV1)
		}
		if inner.DeviceID != q.DeviceID {
			return nil, fmt.Errorf("inner quote device_id %q does not match outer %q", inner.DeviceID, q.DeviceID)
		}
		if inner.NonceB64 != q.NonceB64 {
			return nil, errors.New("inner quote nonce_b64 does not match outer nonce_b64")
		}
		if inner.Purpose != q.Purpose {
			return nil, fmt.Errorf("inner quote purpose %q does not match outer %q", inner.Purpose, q.Purpose)
		}
		if inner.IssuedAt != q.IssuedAt {
			return nil, fmt.Errorf("inner quote issued_at %q does not match outer %q", inner.IssuedAt, q.IssuedAt)
		}
		if q.Purpose == QuotePurposeDeviceEnrollment {
			if _, hasKey := rawInner["ci_spec_hash"]; hasKey {
				return nil, errors.New("inner quote payload must omit ci_spec_hash for device_enrollment")
			}
		} else if inner.CISpecHash != q.CISpecHash {
			return nil, fmt.Errorf("inner quote ci_spec_hash %q does not match outer %q", inner.CISpecHash, q.CISpecHash)
		}

		return &VerifiedQuote{
			Quote:           q,
			DecodedNonce:    nonceBytes,
			IssuedAt:        issuedAt,
			SignerPublicKey: sessionPub,
			MacOSPayload:    &inner,
		}, nil

	case BackendLinuxTPM2:
		if hasDelKey {
			return nil, errors.New("linux_tpm2 quote must not include session_delegation")
		}
		if !signerPub.Equal(trustedPubKey) {
			return nil, fmt.Errorf("quote signer_public_key_pem (%s) does not match enrolled TPM attestation key", SPKIFingerprint(signerSPKI))
		}
		if !ecdsa.VerifyASN1(trustedPubKey, payloadDigest[:], sigDER) {
			return nil, errors.New("Linux TPM 2.0 quote signature verification failed under attestation key")
		}

		attest, err := ParseTPMSAttestQuote(payloadBytes)
		if err != nil {
			return nil, fmt.Errorf("parse TPM2_Quote TPMS_ATTEST: %w", err)
		}
		wantQD := LinuxTPMQualifyingData(nonceBytes, q.DeviceID, q.Purpose, q.CISpecHash)
		if !bytes.Equal(attest.ExtraData, wantQD[:]) {
			return nil, errors.New("TPMS_ATTEST extraData does not match canonical 32-byte QualifyingData digest")
		}

		if len(q.TPMPCRValues) != len(attest.SelectedPCRs) {
			return nil, fmt.Errorf("tpm_pcr_values count %d does not match TPMS_ATTEST selected PCR count %d", len(q.TPMPCRValues), len(attest.SelectedPCRs))
		}

		if len(opts.ExpectedPCRs) > 0 {
			wantPCRs := normalizeUniqueSortedPCRs(opts.ExpectedPCRs)
			gotPCRs := normalizeUniqueSortedPCRs(attest.SelectedPCRs)
			if len(wantPCRs) != len(gotPCRs) {
				return nil, fmt.Errorf("quoted PCR selection %v does not match expected %v", attest.SelectedPCRs, wantPCRs)
			}
			for i := range wantPCRs {
				if wantPCRs[i] != gotPCRs[i] {
					return nil, fmt.Errorf("quoted PCR selection %v does not match expected %v", attest.SelectedPCRs, wantPCRs)
				}
			}
		}

		// Hash PCR digests in the exact TPML_PCR_SELECTION order returned by the TPM.
		pcrHasher := sha256.New()
		for _, idx := range attest.SelectedPCRs {
			key := strconv.Itoa(idx)
			hexDigest, ok := q.TPMPCRValues[key]
			if !ok {
				return nil, fmt.Errorf("tpm_pcr_values missing quoted PCR %d", idx)
			}
			if !hexSHA256Pattern.MatchString(hexDigest) {
				return nil, fmt.Errorf("tpm_pcr_values[%q] is not a valid 64-lowercase-hex SHA-256 digest", key)
			}
			rawPCR, err := hex.DecodeString(hexDigest)
			if err != nil {
				return nil, fmt.Errorf("decode tpm_pcr_values[%q]: %w", key, err)
			}
			_, _ = pcrHasher.Write(rawPCR)
		}
		if !bytes.Equal(pcrHasher.Sum(nil), attest.PCRDigest) {
			return nil, errors.New("SHA-256 of tpm_pcr_values does not match signed TPMS_QUOTE_INFO.pcrDigest")
		}

		return &VerifiedQuote{
			Quote:           q,
			DecodedNonce:    nonceBytes,
			IssuedAt:        issuedAt,
			SignerPublicKey: signerPub,
			TPMAttest:       attest,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported quote hardware_backend %q", q.HardwareBackend)
	}
}

func normalizeUniqueSortedPCRs(in []int) []int {
	seen := make(map[int]struct{}, len(in))
	out := make([]int, 0, len(in))
	for _, p := range in {
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

type tpmReader struct {
	buf []byte
	off int
}

func (r *tpmReader) remaining() int {
	return len(r.buf) - r.off
}

func (r *tpmReader) readN(n int) ([]byte, error) {
	if n < 0 || r.remaining() < n {
		return nil, fmt.Errorf("unexpected EOF: need %d bytes, have %d", n, r.remaining())
	}
	out := make([]byte, n)
	copy(out, r.buf[r.off:r.off+n])
	r.off += n
	return out, nil
}

func (r *tpmReader) readUint8() (uint8, error) {
	b, err := r.readN(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *tpmReader) readUint16() (uint16, error) {
	b, err := r.readN(2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}

func (r *tpmReader) readUint32() (uint32, error) {
	b, err := r.readN(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

func (r *tpmReader) readUint64() (uint64, error) {
	b, err := r.readN(8)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b), nil
}

func (r *tpmReader) readSizedBytes() ([]byte, error) {
	sz, err := r.readUint16()
	if err != nil {
		return nil, err
	}
	return r.readN(int(sz))
}
