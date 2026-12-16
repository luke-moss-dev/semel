package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	uuidv7BodyPattern     = `[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}`
	deviceIDPattern       = regexp.MustCompile(`^dev_` + uuidv7BodyPattern + `$`)
	sessionIDPattern      = regexp.MustCompile(`^ses_` + uuidv7BodyPattern + `$`)
	sha256PrefixedPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	treeSHA1Pattern       = regexp.MustCompile(`^[0-9a-f]{40}$`)
	treeSHA256Pattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	imageDigestPattern    = regexp.MustCompile(`^[^\s@]+@sha256:[0-9a-f]{64}$`)
	hexSHA256Pattern      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// validateP256PublicKey ensures pub is a non-nil, valid, on-curve NIST P-256 public key
// (preventing panics on uninitialized keys with nil X/Y coordinates) and returns its canonical SPKI DER.
func validateP256PublicKey(pub *ecdsa.PublicKey) ([]byte, error) {
	if pub == nil {
		return nil, errors.New("public key is nil")
	}
	if pub.Curve != elliptic.P256() {
		return nil, errors.New("public key must use NIST P-256")
	}
	if pub.X == nil || pub.Y == nil {
		return nil, errors.New("public key coordinates are nil")
	}
	if _, err := pub.ECDH(); err != nil {
		return nil, fmt.Errorf("invalid NIST P-256 public key: %w", err)
	}
	spkiDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal public key SPKI DER: %w", err)
	}
	return spkiDER, nil
}

// ParsePublicKeyPEM parses a single PEM-encoded SPKI NIST P-256 ECDSA public key
// and returns the parsed key along with its canonical SPKI DER bytes.
func ParsePublicKeyPEM(pemStr string) (*ecdsa.PublicKey, []byte, error) {
	trimmed := strings.TrimSpace(pemStr)
	if trimmed == "" {
		return nil, nil, errors.New("public key PEM is empty")
	}
	block, rest := pem.Decode([]byte(trimmed))
	if block == nil {
		return nil, nil, errors.New("public key is not valid PEM")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, nil, errors.New("public key PEM contains unexpected trailing data")
	}
	if block.Type != "PUBLIC KEY" {
		return nil, nil, fmt.Errorf("unexpected PEM block type %q (expected PUBLIC KEY)", block.Type)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse SPKI public key: %w", err)
	}
	ecPub, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, nil, fmt.Errorf("unsupported public key type %T (expected ECDSA P-256)", parsed)
	}
	canonicalDER, err := validateP256PublicKey(ecPub)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(block.Bytes, canonicalDER) {
		return nil, nil, errors.New("public key SPKI DER encoding is non-canonical")
	}
	return ecPub, canonicalDER, nil
}

// SPKIFingerprint computes "sha256:<64-lowercase-hex>" over raw SPKI DER bytes.
func SPKIFingerprint(spkiDER []byte) string {
	sum := sha256.Sum256(spkiDER)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// DSSEPAE computes DSSE v1.0 Pre-Authentication Encoding:
// "DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload.
func DSSEPAE(payloadType string, payload []byte) []byte {
	ptLen := strconv.Itoa(len(payloadType))
	bodyLen := strconv.Itoa(len(payload))
	out := make([]byte, 0, 7+len(ptLen)+1+len(payloadType)+1+len(bodyLen)+1+len(payload))
	out = append(out, "DSSEv1 "...)
	out = append(out, ptLen...)
	out = append(out, ' ')
	out = append(out, payloadType...)
	out = append(out, ' ')
	out = append(out, bodyLen...)
	out = append(out, ' ')
	out = append(out, payload...)
	return out
}

// IsSimulatedTPMManufacturer reports whether a TPM manufacturer identifier belongs
// to a software TPM simulator or emulator rather than genuine TPM 2.0 hardware.
// Trims whitespace and NUL padding bytes (e.g. swtpm/libtpms emits "IBM\x00").
func IsSimulatedTPMManufacturer(manufacturer string) bool {
	mfg := strings.ToUpper(strings.Trim(manufacturer, " \t\r\n\x00"))
	switch mfg {
	case "SIMU", "SWTP", "SWPT", "IBM":
		return true
	default:
		return false
	}
}

// VerifyOffline verifies a serialized DSSE v1.0 / in-toto v1 Proof Bundle offline against
// an enrolled NIST P-256 root Device Identity public key using strict production policy.
// Production policy rejects simulated TPM manufacturers (SIMU, SWTP, SWPT, IBM) and enforces
// the 24-hour maximum bundle age and 60-second future clock-skew bounds.
func VerifyOffline(bundleBytes []byte, rootPubKey *ecdsa.PublicKey, now time.Time) (*VerifiedProof, error) {
	return VerifyOfflineWithOptions(bundleBytes, rootPubKey, now, VerifyOptions{})
}

// VerifyOfflineWithOptions verifies a serialized Proof Bundle offline with explicit options.
func VerifyOfflineWithOptions(bundleBytes []byte, rootPubKey *ecdsa.PublicKey, now time.Time, opts VerifyOptions) (*VerifiedProof, error) {
	rootSPKI, err := validateP256PublicKey(rootPubKey)
	if err != nil {
		return nil, fmt.Errorf("invalid root public key: %w", err)
	}
	rootFP := SPKIFingerprint(rootSPKI)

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

	parsed, err := parseAndValidateStructure(bundleBytes)
	if err != nil {
		return nil, err
	}

	// Verify predicate root fingerprint and every envelope signature keyid match the enrolled root key.
	if parsed.statement.Predicate.Hardware.RootKeyFingerprint != rootFP {
		return nil, fmt.Errorf("predicate hardware.root_key_fingerprint %q does not match enrolled root key fingerprint %q", parsed.statement.Predicate.Hardware.RootKeyFingerprint, rootFP)
	}
	for i, s := range parsed.envelope.Signatures {
		if s.KeyID != rootFP {
			return nil, fmt.Errorf("DSSE signature[%d].keyid %q does not match enrolled root key fingerprint %q", i, s.KeyID, rootFP)
		}
	}

	// Verify sealed_at freshness bounds against verification time.
	if now.Sub(parsed.sealedAt) > maxAge {
		return nil, fmt.Errorf("proof bundle sealed_at %s exceeds maximum age %s relative to %s", parsed.sealedAt.Format(time.RFC3339), maxAge, now.UTC().Format(time.RFC3339))
	}
	if parsed.sealedAt.Sub(now) > maxSkew {
		return nil, fmt.Errorf("proof bundle sealed_at %s exceeds future clock-skew tolerance %s relative to %s", parsed.sealedAt.Format(time.RFC3339), maxSkew, now.UTC().Format(time.RFC3339))
	}

	pae := DSSEPAE(parsed.envelope.PayloadType, parsed.payloadBytes)
	paeDigest := sha256.Sum256(pae)

	hw := parsed.statement.Predicate.Hardware
	var signingKey *ecdsa.PublicKey

	switch hw.AttestationFormat {
	case AttestationFormatAppleSE:
		sessionPub, err := verifyAppleSEDelegation(
			hw.SessionDelegation,
			rootPubKey,
			parsed.statement.Predicate.Identity.DeviceID,
			parsed.sealedAt,
		)
		if err != nil {
			return nil, err
		}
		signingKey = sessionPub

	case AttestationFormatLinuxTPM2:
		ev := hw.TPM2Evidence
		if !opts.AllowSimulatedTPM && IsSimulatedTPMManufacturer(ev.TPMManufacturer) {
			return nil, fmt.Errorf("simulated TPM manufacturer %q is rejected in production verification mode", strings.Trim(ev.TPMManufacturer, " \t\r\n\x00"))
		}
		skPub, skSPKI, err := ParsePublicKeyPEM(ev.SigningPublicKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("parse Linux TPM signing_public_key_pem: %w", err)
		}
		skFP := SPKIFingerprint(skSPKI)
		if skFP != rootFP || !skPub.Equal(rootPubKey) {
			return nil, fmt.Errorf("Linux TPM signing key fingerprint %q does not match enrolled root key fingerprint %q", skFP, rootFP)
		}
		signingKey = skPub

	case AttestationFormatTEE:
		return nil, errors.New("attestation_format tee_enclave_v1 is reserved and not yet supported for offline verification")

	default:
		return nil, fmt.Errorf("unsupported attestation_format %q", hw.AttestationFormat)
	}

	if err := verifyAllDSSESignatures(parsed.envelope.Signatures, signingKey, rootFP, paeDigest[:]); err != nil {
		return nil, err
	}

	return &VerifiedProof{
		Envelope:           parsed.envelope,
		Statement:          parsed.statement,
		PayloadBytes:       parsed.payloadBytes,
		TreeSHA:            parsed.treeSHA,
		TreeHashAlgorithm:  parsed.treeHashAlg,
		RootKeyFingerprint: rootFP,
		SealedAt:           parsed.sealedAt,
		SigningPublicKey:   signingKey,
	}, nil
}

// ValidateSealedBundle verifies that a freshly sealed Proof Bundle returned by a local
// hardware notary is structurally valid, within the 50 KB ceiling, binds the expected
// execution parameters, satisfies sealed_at freshness bounds (24h max age / 60s future skew),
// rejects simulated TPM manufacturers, and passes ECDSA verification for every DSSE signature
// against its embedded hardware signing key before writing to disk.
func ValidateSealedBundle(bundleBytes []byte, expected ExpectedBundleBinding) (*VerifiedProof, error) {
	parsed, err := parseAndValidateStructure(bundleBytes)
	if err != nil {
		return nil, err
	}

	if expected.TreeSHA != "" && parsed.treeSHA != expected.TreeSHA {
		return nil, fmt.Errorf("sealed proof tree_sha %q does not match expected %q", parsed.treeSHA, expected.TreeSHA)
	}
	if expected.TreeHashAlgorithm != "" && parsed.treeHashAlg != expected.TreeHashAlgorithm {
		return nil, fmt.Errorf("sealed proof tree_hash_algorithm %q does not match expected %q", parsed.treeHashAlg, expected.TreeHashAlgorithm)
	}
	if expected.CISpecHash != "" && parsed.statement.Predicate.CISpecHash != expected.CISpecHash {
		return nil, fmt.Errorf("sealed proof ci_spec_hash %q does not match expected %q", parsed.statement.Predicate.CISpecHash, expected.CISpecHash)
	}
	if expected.ContainerDigest != "" && parsed.statement.Predicate.Container.ImageDigest != expected.ContainerDigest {
		return nil, fmt.Errorf("sealed proof container.image_digest %q does not match expected %q", parsed.statement.Predicate.Container.ImageDigest, expected.ContainerDigest)
	}
	if expected.Platform != "" && parsed.statement.Predicate.Container.Platform != expected.Platform {
		return nil, fmt.Errorf("sealed proof container.platform %q does not match expected %q", parsed.statement.Predicate.Container.Platform, expected.Platform)
	}
	if expected.RuntimeDriver != "" && parsed.statement.Predicate.Container.RuntimeDriver != expected.RuntimeDriver {
		return nil, fmt.Errorf("sealed proof container.runtime_driver %q does not match expected %q", parsed.statement.Predicate.Container.RuntimeDriver, expected.RuntimeDriver)
	}
	if expected.SecretTier != "" && parsed.statement.Predicate.Execution.SecretTier != expected.SecretTier {
		return nil, fmt.Errorf("sealed proof execution.secret_tier %q does not match expected %q", parsed.statement.Predicate.Execution.SecretTier, expected.SecretTier)
	}
	if expected.DeviceID != "" && parsed.statement.Predicate.Identity.DeviceID != expected.DeviceID {
		return nil, fmt.Errorf("sealed proof identity.device_id %q does not match expected %q", parsed.statement.Predicate.Identity.DeviceID, expected.DeviceID)
	}
	if expected.AgentHarnessID != "" && parsed.statement.Predicate.Identity.AgentHarnessID != expected.AgentHarnessID {
		return nil, fmt.Errorf("sealed proof identity.agent_harness_id %q does not match expected %q", parsed.statement.Predicate.Identity.AgentHarnessID, expected.AgentHarnessID)
	}

	now := expected.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if now.Sub(parsed.sealedAt) > DefaultMaxBundleAge {
		return nil, fmt.Errorf("sealed proof sealed_at %s exceeds maximum age %s", parsed.sealedAt.Format(time.RFC3339), DefaultMaxBundleAge)
	}
	if parsed.sealedAt.Sub(now) > DefaultMaxFutureSkew {
		return nil, fmt.Errorf("sealed proof sealed_at %s exceeds future clock-skew tolerance %s", parsed.sealedAt.Format(time.RFC3339), DefaultMaxFutureSkew)
	}

	pae := DSSEPAE(parsed.envelope.PayloadType, parsed.payloadBytes)
	paeDigest := sha256.Sum256(pae)

	hw := parsed.statement.Predicate.Hardware
	var signingKey *ecdsa.PublicKey

	if expected.RootPublicKey != nil {
		rootSPKI, err := validateP256PublicKey(expected.RootPublicKey)
		if err != nil {
			return nil, fmt.Errorf("expected root public key: %w", err)
		}
		if SPKIFingerprint(rootSPKI) != hw.RootKeyFingerprint {
			return nil, errors.New("sealed proof hardware.root_key_fingerprint does not match enrolled workstation root key")
		}
	}

	switch hw.AttestationFormat {
	case AttestationFormatAppleSE:
		var sessionPub *ecdsa.PublicKey
		if expected.RootPublicKey != nil {
			sessionPub, err = verifyAppleSEDelegation(
				hw.SessionDelegation,
				expected.RootPublicKey,
				parsed.statement.Predicate.Identity.DeviceID,
				parsed.sealedAt,
			)
		} else {
			sessionPub, err = validateAppleSEDelegationStructure(
				hw.SessionDelegation,
				parsed.statement.Predicate.Identity.DeviceID,
				parsed.sealedAt,
			)
		}
		if err != nil {
			return nil, err
		}
		signingKey = sessionPub

	case AttestationFormatLinuxTPM2:
		if !expected.AllowSimulatedTPM && IsSimulatedTPMManufacturer(hw.TPM2Evidence.TPMManufacturer) {
			return nil, fmt.Errorf("simulated TPM manufacturer %q is rejected", strings.Trim(hw.TPM2Evidence.TPMManufacturer, " \t\r\n\x00"))
		}
		skPub, skSPKI, err := ParsePublicKeyPEM(hw.TPM2Evidence.SigningPublicKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("parse Linux TPM signing_public_key_pem: %w", err)
		}
		if SPKIFingerprint(skSPKI) != hw.RootKeyFingerprint {
			return nil, errors.New("Linux TPM signing key fingerprint does not match hardware.root_key_fingerprint")
		}
		signingKey = skPub

	default:
		return nil, fmt.Errorf("unsupported attestation_format %q", hw.AttestationFormat)
	}

	if err := verifyAllDSSESignatures(parsed.envelope.Signatures, signingKey, hw.RootKeyFingerprint, paeDigest[:]); err != nil {
		return nil, err
	}

	return &VerifiedProof{
		Envelope:           parsed.envelope,
		Statement:          parsed.statement,
		PayloadBytes:       parsed.payloadBytes,
		TreeSHA:            parsed.treeSHA,
		TreeHashAlgorithm:  parsed.treeHashAlg,
		RootKeyFingerprint: hw.RootKeyFingerprint,
		SealedAt:           parsed.sealedAt,
		SigningPublicKey:   signingKey,
	}, nil
}

func verifyAllDSSESignatures(sigs []DSSESignature, signingKey *ecdsa.PublicKey, expectedKeyID string, paeDigest []byte) error {
	seenRaw := make([][]byte, 0, len(sigs))
	for i, s := range sigs {
		if s.KeyID != expectedKeyID {
			return fmt.Errorf("DSSE signature[%d].keyid %q does not match expected keyid %q", i, s.KeyID, expectedKeyID)
		}
		sigDER, err := decodeBase64Strict(s.Sig)
		if err != nil {
			return fmt.Errorf("decode DSSE signature[%d]: %w", i, err)
		}
		for _, prev := range seenRaw {
			if bytes.Equal(prev, sigDER) {
				return fmt.Errorf("DSSE signature[%d] duplicates an earlier signature", i)
			}
		}
		seenRaw = append(seenRaw, sigDER)
		if !ecdsa.VerifyASN1(signingKey, paeDigest, sigDER) {
			return fmt.Errorf("DSSE signature[%d] ECDSA verification failed", i)
		}
	}
	return nil
}

type parsedBundle struct {
	envelope     DSSEEnvelope
	payloadBytes []byte
	statement    InTotoStatement
	treeSHA      string
	treeHashAlg  string
	sealedAt     time.Time
}

func parseAndValidateStructure(bundleBytes []byte) (*parsedBundle, error) {
	if len(bundleBytes) == 0 {
		return nil, errors.New("proof bundle is empty")
	}
	if len(bundleBytes) > MaxProofBundleBytes {
		return nil, fmt.Errorf("proof bundle size %d exceeds maximum %d bytes", len(bundleBytes), MaxProofBundleBytes)
	}

	// Enforce exact-case, unique, non-null keys on the outer DSSE envelope and signatures array.
	envMap, err := parseStrictJSONObject(bundleBytes, "DSSE envelope",
		[]string{"payloadType", "payload", "signatures"},
		[]string{"payloadType", "payload", "signatures"},
	)
	if err != nil {
		return nil, err
	}
	sigItems, err := parseStrictJSONArray(envMap["signatures"], "DSSE signatures")
	if err != nil {
		return nil, err
	}
	for i, item := range sigItems {
		if _, err := parseStrictJSONObject(item, fmt.Sprintf("DSSE signatures[%d]", i),
			[]string{"keyid", "sig"},
			[]string{"keyid", "sig"},
		); err != nil {
			return nil, err
		}
	}

	var env DSSEEnvelope
	if err := decodeStrictJSON(bundleBytes, &env); err != nil {
		return nil, fmt.Errorf("decode DSSE envelope: %w", err)
	}

	if env.PayloadType != DSSEPayloadTypeInToto {
		return nil, fmt.Errorf("unexpected DSSE payloadType %q (expected %q)", env.PayloadType, DSSEPayloadTypeInToto)
	}
	if len(env.Signatures) < 1 || len(env.Signatures) > 2 {
		return nil, fmt.Errorf("DSSE envelope must contain 1 or 2 signatures (got %d)", len(env.Signatures))
	}
	seenSigs := make(map[string]struct{}, len(env.Signatures))
	for i, s := range env.Signatures {
		if !sha256PrefixedPattern.MatchString(s.KeyID) {
			return nil, fmt.Errorf("DSSE signature[%d].keyid %q must match sha256:<64-lowercase-hex>", i, s.KeyID)
		}
		if _, err := decodeBase64Strict(s.Sig); err != nil {
			return nil, fmt.Errorf("DSSE signature[%d].sig is not valid canonical base64: %w", i, err)
		}
		if _, dup := seenSigs[s.Sig]; dup {
			return nil, fmt.Errorf("DSSE envelope contains duplicate signature at index %d", i)
		}
		seenSigs[s.Sig] = struct{}{}
	}

	payloadBytes, err := decodeBase64Strict(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("decode DSSE payload: %w", err)
	}

	hwMap, err := validateStatementJSONTree(payloadBytes)
	if err != nil {
		return nil, err
	}

	var stmt InTotoStatement
	if err := decodeStrictJSON(payloadBytes, &stmt); err != nil {
		return nil, fmt.Errorf("decode in-toto statement: %w", err)
	}

	if stmt.Type != InTotoStatementTypeV1 {
		return nil, fmt.Errorf("unexpected in-toto statement _type %q (expected %q)", stmt.Type, InTotoStatementTypeV1)
	}
	if stmt.PredicateType != PredicateTypeHardwareExecutionV1 {
		return nil, fmt.Errorf("unexpected predicateType %q (expected %q)", stmt.PredicateType, PredicateTypeHardwareExecutionV1)
	}
	if len(stmt.Subject) != 1 {
		return nil, fmt.Errorf("in-toto statement must contain exactly 1 subject (got %d)", len(stmt.Subject))
	}
	subj := stmt.Subject[0]
	if subj.Name != SubjectNameWorkspaceSnapshot {
		return nil, fmt.Errorf("unexpected subject name %q (expected %q)", subj.Name, SubjectNameWorkspaceSnapshot)
	}
	if len(subj.Digest) != 1 {
		return nil, fmt.Errorf("subject digest must contain exactly 1 entry (got %d)", len(subj.Digest))
	}

	var treeSHA, treeHashAlg string
	if sha1Hex, ok := subj.Digest["gitTree"]; ok {
		if !treeSHA1Pattern.MatchString(sha1Hex) {
			return nil, fmt.Errorf("subject digest gitTree %q must be 40 lowercase hex characters", sha1Hex)
		}
		treeSHA = sha1Hex
		treeHashAlg = "git-sha1"
	} else if sha256Hex, ok := subj.Digest["gitTreeSha256"]; ok {
		if !treeSHA256Pattern.MatchString(sha256Hex) {
			return nil, fmt.Errorf("subject digest gitTreeSha256 %q must be 64 lowercase hex characters", sha256Hex)
		}
		treeSHA = sha256Hex
		treeHashAlg = "git-sha256"
	} else {
		return nil, errors.New("subject digest must specify either gitTree or gitTreeSha256")
	}

	pred := stmt.Predicate
	if pred.SchemaVersion != PredicateSchemaVersion1 {
		return nil, fmt.Errorf("unexpected predicate.schema_version %q (expected %q)", pred.SchemaVersion, PredicateSchemaVersion1)
	}
	if !sha256PrefixedPattern.MatchString(pred.CISpecHash) {
		return nil, fmt.Errorf("predicate.ci_spec_hash %q must match sha256:<64-lowercase-hex>", pred.CISpecHash)
	}

	// Container metadata checks.
	if strings.HasPrefix(pred.Container.ImageDigest, "-") || !imageDigestPattern.MatchString(pred.Container.ImageDigest) {
		return nil, fmt.Errorf("predicate.container.image_digest %q must include a pinned @sha256 digest", pred.Container.ImageDigest)
	}
	if pred.Container.Platform != "linux/arm64" && pred.Container.Platform != "linux/amd64" {
		return nil, fmt.Errorf("unsupported predicate.container.platform %q", pred.Container.Platform)
	}
	switch pred.Container.RuntimeDriver {
	case "apple-container", "colima", "linux-docker", "linux-podman":
	default:
		return nil, fmt.Errorf("unsupported predicate.container.runtime_driver %q", pred.Container.RuntimeDriver)
	}
	if !pred.Container.SnapshotIsolated {
		return nil, errors.New("predicate.container.snapshot_isolated must be true")
	}

	// Execution metadata checks.
	if pred.Execution.SecretTier != "Tier-1A" && pred.Execution.SecretTier != "Tier-1B" {
		return nil, fmt.Errorf("unsupported predicate.execution.secret_tier %q", pred.Execution.SecretTier)
	}
	if pred.Execution.ExitCode != 0 {
		return nil, fmt.Errorf("predicate.execution.exit_code must be 0 (got %d)", pred.Execution.ExitCode)
	}
	startedAt, err := time.Parse(time.RFC3339Nano, pred.Execution.StartedAt)
	if err != nil {
		return nil, fmt.Errorf("invalid predicate.execution.started_at: %w", err)
	}
	finishedAt, err := time.Parse(time.RFC3339Nano, pred.Execution.FinishedAt)
	if err != nil {
		return nil, fmt.Errorf("invalid predicate.execution.finished_at: %w", err)
	}
	if finishedAt.Before(startedAt) {
		return nil, errors.New("predicate.execution.finished_at precedes started_at")
	}
	sealedAt, err := time.Parse(time.RFC3339Nano, pred.Execution.SealedAt)
	if err != nil {
		return nil, fmt.Errorf("invalid predicate.execution.sealed_at: %w", err)
	}

	// Identity metadata checks.
	if !deviceIDPattern.MatchString(pred.Identity.DeviceID) {
		return nil, fmt.Errorf("invalid predicate.identity.device_id %q", pred.Identity.DeviceID)
	}
	if strings.TrimSpace(pred.Identity.HumanIdentity) == "" {
		return nil, errors.New("predicate.identity.human_identity must be non-empty")
	}
	if pred.Identity.AgentHarnessID == "" || len(pred.Identity.AgentHarnessID) > 64 {
		return nil, errors.New("predicate.identity.agent_harness_id must be non-empty and at most 64 characters")
	}

	// Hardware evidence checks (using raw hwMap for mutual-exclusion checks so even empty/null keys fail).
	hw := pred.Hardware
	if !sha256PrefixedPattern.MatchString(hw.RootKeyFingerprint) {
		return nil, fmt.Errorf("invalid predicate.hardware.root_key_fingerprint %q", hw.RootKeyFingerprint)
	}
	for i, s := range env.Signatures {
		if s.KeyID != hw.RootKeyFingerprint {
			return nil, fmt.Errorf("DSSE signature[%d].keyid %q does not match predicate.hardware.root_key_fingerprint %q", i, s.KeyID, hw.RootKeyFingerprint)
		}
	}
	if hw.KeyAlgorithm != KeyAlgorithmES256 {
		return nil, fmt.Errorf("unsupported predicate.hardware.key_algorithm %q (expected %q)", hw.KeyAlgorithm, KeyAlgorithmES256)
	}

	_, hasDelKey := hwMap["session_delegation"]
	_, hasTPMKey := hwMap["tpm2_evidence"]
	_, hasTEEKey := hwMap["tee_evidence"]

	switch hw.AttestationFormat {
	case AttestationFormatAppleSE:
		if !hasDelKey || hw.SessionDelegation == nil {
			return nil, errors.New("apple_se_delegation_v1 requires predicate.hardware.session_delegation")
		}
		if hasTPMKey || hasTEEKey {
			return nil, errors.New("apple_se_delegation_v1 must not include tpm2_evidence or tee_evidence")
		}
	case AttestationFormatLinuxTPM2:
		if !hasTPMKey || hw.TPM2Evidence == nil {
			return nil, errors.New("linux_tpm2_v1 requires predicate.hardware.tpm2_evidence")
		}
		if hasDelKey || hasTEEKey {
			return nil, errors.New("linux_tpm2_v1 must not include session_delegation or tee_evidence")
		}
		if strings.Trim(hw.TPM2Evidence.TPMManufacturer, " \t\r\n\x00") == "" {
			return nil, errors.New("linux_tpm2_v1 requires non-empty tpm_manufacturer")
		}
		if strings.Trim(hw.TPM2Evidence.FirmwareVersion, " \t\r\n\x00") == "" {
			return nil, errors.New("linux_tpm2_v1 requires non-empty firmware_version")
		}
		if hw.TPM2Evidence.EKCertFingerprintSHA256 != "" && !sha256PrefixedPattern.MatchString(hw.TPM2Evidence.EKCertFingerprintSHA256) {
			return nil, fmt.Errorf("invalid ek_cert_fingerprint_sha256 %q", hw.TPM2Evidence.EKCertFingerprintSHA256)
		}
	case AttestationFormatTEE:
		// Allowed structurally; rejected fail-closed by VerifyOffline and ValidateSealedBundle.
	default:
		return nil, fmt.Errorf("unsupported predicate.hardware.attestation_format %q", hw.AttestationFormat)
	}

	return &parsedBundle{
		envelope:     env,
		payloadBytes: payloadBytes,
		statement:    stmt,
		treeSHA:      treeSHA,
		treeHashAlg:  treeHashAlg,
		sealedAt:     sealedAt,
	}, nil
}

func validateAppleSEDelegationStructure(del *AppleSEDelegation, expectedDeviceID string, atTime time.Time) (*ecdsa.PublicKey, error) {
	if del == nil {
		return nil, errors.New("session_delegation is nil")
	}
	if !sessionIDPattern.MatchString(del.SessionID) {
		return nil, fmt.Errorf("invalid session_delegation.session_id %q", del.SessionID)
	}
	if del.AuthMethod != AuthMethodTouchID && del.AuthMethod != AuthMethodLoginPassword {
		return nil, fmt.Errorf("unsupported session_delegation.auth_method %q", del.AuthMethod)
	}
	issuedAt, err := time.Parse(time.RFC3339Nano, del.IssuedAt)
	if err != nil {
		return nil, fmt.Errorf("invalid session_delegation.issued_at: %w", err)
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, del.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("invalid session_delegation.expires_at: %w", err)
	}
	ttl := expiresAt.Sub(issuedAt)
	if ttl < MinSessionTTL || ttl > MaxSessionTTL {
		return nil, fmt.Errorf("session_delegation TTL %s is outside allowed range [%s, %s]", ttl, MinSessionTTL, MaxSessionTTL)
	}
	if atTime.Before(issuedAt) || atTime.After(expiresAt) {
		return nil, fmt.Errorf("timestamp %s falls outside session_delegation validity window [%s, %s]",
			atTime.UTC().Format(time.RFC3339), issuedAt.UTC().Format(time.RFC3339), expiresAt.UTC().Format(time.RFC3339))
	}

	sessionPub, sessionSPKI, err := ParsePublicKeyPEM(del.SessionPublicKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse session_delegation.session_public_key_pem: %w", err)
	}
	sessionFP := SPKIFingerprint(sessionSPKI)

	delPayloadBytes, err := decodeBase64Strict(del.DelegationPayloadB64)
	if err != nil {
		return nil, fmt.Errorf("decode session_delegation.delegation_payload_b64: %w", err)
	}
	if _, err := decodeBase64Strict(del.RootSignatureB64); err != nil {
		return nil, fmt.Errorf("decode session_delegation.root_signature_b64: %w", err)
	}

	delFields := []string{
		"domain", "device_id", "session_id", "session_public_key_sha256", "issued_at", "expires_at", "auth_method",
	}
	if _, err := parseStrictJSONObject(delPayloadBytes, "delegation payload", delFields, delFields); err != nil {
		return nil, err
	}
	var inner AppleSEDelegationPayload
	if err := decodeStrictJSON(delPayloadBytes, &inner); err != nil {
		return nil, fmt.Errorf("decode delegation payload JSON: %w", err)
	}
	if inner.Domain != DelegationDomainV1 {
		return nil, fmt.Errorf("unexpected delegation payload domain %q (expected %q)", inner.Domain, DelegationDomainV1)
	}
	if inner.DeviceID != expectedDeviceID {
		return nil, fmt.Errorf("delegation payload device_id %q does not match outer device_id %q", inner.DeviceID, expectedDeviceID)
	}
	if inner.SessionID != del.SessionID {
		return nil, fmt.Errorf("delegation payload session_id %q does not match outer session_id %q", inner.SessionID, del.SessionID)
	}
	if inner.SessionPublicKeySHA256 != sessionFP {
		return nil, fmt.Errorf("delegation payload session_public_key_sha256 %q does not match session_public_key_pem fingerprint %q", inner.SessionPublicKeySHA256, sessionFP)
	}
	if inner.IssuedAt != del.IssuedAt {
		return nil, fmt.Errorf("delegation payload issued_at %q does not match outer issued_at %q", inner.IssuedAt, del.IssuedAt)
	}
	if inner.ExpiresAt != del.ExpiresAt {
		return nil, fmt.Errorf("delegation payload expires_at %q does not match outer expires_at %q", inner.ExpiresAt, del.ExpiresAt)
	}
	if inner.AuthMethod != del.AuthMethod {
		return nil, fmt.Errorf("delegation payload auth_method %q does not match outer auth_method %q", inner.AuthMethod, del.AuthMethod)
	}

	return sessionPub, nil
}

func verifyAppleSEDelegation(del *AppleSEDelegation, rootPubKey *ecdsa.PublicKey, expectedDeviceID string, atTime time.Time) (*ecdsa.PublicKey, error) {
	sessionPub, err := validateAppleSEDelegationStructure(del, expectedDeviceID, atTime)
	if err != nil {
		return nil, err
	}
	delPayloadBytes, err := decodeBase64Strict(del.DelegationPayloadB64)
	if err != nil {
		return nil, fmt.Errorf("decode session_delegation.delegation_payload_b64: %w", err)
	}
	rootSigDER, err := decodeBase64Strict(del.RootSignatureB64)
	if err != nil {
		return nil, fmt.Errorf("decode session_delegation.root_signature_b64: %w", err)
	}
	delDigest := sha256.Sum256(delPayloadBytes)
	if !ecdsa.VerifyASN1(rootPubKey, delDigest[:], rootSigDER) {
		return nil, errors.New("session delegation root signature verification failed under enrolled root key")
	}
	return sessionPub, nil
}

func decodeBase64Strict(encoded string) ([]byte, error) {
	if encoded == "" {
		return nil, errors.New("base64 string is empty")
	}
	if len(encoded)%4 != 0 {
		return nil, errors.New("base64 string is missing required RFC 4648 padding")
	}
	if strings.ContainsAny(encoded, "\r\n \t-_") {
		return nil, errors.New("base64 string contains non-standard characters or whitespace")
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid RFC 4648 standard base64: %w", err)
	}
	if base64.StdEncoding.EncodeToString(decoded) != encoded {
		return nil, errors.New("non-canonical RFC 4648 base64 encoding")
	}
	return decoded, nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing data after JSON object")
	}
	return nil
}

// parseStrictJSONObject parses raw as a single JSON object enforcing exact-case key
// names, rejecting duplicate keys, rejecting unknown keys (when allowed != nil),
// rejecting raw JSON `null` values, and confirming all required keys are present.
func parseStrictJSONObject(raw []byte, label string, required []string, allowed []string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("parse %s as JSON object: %w", label, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, fmt.Errorf("%s must be a JSON object", label)
	}

	var allowedSet map[string]struct{}
	if allowed != nil {
		allowedSet = make(map[string]struct{}, len(allowed))
		for _, k := range allowed {
			allowedSet[k] = struct{}{}
		}
	}

	out := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("read %s key: %w", label, err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("%s contains non-string key", label)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("%s contains duplicate field %q", label, key)
		}
		if allowedSet != nil {
			if _, ok := allowedSet[key]; !ok {
				return nil, fmt.Errorf("%s contains unexpected or mis-cased field %q", label, key)
			}
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, fmt.Errorf("decode %s.%s: %w", label, key, err)
		}
		trimmed := bytes.TrimSpace(val)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			return nil, fmt.Errorf("%s.%s must not be null", label, key)
		}
		out[key] = val
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("close %s JSON object: %w", label, err)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, fmt.Errorf("malformed %s JSON object", label)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%s contains unexpected trailing JSON data", label)
	}

	for _, req := range required {
		if _, ok := out[req]; !ok {
			return nil, fmt.Errorf("%s is missing required field %q", label, req)
		}
	}
	return out, nil
}

func parseStrictJSONArray(raw []byte, label string) ([]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("parse %s as JSON array: %w", label, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '[' {
		return nil, fmt.Errorf("%s must be a JSON array", label)
	}
	var items []json.RawMessage
	for dec.More() {
		var elem json.RawMessage
		if err := dec.Decode(&elem); err != nil {
			return nil, fmt.Errorf("decode %s element: %w", label, err)
		}
		trimmed := bytes.TrimSpace(elem)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			return nil, fmt.Errorf("%s element must not be null", label)
		}
		items = append(items, elem)
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("close %s JSON array: %w", label, err)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != ']' {
		return nil, fmt.Errorf("malformed %s JSON array", label)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%s contains unexpected trailing JSON data", label)
	}
	return items, nil
}

func validateStatementJSONTree(payloadBytes []byte) (map[string]json.RawMessage, error) {
	topFields := []string{"_type", "subject", "predicateType", "predicate"}
	top, err := parseStrictJSONObject(payloadBytes, "in-toto statement", topFields, topFields)
	if err != nil {
		return nil, err
	}

	subjItems, err := parseStrictJSONArray(top["subject"], "in-toto subject")
	if err != nil {
		return nil, err
	}
	for i, item := range subjItems {
		subjMap, err := parseStrictJSONObject(item, fmt.Sprintf("subject[%d]", i),
			[]string{"name", "digest"},
			[]string{"name", "digest"},
		)
		if err != nil {
			return nil, err
		}
		if _, err := parseStrictJSONObject(subjMap["digest"], fmt.Sprintf("subject[%d].digest", i),
			nil,
			[]string{"gitTree", "gitTreeSha256"},
		); err != nil {
			return nil, err
		}
	}

	predFields := []string{"schema_version", "ci_spec_hash", "container", "execution", "identity", "hardware"}
	pred, err := parseStrictJSONObject(top["predicate"], "predicate", predFields, predFields)
	if err != nil {
		return nil, err
	}

	containerFields := []string{"image_digest", "platform", "runtime_driver", "snapshot_isolated"}
	if _, err := parseStrictJSONObject(pred["container"], "predicate.container", containerFields, containerFields); err != nil {
		return nil, err
	}

	execFields := []string{"secret_tier", "exit_code", "started_at", "finished_at", "sealed_at"}
	if _, err := parseStrictJSONObject(pred["execution"], "predicate.execution", execFields, execFields); err != nil {
		return nil, err
	}

	idFields := []string{"device_id", "human_identity", "agent_harness_id"}
	if _, err := parseStrictJSONObject(pred["identity"], "predicate.identity", idFields, idFields); err != nil {
		return nil, err
	}

	hwMap, err := parseStrictJSONObject(pred["hardware"], "predicate.hardware",
		[]string{"attestation_format", "root_key_fingerprint", "key_algorithm"},
		[]string{"attestation_format", "root_key_fingerprint", "key_algorithm", "session_delegation", "tpm2_evidence", "tee_evidence"},
	)
	if err != nil {
		return nil, err
	}

	if delRaw, ok := hwMap["session_delegation"]; ok {
		delFields := []string{
			"session_id", "session_public_key_pem", "issued_at", "expires_at",
			"auth_method", "delegation_payload_b64", "root_signature_b64",
		}
		if _, err := parseStrictJSONObject(delRaw, "predicate.hardware.session_delegation", delFields, delFields); err != nil {
			return nil, err
		}
	}
	if tpmRaw, ok := hwMap["tpm2_evidence"]; ok {
		if _, err := parseStrictJSONObject(tpmRaw, "predicate.hardware.tpm2_evidence",
			[]string{"signing_public_key_pem", "tpm_manufacturer", "firmware_version"},
			[]string{"signing_public_key_pem", "tpm_manufacturer", "firmware_version", "ek_cert_fingerprint_sha256"},
		); err != nil {
			return nil, err
		}
	}
	return hwMap, nil
}
