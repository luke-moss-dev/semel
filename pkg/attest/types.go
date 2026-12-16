package attest

import (
	"crypto/ecdsa"
	"encoding/json"
	"time"
)

// Canonical DSSE, in-toto, hardware attestation, and quote constants.
const (
	MaxProofBundleBytes = 51200
	MaxQuoteBytes       = 65536

	DSSEPayloadTypeInToto            = "application/vnd.in-toto+json"
	InTotoStatementTypeV1            = "https://in-toto.io/Statement/v1"
	PredicateTypeHardwareExecutionV1 = "https://semel.dev/attestation/hardware-execution/v1"
	PredicateSchemaVersion1          = "1.0"
	SubjectNameWorkspaceSnapshot     = "workspace-snapshot"

	AttestationFormatAppleSE   = "apple_se_delegation_v1"
	AttestationFormatLinuxTPM2 = "linux_tpm2_v1"
	AttestationFormatTEE       = "tee_enclave_v1"

	DelegationDomainV1    = "semel.se.delegation.v1"
	MacOSQuoteDomainV1    = "semel.se.quote.v1"
	LinuxTPMQuoteDomainV1 = "semel.tpm.quote.v1"

	KeyAlgorithmES256 = "ES256"
	QuoteVersion1     = "1"

	BackendAppleSecureEnclave = "apple_secure_enclave"
	BackendLinuxTPM2          = "linux_tpm2"

	QuotePurposeDeviceEnrollment = "device_enrollment"
	QuotePurposeTier1BLease      = "tier1b_lease"

	AuthMethodTouchID       = "touch_id"
	AuthMethodLoginPassword = "login_password"

	MinSessionTTL = 3600 * time.Second
	MaxSessionTTL = 28800 * time.Second

	DefaultMaxBundleAge  = 24 * time.Hour
	DefaultMaxFutureSkew = 60 * time.Second
)

// DSSEEnvelope is a standard DSSE v1.0 envelope serialized in Proof Bundles.
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []DSSESignature `json:"signatures"`
}

// DSSESignature holds one hardware signature entry inside a DSSE v1.0 envelope.
type DSSESignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// InTotoStatement is the in-toto Statement v1 encoded inside DSSEEnvelope.Payload.
type InTotoStatement struct {
	Type          string                     `json:"_type"`
	Subject       []Subject                  `json:"subject"`
	PredicateType string                     `json:"predicateType"`
	Predicate     HardwareExecutionPredicate `json:"predicate"`
}

// Subject identifies the attested workspace snapshot digest.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// HardwareExecutionPredicate is the v1 hardware-execution predicate body.
type HardwareExecutionPredicate struct {
	SchemaVersion string            `json:"schema_version"`
	CISpecHash    string            `json:"ci_spec_hash"`
	Container     ContainerMetadata `json:"container"`
	Execution     ExecutionMetadata `json:"execution"`
	Identity      IdentityMetadata  `json:"identity"`
	Hardware      HardwareEvidence  `json:"hardware"`
}

// ContainerMetadata binds container image, platform, driver, and snapshot isolation.
type ContainerMetadata struct {
	ImageDigest      string `json:"image_digest"`
	Platform         string `json:"platform"`
	RuntimeDriver    string `json:"runtime_driver"`
	SnapshotIsolated bool   `json:"snapshot_isolated"`
}

// ExecutionMetadata binds secret tier, exit status, and authoritative timestamps.
type ExecutionMetadata struct {
	SecretTier string `json:"secret_tier"`
	ExitCode   int    `json:"exit_code"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at"`
	SealedAt   string `json:"sealed_at"`
}

// IdentityMetadata binds hardware device ID, enrolled human identity, and harness label.
type IdentityMetadata struct {
	DeviceID       string `json:"device_id"`
	HumanIdentity  string `json:"human_identity"`
	AgentHarnessID string `json:"agent_harness_id"`
}

// HardwareEvidence carries platform-specific hardware attestation evidence.
type HardwareEvidence struct {
	AttestationFormat  string             `json:"attestation_format"`
	RootKeyFingerprint string             `json:"root_key_fingerprint"`
	KeyAlgorithm       string             `json:"key_algorithm"`
	SessionDelegation  *AppleSEDelegation `json:"session_delegation,omitempty"`
	TPM2Evidence       *LinuxTPM2Evidence `json:"tpm2_evidence,omitempty"`
	TEEEvidence        json.RawMessage    `json:"tee_evidence,omitempty"`
}

// AppleSEDelegation carries the macOS two-tier Secure Enclave session delegation proof.
type AppleSEDelegation struct {
	SessionID            string `json:"session_id"`
	SessionPublicKeyPEM  string `json:"session_public_key_pem"`
	IssuedAt             string `json:"issued_at"`
	ExpiresAt            string `json:"expires_at"`
	AuthMethod           string `json:"auth_method"`
	DelegationPayloadB64 string `json:"delegation_payload_b64"`
	RootSignatureB64     string `json:"root_signature_b64"`
}

// AppleSEDelegationPayload is the exact UTF-8 JSON signed by the root Secure Enclave key.
type AppleSEDelegationPayload struct {
	Domain                 string `json:"domain"`
	DeviceID               string `json:"device_id"`
	SessionID              string `json:"session_id"`
	SessionPublicKeySHA256 string `json:"session_public_key_sha256"`
	IssuedAt               string `json:"issued_at"`
	ExpiresAt              string `json:"expires_at"`
	AuthMethod             string `json:"auth_method"`
}

// LinuxTPM2Evidence carries Linux TPM 2.0 signing key evidence.
type LinuxTPM2Evidence struct {
	SigningPublicKeyPEM     string `json:"signing_public_key_pem"`
	TPMManufacturer         string `json:"tpm_manufacturer"`
	FirmwareVersion         string `json:"firmware_version"`
	EKCertFingerprintSHA256 string `json:"ek_cert_fingerprint_sha256,omitempty"`
}

// HardwareQuote represents the wire-format response from hardware quote signing.
type HardwareQuote struct {
	QuoteVersion       string             `json:"quote_version"`
	HardwareBackend    string             `json:"hardware_backend"`
	DeviceID           string             `json:"device_id"`
	NonceB64           string             `json:"nonce_b64"`
	Purpose            string             `json:"purpose"`
	CISpecHash         string             `json:"ci_spec_hash,omitempty"`
	IssuedAt           string             `json:"issued_at"`
	QuotePayloadB64    string             `json:"quote_payload_b64"`
	SignatureB64       string             `json:"signature_b64"`
	KeyAlgorithm       string             `json:"key_algorithm"`
	SignerPublicKeyPEM string             `json:"signer_public_key_pem"`
	SessionDelegation  *AppleSEDelegation `json:"session_delegation,omitempty"`
	TPMPCRValues       map[string]string  `json:"tpm_pcr_values,omitempty"`
}

// MacOSSEQuotePayload is the exact UTF-8 JSON object encoded in QuotePayloadB64 on macOS.
type MacOSSEQuotePayload struct {
	Domain     string `json:"domain"`
	DeviceID   string `json:"device_id"`
	NonceB64   string `json:"nonce_b64"`
	Purpose    string `json:"purpose"`
	CISpecHash string `json:"ci_spec_hash,omitempty"`
	IssuedAt   string `json:"issued_at"`
}

// TPMSAttestQuote holds parsed fields from a TPM 2.0 TPMS_ATTEST quote structure.
type TPMSAttestQuote struct {
	Magic           uint32
	Type            uint16
	QualifiedSigner []byte
	ExtraData       []byte
	Clock           uint64
	ResetCount      uint32
	RestartCount    uint32
	ClockSafe       bool
	FirmwareVersion uint64
	SelectedPCRs    []int
	PCRDigest       []byte
}

// VerifyOptions configures offline Proof Bundle verification policy.
// Production callers should use VerifyOffline, which leaves AllowSimulatedTPM false.
type VerifyOptions struct {
	AllowSimulatedTPM bool
	MaxAge            time.Duration
	MaxFutureSkew     time.Duration
}

// VerifiedProof holds the validated envelope, statement, and derived metadata returned on success.
type VerifiedProof struct {
	Envelope           DSSEEnvelope
	Statement          InTotoStatement
	PayloadBytes       []byte
	TreeSHA            string
	TreeHashAlgorithm  string
	RootKeyFingerprint string
	SealedAt           time.Time
	SigningPublicKey   *ecdsa.PublicKey
}

// QuoteVerifyOptions configures offline hardware quote verification checks.
type QuoteVerifyOptions struct {
	Now                time.Time
	MaxAge             time.Duration
	MaxFutureSkew      time.Duration
	ExpectedNonce      []byte
	ExpectedPurpose    string
	ExpectedCISpecHash string
	ExpectedDeviceID   string
	ExpectedPCRs       []int
}

// VerifiedQuote holds the validated hardware quote and decoded platform-specific payload.
type VerifiedQuote struct {
	Quote           HardwareQuote
	DecodedNonce    []byte
	IssuedAt        time.Time
	SignerPublicKey *ecdsa.PublicKey
	MacOSPayload    *MacOSSEQuotePayload
	TPMAttest       *TPMSAttestQuote
}

// ExpectedBundleBinding constrains a newly sealed bundle before local persistence.
type ExpectedBundleBinding struct {
	TreeSHA           string
	TreeHashAlgorithm string
	CISpecHash        string
	ContainerDigest   string
	Platform          string
	RuntimeDriver     string
	SecretTier        string
	DeviceID          string
	AgentHarnessID    string
	Now               time.Time
	RootPublicKey     *ecdsa.PublicKey
	AllowSimulatedTPM bool
}
