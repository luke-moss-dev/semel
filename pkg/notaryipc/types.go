package notaryipc

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// Protocol, transport, and payload bounds for NotaryRPC v1.
const (
	ProtocolVersion = 1

	MaxMessageBytes     = 65536
	MaxProofBundleBytes = 51200

	DefaultRPCTimeout        = 5 * time.Second
	InteractiveUnlockTimeout = 60 * time.Second

	MinSessionTTLSeconds     = 3600
	MaxSessionTTLSeconds     = 28800
	DefaultSessionTTLSeconds = 14400
	MaxUnlockReasonLength    = 160
	DefaultUnlockReason      = "Unlock Semel Hardware Notary session for local attested test runs"

	MachServiceName = "dev.semel.notary.xpc"
	NotaryBundleID  = "dev.semel.notary"
	CLIBundleID     = "dev.semel.cli"
	ProxyBundleID   = "dev.semel.proxy"
)

// Canonical NotaryRPC v1 method names.
const (
	MethodGetStatus         = "GetStatus"
	MethodExportIdentity    = "ExportIdentity"
	MethodUnlockSession     = "UnlockSession"
	MethodLockSession       = "LockSession"
	MethodSignProofBundle   = "SignProofBundle"
	MethodSignHardwareQuote = "SignHardwareQuote"
)

// Canonical NotaryRPC v1 structured error codes.
const (
	CodeUnauthorizedCaller   = "SEMEL_NOTARY_UNAUTHORIZED_CALLER"
	CodeUnreachable          = "SEMEL_NOTARY_UNREACHABLE"
	CodeSessionLocked        = "SEMEL_NOTARY_SESSION_LOCKED"
	CodeAuthUnavailable      = "SEMEL_NOTARY_AUTH_UNAVAILABLE"
	CodeAuthLockout          = "SEMEL_NOTARY_AUTH_LOCKOUT"
	CodeAuthCancelled        = "SEMEL_NOTARY_AUTH_CANCELLED"
	CodeInvalidTTL           = "SEMEL_NOTARY_INVALID_TTL"
	CodeTPMMissing           = "SEMEL_NOTARY_TPM_MISSING"
	CodeTPMCleared           = "SEMEL_NOTARY_TPM_CLEARED"
	CodeSimulatedKeyRejected = "SEMEL_NOTARY_SIMULATED_KEY_REJECTED"
	CodeInvalidRequest       = "SEMEL_NOTARY_INVALID_REQUEST"
)

// Hardware backend identifiers.
const (
	BackendAppleSecureEnclave = "apple_secure_enclave"
	BackendLinuxTPM2          = "linux_tpm2"
)

// Hardware session lifecycle states reported by GetStatus and UnlockSession.
const (
	SessionStateUnprovisioned = "unprovisioned"
	SessionStateActive        = "active"
	SessionStateLocked        = "locked"
	SessionStateExpired       = "expired"
	SessionStateHardwareReady = "hardware_ready"
	SessionStateTPMCleared    = "tpm_cleared"
	SessionStateTPMLockout    = "tpm_lockout"
	SessionStateError         = "error"
)

// Authentication method identifiers reported by the notary.
const (
	AuthMethodTouchID       = "touch_id"
	AuthMethodLoginPassword = "login_password"
	AuthMethodTPMHardware   = "tpm_hardware"
	AuthMethodNone          = "none"
)

// Supported hardware quote purposes.
const (
	QuotePurposeDeviceEnrollment = "device_enrollment"
	QuotePurposeTier1BLease      = "tier1b_lease"
)

// DSSE, in-toto, delegation, and quote constants.
const (
	KeyAlgorithmES256                = "ES256"
	QuoteVersion1                    = "1"
	DSSEPayloadTypeInToto            = "application/vnd.in-toto+json"
	InTotoStatementTypeV1            = "https://in-toto.io/Statement/v1"
	PredicateTypeHardwareExecutionV1 = "https://semel.dev/attestation/hardware-execution/v1"
	PredicateSchemaVersion1          = "1.0"
	SubjectNameWorkspaceSnapshot     = "workspace-snapshot"
	AttestationFormatAppleSE         = "apple_se_delegation_v1"
	AttestationFormatLinuxTPM2       = "linux_tpm2_v1"
	AttestationFormatTEE             = "tee_enclave_v1"
	DelegationDomainV1               = "semel.se.delegation.v1"
	MacOSQuoteDomainV1               = "semel.se.quote.v1"
)

// TeamID holds the Apple Developer Team ID injected at build time via -ldflags.
// Production macOS XPC clients fail closed when this value is unset or malformed.
var TeamID string

// Client is the platform-independent NotaryRPC v1 client seam implemented by
// macOS XPC and Linux AF_UNIX transports.
type Client interface {
	GetStatus(ctx context.Context) (*GetStatusResult, error)
	ExportIdentity(ctx context.Context, params ExportIdentityParams) (*ExportIdentityResult, error)
	UnlockSession(ctx context.Context, params UnlockSessionParams) (*UnlockSessionResult, error)
	LockSession(ctx context.Context) (*LockSessionResult, error)
	SignProofBundle(ctx context.Context, params SignProofBundleParams) (*SignProofBundleResult, error)
	SignHardwareQuote(ctx context.Context, params SignHardwareQuoteParams) (*SignHardwareQuoteResult, error)
}

// RequestEnvelope is the canonical NotaryRPC v1 request frame.
type RequestEnvelope struct {
	ProtocolVersion int             `json:"protocol_version"`
	RequestID       string          `json:"request_id"`
	Method          string          `json:"method"`
	Params          json.RawMessage `json:"params"`
}

// ResponseEnvelope is the canonical NotaryRPC v1 response frame.
type ResponseEnvelope struct {
	ProtocolVersion int             `json:"protocol_version"`
	RequestID       string          `json:"request_id"`
	OK              bool            `json:"ok"`
	Result          json.RawMessage `json:"result,omitempty"`
	Error           *RPCError       `json:"error,omitempty"`
}

// RPCError is the canonical structured error returned over NotaryRPC v1.
type RPCError struct {
	Code            string `json:"code"`
	Message         string `json:"message"`
	Remediation     string `json:"remediation,omitempty"`
	FallbackAllowed bool   `json:"fallback_allowed"`
	RequestID       string `json:"request_id"`
	Retryable       bool   `json:"retryable,omitempty"`
}

// Error implements the standard error interface.
func (e *RPCError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// GetStatusParams is the empty parameter object for GetStatus.
type GetStatusParams struct{}

// GetStatusResult reports notary readiness and active hardware session state.
type GetStatusResult struct {
	Platform         string `json:"platform"`
	HardwareBackend  string `json:"hardware_backend"`
	DeviceID         string `json:"device_id"`
	KeyProvisioned   bool   `json:"key_provisioned"`
	SessionState     string `json:"session_state"`
	SessionID        string `json:"session_id,omitempty"`
	SessionExpiresAt string `json:"session_expires_at,omitempty"`
	AuthMethod       string `json:"auth_method,omitempty"`
	Simulated        bool   `json:"simulated"`
}

// ExportIdentityParams controls first-use provisioning and explicit re-provisioning.
type ExportIdentityParams struct {
	AutoProvision    *bool `json:"auto_provision,omitempty"`
	ForceReprovision bool  `json:"force_reprovision,omitempty"`
}

// AutoProvisionEnabled reports whether auto-provisioning is enabled (defaults to true).
func (p ExportIdentityParams) AutoProvisionEnabled() bool {
	if p.AutoProvision == nil {
		return true
	}
	return *p.AutoProvision
}

// ExportIdentityResult carries the device's hardware-rooted public key material.
type ExportIdentityResult struct {
	DeviceID             string `json:"device_id"`
	HardwareBackend      string `json:"hardware_backend"`
	KeyAlgorithm         string `json:"key_algorithm"`
	RootPublicKeyPEM     string `json:"root_public_key_pem"`
	KeyFingerprintSHA256 string `json:"key_fingerprint_sha256"`
	ProvisionedAt        string `json:"provisioned_at"`
	TPMAttestationKeyPEM string `json:"tpm_attestation_key_pem,omitempty"`
	TPMSKCertifyInfoB64  string `json:"tpm_sk_certify_info_b64,omitempty"`
	TPMSKCertifySigB64   string `json:"tpm_sk_certify_sig_b64,omitempty"`
	TPMEKCertPEM         string `json:"tpm_ek_cert_pem,omitempty"`
	ProvisionDurationMs  int64  `json:"provision_duration_ms"`
}

// UnlockSessionParams requests a delegated hardware signing session.
type UnlockSessionParams struct {
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// UnlockSessionResult reports the newly minted delegated session or hardware readiness.
type UnlockSessionResult struct {
	SessionState     string `json:"session_state"`
	SessionID        string `json:"session_id,omitempty"`
	DeviceID         string `json:"device_id"`
	IssuedAt         string `json:"issued_at,omitempty"`
	ExpiresAt        string `json:"expires_at,omitempty"`
	AuthMethod       string `json:"auth_method"`
	UnlockDurationMs int64  `json:"unlock_duration_ms"`
}

// LockSessionParams is the empty parameter object for LockSession.
type LockSessionParams struct{}

// LockSessionResult confirms immediate revocation of the active delegated session.
type LockSessionResult struct {
	Locked           bool   `json:"locked"`
	RevokedSessionID string `json:"revoked_session_id"`
}

// StatementInput carries structured container execution metadata supplied by the CLI.
// Authoritative identity, hardware, and sealing timestamps are injected by the notary.
type StatementInput struct {
	TreeSHA             string `json:"tree_sha"`
	TreeHashAlgorithm   string `json:"tree_hash_algorithm"`
	CISpecHash          string `json:"ci_spec_hash"`
	ContainerDigest     string `json:"container_digest"`
	ContainerPlatform   string `json:"container_platform"`
	SecretTier          string `json:"secret_tier"`
	AgentHarnessID      string `json:"agent_harness_id"`
	RuntimeDriver       string `json:"runtime_driver"`
	ExecutionStartedAt  string `json:"execution_started_at"`
	ExecutionFinishedAt string `json:"execution_finished_at"`
	ExitCode            int    `json:"exit_code"`
}

// SignProofBundleParams wraps the structured execution input for proof sealing.
type SignProofBundleParams struct {
	StatementInput StatementInput `json:"statement_input"`
}

// SignProofBundleResult carries the hardware-sealed DSSE v1.0 envelope and signing metrics.
type SignProofBundleResult struct {
	DSSEEnvelope      DSSEEnvelope `json:"dsse_envelope"`
	SigningDurationMs int64        `json:"signing_duration_ms"`
	SessionReused     bool         `json:"session_reused"`
}

// SignHardwareQuoteParams requests a freshness-nonce hardware quote.
type SignHardwareQuoteParams struct {
	NonceB64     string `json:"nonce_b64"`
	Purpose      string `json:"purpose"`
	CISpecHash   string `json:"ci_spec_hash,omitempty"`
	PCRSelection []int  `json:"pcr_selection,omitempty"`
}

// SignHardwareQuoteResult carries the hardware-signed freshness quote.
type SignHardwareQuoteResult struct {
	QuoteVersion       string              `json:"quote_version"`
	HardwareBackend    string              `json:"hardware_backend"`
	DeviceID           string              `json:"device_id"`
	NonceB64           string              `json:"nonce_b64"`
	Purpose            string              `json:"purpose"`
	CISpecHash         string              `json:"ci_spec_hash,omitempty"`
	IssuedAt           string              `json:"issued_at"`
	QuotePayloadB64    string              `json:"quote_payload_b64"`
	SignatureB64       string              `json:"signature_b64"`
	KeyAlgorithm       string              `json:"key_algorithm"`
	SignerPublicKeyPEM string              `json:"signer_public_key_pem"`
	SessionDelegation  *AppleSEDelegation  `json:"session_delegation,omitempty"`
	TPMPCRValues       map[string]string   `json:"tpm_pcr_values,omitempty"`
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

// DSSEEnvelope is the standard DSSE v1.0 envelope serialized in Proof Bundles.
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
	SchemaVersion string             `json:"schema_version"`
	CISpecHash    string             `json:"ci_spec_hash"`
	Container     ContainerMetadata  `json:"container"`
	Execution     ExecutionMetadata  `json:"execution"`
	Identity      IdentityMetadata   `json:"identity"`
	Hardware      HardwareEvidence   `json:"hardware"`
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
	AttestationFormat  string            `json:"attestation_format"`
	RootKeyFingerprint string            `json:"root_key_fingerprint"`
	KeyAlgorithm       string            `json:"key_algorithm"`
	SessionDelegation  *AppleSEDelegation `json:"session_delegation,omitempty"`
	TPM2Evidence       *LinuxTPM2Evidence `json:"tpm2_evidence,omitempty"`
	TEEEvidence        json.RawMessage   `json:"tee_evidence,omitempty"`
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

// BoolPtr returns a pointer to v for optional boolean RPC parameters.
func BoolPtr(v bool) *bool { return &v }
