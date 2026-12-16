package notaryipc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	uuidv7BodyPattern     = `[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}`
	requestIDPattern      = regexp.MustCompile(`^req_` + uuidv7BodyPattern + `$`)
	deviceIDPattern       = regexp.MustCompile(`^dev_` + uuidv7BodyPattern + `$`)
	sessionIDPattern      = regexp.MustCompile(`^ses_` + uuidv7BodyPattern + `$`)
	sha256PrefixedPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	treeSHA1Pattern       = regexp.MustCompile(`^[0-9a-f]{40}$`)
	treeSHA256Pattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	imageDigestPattern    = regexp.MustCompile(`^[^\s@]+@sha256:[0-9a-f]{64}$`)
	errorCodePattern      = regexp.MustCompile(`^SEMEL_NOTARY_[A-Z0-9_]+$`)
	teamIDPattern         = regexp.MustCompile(`^[A-Z0-9]{10}$`)
)

// NewPrefixedUUIDv7 generates a hyphenated RFC 9562 UUIDv7 prefixed with prefix (e.g. "req_", "dev_", "ses_").
func NewPrefixedUUIDv7(prefix string) string {
	var b [16]byte
	ms := uint64(time.Now().UnixMilli())
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], ms)
	copy(b[0:6], ts[2:8])

	_, _ = rand.Read(b[6:16])
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80

	h := hex.EncodeToString(b[:])
	return prefix + h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// NewRequestID generates a canonical req_<uuidv7> identifier.
func NewRequestID() string { return NewPrefixedUUIDv7("req_") }

// NewDeviceID generates a canonical dev_<uuidv7> identifier.
func NewDeviceID() string { return NewPrefixedUUIDv7("dev_") }

// NewSessionID generates a canonical ses_<uuidv7> identifier.
func NewSessionID() string { return NewPrefixedUUIDv7("ses_") }

// IsValidRequestID reports whether id matches req_<uuidv7>.
func IsValidRequestID(id string) bool { return requestIDPattern.MatchString(id) }

// IsValidDeviceID reports whether id matches dev_<uuidv7>.
func IsValidDeviceID(id string) bool { return deviceIDPattern.MatchString(id) }

// IsValidSessionID reports whether id matches ses_<uuidv7>.
func IsValidSessionID(id string) bool { return sessionIDPattern.MatchString(id) }

// IsValidTeamID reports whether id is a well-formed 10-character Apple Developer Team ID.
func IsValidTeamID(id string) bool { return teamIDPattern.MatchString(id) }

// EncodeBase64 encodes raw bytes using RFC 4648 standard Base64 with '=' padding.
func EncodeBase64(raw []byte) string {
	return base64.StdEncoding.EncodeToString(raw)
}

// DecodeBase64Strict decodes RFC 4648 standard Base64 with required '=' padding,
// rejecting URL-safe alphabets, unpadded strings, and embedded whitespace.
func DecodeBase64Strict(encoded string) ([]byte, error) {
	if encoded == "" {
		return nil, fmt.Errorf("base64 string is empty")
	}
	if len(encoded)%4 != 0 {
		return nil, fmt.Errorf("base64 string is missing required RFC 4648 padding")
	}
	if strings.ContainsAny(encoded, "\r\n \t-_") {
		return nil, fmt.Errorf("base64 string contains non-standard characters or whitespace")
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid RFC 4648 standard base64: %w", err)
	}
	if base64.StdEncoding.EncodeToString(decoded) != encoded {
		return nil, fmt.Errorf("non-canonical RFC 4648 base64 encoding")
	}
	return decoded, nil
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

// ValidateFrameSize ensures a serialized IPC payload fits within the 65536-byte transport ceiling.
func ValidateFrameSize(raw []byte) *RPCError {
	if len(raw) == 0 {
		return &RPCError{
			Code:            CodeInvalidRequest,
			Message:         "IPC payload frame is empty",
			FallbackAllowed: false,
		}
	}
	if len(raw) > MaxMessageBytes {
		return &RPCError{
			Code:            CodeInvalidRequest,
			Message:         fmt.Sprintf("IPC payload frame size %d exceeds %d-byte limit", len(raw), MaxMessageBytes),
			FallbackAllowed: false,
		}
	}
	return nil
}

// ValidateMethod reports whether method is one of the 6 locked NotaryRPC v1 methods.
func ValidateMethod(method string) bool {
	switch method {
	case MethodGetStatus,
		MethodExportIdentity,
		MethodUnlockSession,
		MethodLockSession,
		MethodSignProofBundle,
		MethodSignHardwareQuote:
		return true
	default:
		return false
	}
}

// ValidateRequest validates the outer RequestEnvelope structure and method-specific parameters.
func ValidateRequest(req RequestEnvelope) *RPCError {
	if req.ProtocolVersion != ProtocolVersion {
		return &RPCError{
			Code:            CodeInvalidRequest,
			Message:         fmt.Sprintf("unsupported protocol_version %d (expected %d)", req.ProtocolVersion, ProtocolVersion),
			FallbackAllowed: false,
			RequestID:       req.RequestID,
		}
	}
	if !IsValidRequestID(req.RequestID) {
		return &RPCError{
			Code:            CodeInvalidRequest,
			Message:         fmt.Sprintf("invalid request_id %q (expected hyphenated req_<uuidv7>)", req.RequestID),
			FallbackAllowed: false,
			RequestID:       req.RequestID,
		}
	}
	if !ValidateMethod(req.Method) {
		return &RPCError{
			Code:            CodeInvalidRequest,
			Message:         fmt.Sprintf("unknown NotaryRPC method %q", req.Method),
			FallbackAllowed: false,
			RequestID:       req.RequestID,
		}
	}
	if !isJSONObject(req.Params) {
		return &RPCError{
			Code:            CodeInvalidRequest,
			Message:         "params in request envelope must be a JSON object",
			FallbackAllowed: false,
			RequestID:       req.RequestID,
		}
	}
	return nil
}

func isJSONObject(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return false
	}
	return m != nil
}

// ValidateUnlockParams validates UnlockSession parameters.
// A zero TTLSeconds is treated as omitted (defaulting to 14400s); any non-zero value
// outside [3600, 28800] is rejected with SEMEL_NOTARY_INVALID_TTL.
func ValidateUnlockParams(p UnlockSessionParams, requestID string) *RPCError {
	if p.TTLSeconds != 0 && (p.TTLSeconds < MinSessionTTLSeconds || p.TTLSeconds > MaxSessionTTLSeconds) {
		return &RPCError{
			Code:            CodeInvalidTTL,
			Message:         fmt.Sprintf("requested ttl_seconds %d is outside allowed range [%d, %d]", p.TTLSeconds, MinSessionTTLSeconds, MaxSessionTTLSeconds),
			Remediation:     "Pass a session duration between 1h (3600s) and 8h (28800s), or omit --ttl to use the 4h default.",
			FallbackAllowed: false,
			RequestID:       requestID,
		}
	}
	if len(p.Reason) > MaxUnlockReasonLength {
		return &RPCError{
			Code:            CodeInvalidRequest,
			Message:         fmt.Sprintf("unlock reason length %d exceeds %d characters", len(p.Reason), MaxUnlockReasonLength),
			FallbackAllowed: false,
			RequestID:       requestID,
		}
	}
	return nil
}

// ValidateSignProofBundleParams validates structured execution metadata before sealing.
func ValidateSignProofBundleParams(p SignProofBundleParams, requestID string) *RPCError {
	in := p.StatementInput
	invalid := func(msg string) *RPCError {
		return &RPCError{
			Code:            CodeInvalidRequest,
			Message:         msg,
			FallbackAllowed: false,
			RequestID:       requestID,
		}
	}

	switch in.TreeHashAlgorithm {
	case "git-sha1":
		if !treeSHA1Pattern.MatchString(in.TreeSHA) {
			return invalid("tree_sha must be 40 lowercase hex characters for git-sha1")
		}
	case "git-sha256":
		if !treeSHA256Pattern.MatchString(in.TreeSHA) {
			return invalid("tree_sha must be 64 lowercase hex characters for git-sha256")
		}
	default:
		return invalid(fmt.Sprintf("unsupported tree_hash_algorithm %q", in.TreeHashAlgorithm))
	}

	if !sha256PrefixedPattern.MatchString(in.CISpecHash) {
		return invalid("ci_spec_hash must match sha256:<64-lowercase-hex>")
	}
	if strings.HasPrefix(in.ContainerDigest, "-") || !imageDigestPattern.MatchString(in.ContainerDigest) {
		return invalid("container_digest must include a pinned @sha256:<64-lowercase-hex> digest")
	}
	if in.ContainerPlatform != "linux/arm64" && in.ContainerPlatform != "linux/amd64" {
		return invalid(fmt.Sprintf("unsupported container_platform %q", in.ContainerPlatform))
	}
	if in.SecretTier != "Tier-1A" && in.SecretTier != "Tier-1B" {
		return invalid(fmt.Sprintf("unsupported secret_tier %q", in.SecretTier))
	}
	if in.AgentHarnessID == "" || len(in.AgentHarnessID) > 64 {
		return invalid("agent_harness_id must be non-empty and at most 64 characters")
	}
	switch in.RuntimeDriver {
	case "apple-container", "colima", "linux-docker", "linux-podman":
	default:
		return invalid(fmt.Sprintf("unsupported runtime_driver %q", in.RuntimeDriver))
	}
	startedAt, err := time.Parse(time.RFC3339Nano, in.ExecutionStartedAt)
	if err != nil {
		return invalid("execution_started_at must be a valid RFC 3339 timestamp")
	}
	finishedAt, err := time.Parse(time.RFC3339Nano, in.ExecutionFinishedAt)
	if err != nil {
		return invalid("execution_finished_at must be a valid RFC 3339 timestamp")
	}
	if finishedAt.Before(startedAt) {
		return invalid("execution_finished_at must not precede execution_started_at")
	}
	if in.ExitCode != 0 {
		return invalid(fmt.Sprintf("refusing to seal non-zero exit_code %d", in.ExitCode))
	}
	return nil
}

// ValidateSignHardwareQuoteParams validates freshness-nonce quote parameters.
func ValidateSignHardwareQuoteParams(p SignHardwareQuoteParams, requestID string) *RPCError {
	invalid := func(msg string) *RPCError {
		return &RPCError{
			Code:            CodeInvalidRequest,
			Message:         msg,
			FallbackAllowed: false,
			RequestID:       requestID,
		}
	}

	nonceBytes, err := DecodeBase64Strict(p.NonceB64)
	if err != nil {
		return invalid(fmt.Sprintf("invalid nonce_b64: %v", err))
	}
	if len(nonceBytes) < 16 || len(nonceBytes) > 64 {
		return invalid(fmt.Sprintf("decoded nonce length %d must be between 16 and 64 bytes", len(nonceBytes)))
	}

	switch p.Purpose {
	case QuotePurposeDeviceEnrollment:
		if p.CISpecHash != "" {
			return invalid("ci_spec_hash must be omitted when purpose is device_enrollment")
		}
	case QuotePurposeTier1BLease:
		if !sha256PrefixedPattern.MatchString(p.CISpecHash) {
			return invalid("ci_spec_hash matching sha256:<64-lowercase-hex> is required when purpose is tier1b_lease")
		}
	default:
		return invalid(fmt.Sprintf("unsupported quote purpose %q", p.Purpose))
	}

	for _, pcr := range p.PCRSelection {
		if pcr < 0 || pcr > 23 {
			return invalid(fmt.Sprintf("PCR index %d is outside allowed range [0, 23]", pcr))
		}
	}
	return nil
}

// ValidateResponse validates a decoded ResponseEnvelope against contract invariants.
func ValidateResponse(resp ResponseEnvelope, expectedRequestID string) *RPCError {
	if resp.ProtocolVersion != ProtocolVersion {
		return &RPCError{
			Code:            CodeInvalidRequest,
			Message:         fmt.Sprintf("notary returned unsupported protocol_version %d", resp.ProtocolVersion),
			FallbackAllowed: false,
			RequestID:       expectedRequestID,
		}
	}
	if expectedRequestID != "" && resp.RequestID != expectedRequestID {
		return &RPCError{
			Code:            CodeInvalidRequest,
			Message:         fmt.Sprintf("notary response request_id %q does not match %q", resp.RequestID, expectedRequestID),
			FallbackAllowed: false,
			RequestID:       expectedRequestID,
		}
	}
	if resp.OK {
		if resp.Error != nil {
			return &RPCError{
				Code:            CodeInvalidRequest,
				Message:         "notary returned ok=true alongside an error object",
				FallbackAllowed: false,
				RequestID:       expectedRequestID,
			}
		}
		if !isJSONObject(resp.Result) {
			return &RPCError{
				Code:            CodeInvalidRequest,
				Message:         "notary returned ok=true with missing or non-object result",
				FallbackAllowed: false,
				RequestID:       expectedRequestID,
			}
		}
		return nil
	}
	if len(resp.Result) > 0 && strings.TrimSpace(string(resp.Result)) != "null" {
		return &RPCError{
			Code:            CodeInvalidRequest,
			Message:         "notary returned ok=false alongside a non-null result",
			FallbackAllowed: false,
			RequestID:       expectedRequestID,
		}
	}
	if resp.Error == nil {
		return &RPCError{
			Code:            CodeInvalidRequest,
			Message:         "notary returned ok=false with missing error object",
			FallbackAllowed: false,
			RequestID:       expectedRequestID,
		}
	}
	if !errorCodePattern.MatchString(resp.Error.Code) {
		return &RPCError{
			Code:            CodeInvalidRequest,
			Message:         fmt.Sprintf("notary returned invalid error code %q", resp.Error.Code),
			FallbackAllowed: false,
			RequestID:       expectedRequestID,
		}
	}
	if strings.TrimSpace(resp.Error.Message) == "" {
		return &RPCError{
			Code:            CodeInvalidRequest,
			Message:         "notary returned ok=false with empty error message",
			FallbackAllowed: false,
			RequestID:       expectedRequestID,
		}
	}
	return nil
}

// MarshalRequest builds and validates a wire-ready NotaryRPC v1 request frame.
func MarshalRequest(requestID, method string, params any) ([]byte, *RPCError) {
	if requestID == "" {
		requestID = NewRequestID()
	}
	if params == nil {
		params = struct{}{}
	}
	rawParams, err := json.Marshal(params)
	if err != nil {
		return nil, &RPCError{
			Code:            CodeInvalidRequest,
			Message:         fmt.Sprintf("marshal %s params: %v", method, err),
			FallbackAllowed: false,
			RequestID:       requestID,
		}
	}
	env := RequestEnvelope{
		ProtocolVersion: ProtocolVersion,
		RequestID:       requestID,
		Method:          method,
		Params:          rawParams,
	}
	if verr := ValidateRequest(env); verr != nil {
		return nil, verr
	}
	frame, err := json.Marshal(env)
	if err != nil {
		return nil, &RPCError{
			Code:            CodeInvalidRequest,
			Message:         fmt.Sprintf("marshal %s request envelope: %v", method, err),
			FallbackAllowed: false,
			RequestID:       requestID,
		}
	}
	if ferr := ValidateFrameSize(frame); ferr != nil {
		ferr.RequestID = requestID
		return nil, ferr
	}
	return frame, nil
}
