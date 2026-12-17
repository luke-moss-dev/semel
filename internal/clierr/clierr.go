package clierr

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// Standard CLI process exit codes.
const (
	ExitSuccess         = 0
	ExitContainerFailed = 1
	ExitPolicyOrFault   = 2
)

// Structured error codes emitted on policy, snapshot, runtime, and notary faults.
const (
	CodeSandboxImageUnpinned       = "SEMEL_SANDBOX_IMAGE_UNPINNED"
	CodeSandboxDockerSockForbidden = "SEMEL_SANDBOX_DOCKER_SOCK_FORBIDDEN"
	CodeSandboxSymlinkEscape       = "SEMEL_SANDBOX_SYMLINK_ESCAPE"
	CodeSandboxSymlinkAbsolute     = "SEMEL_SANDBOX_SYMLINK_ABSOLUTE"
	CodeSandboxSubmoduleDirty      = "SEMEL_SANDBOX_SUBMODULE_DIRTY"
	CodeSandboxSnapshotTooLarge    = "SEMEL_SANDBOX_SNAPSHOT_TOO_LARGE"
	CodeSandboxConcurrencyLimit    = "SEMEL_SANDBOX_CONCURRENCY_LIMIT"
	CodeSandboxExecTimeout         = "SEMEL_SANDBOX_EXEC_TIMEOUT"
	CodeSandboxInvalidSpec         = "SEMEL_SANDBOX_INVALID_SPEC"
	CodeSandboxSnapshotFailed      = "SEMEL_SANDBOX_SNAPSHOT_FAILED"
	CodeSandboxExecFailed          = "SEMEL_SANDBOX_EXEC_FAILED"

	CodeRuntimeDaemonStopped   = "SEMEL_RUNTIME_DAEMON_STOPPED"
	CodeRuntimeUnavailable     = "SEMEL_RUNTIME_UNAVAILABLE"
	CodeRuntimeArchUnsupported = "SEMEL_RUNTIME_ARCH_UNSUPPORTED"

	CodeNotaryUnauthorizedCaller   = "SEMEL_NOTARY_UNAUTHORIZED_CALLER"
	CodeNotaryUnreachable          = "SEMEL_NOTARY_UNREACHABLE"
	CodeNotarySessionLocked        = "SEMEL_NOTARY_SESSION_LOCKED"
	CodeNotaryAuthUnavailable      = "SEMEL_NOTARY_AUTH_UNAVAILABLE"
	CodeNotaryAuthLockout          = "SEMEL_NOTARY_AUTH_LOCKOUT"
	CodeNotaryAuthCancelled        = "SEMEL_NOTARY_AUTH_CANCELLED"
	CodeNotaryInvalidTTL           = "SEMEL_NOTARY_INVALID_TTL"
	CodeNotaryTPMMissing           = "SEMEL_NOTARY_TPM_MISSING"
	CodeNotaryTPMCleared           = "SEMEL_NOTARY_TPM_CLEARED"
	CodeNotarySimulatedKeyRejected = "SEMEL_NOTARY_SIMULATED_KEY_REJECTED"
	CodeNotaryInvalidRequest       = "SEMEL_NOTARY_INVALID_REQUEST"

	CodeProofInvalid     = "SEMEL_PROOF_INVALID"
	CodeProofWriteFailed = "SEMEL_PROOF_WRITE_FAILED"

	CodeSpecRepoUnreadable = "SEMEL_SPEC_REPO_UNREADABLE"
	CodeSpecRefNotFound    = "SEMEL_SPEC_REF_NOT_FOUND"
	CodeSpecYAMLSyntax     = "SEMEL_SPEC_YAML_SYNTAX"
	CodeSpecPolicySchema   = "SEMEL_SPEC_POLICY_SCHEMA"
	CodeSpecInputLimit     = "SEMEL_SPEC_INPUT_LIMIT"
)

// Error represents a structured Semel policy, sandbox, runtime, or notary failure.
type Error struct {
	Code            string `json:"code"`
	Message         string `json:"message"`
	Remediation     string `json:"remediation"`
	FallbackAllowed bool   `json:"fallback_allowed"`
	RequestID       string `json:"request_id"`
	ExitCode        int    `json:"-"`
	Cause           error  `json:"-"`
}

// Envelope is the machine-readable JSON error payload written to stderr.
type Envelope struct {
	Code            string `json:"code"`
	Message         string `json:"message"`
	Remediation     string `json:"remediation"`
	FallbackAllowed bool   `json:"fallback_allowed"`
	RequestID       string `json:"request_id"`
}

// New constructs a structured exit-2 error with fallback_allowed defaulting to true.
func New(code, message, remediation string) *Error {
	return &Error{
		Code:            code,
		Message:         message,
		Remediation:     remediation,
		FallbackAllowed: true,
		ExitCode:        ExitPolicyOrFault,
	}
}

// NewNoFallback constructs a structured exit-2 error where fallback to hosted CI is prohibited.
func NewNoFallback(code, message, remediation string) *Error {
	return &Error{
		Code:            code,
		Message:         message,
		Remediation:     remediation,
		FallbackAllowed: false,
		ExitCode:        ExitPolicyOrFault,
	}
}

// WithCause attaches an underlying error without mutating the JSON schema.
func (e *Error) WithCause(cause error) *Error {
	if e == nil {
		return nil
	}
	cp := *e
	cp.Cause = cause
	return &cp
}

// WithRequestID returns a copy carrying the supplied request identifier.
func (e *Error) WithRequestID(reqID string) *Error {
	if e == nil {
		return nil
	}
	cp := *e
	cp.RequestID = reqID
	return &cp
}

// Error implements the standard error interface.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Unwrap returns the wrapped cause for errors.Is / errors.As traversal.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// Envelope converts the error to its wire-format stderr JSON representation.
func (e *Error) Envelope() Envelope {
	if e == nil {
		return Envelope{
			RequestID: NewRequestID(),
		}
	}
	reqID := e.RequestID
	if reqID == "" {
		reqID = NewRequestID()
	}
	return Envelope{
		Code:            e.Code,
		Message:         e.Message,
		Remediation:     e.Remediation,
		FallbackAllowed: e.FallbackAllowed,
		RequestID:       reqID,
	}
}

// As extracts a structured Error from err if present in its unwrap chain.
func As(err error) (*Error, bool) {
	if err == nil {
		return nil, false
	}
	var target *Error
	if errors.As(err, &target) && target != nil {
		return target, true
	}
	return nil, false
}

// Normalize coerces any error into a structured exit-2 Error with a populated RequestID.
func Normalize(err error, fallbackCode, requestID string) *Error {
	if err == nil {
		return nil
	}
	if reqID := requestID; reqID == "" {
		requestID = NewRequestID()
	}
	if structured, ok := As(err); ok {
		cp := *structured
		if cp.ExitCode == 0 {
			cp.ExitCode = ExitPolicyOrFault
		}
		if cp.RequestID == "" {
			cp.RequestID = requestID
		}
		return &cp
	}
	if fallbackCode == "" {
		fallbackCode = CodeSandboxExecFailed
	}
	return &Error{
		Code:            fallbackCode,
		Message:         err.Error(),
		Remediation:     "Inspect the local Semel log for full details and retry.",
		FallbackAllowed: true,
		RequestID:       requestID,
		ExitCode:        ExitPolicyOrFault,
		Cause:           err,
	}
}

// WriteJSON encodes err as a single-line JSON error envelope terminated by a newline.
func WriteJSON(w io.Writer, err *Error) error {
	if err == nil {
		return nil
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(err.Envelope())
}

// NewRequestID generates a time-ordered RFC 9562 UUIDv7 identifier prefixed with "req_".
func NewRequestID() string {
	var b [16]byte
	ms := uint64(time.Now().UnixMilli())
	// 48-bit big-endian Unix millisecond timestamp in bytes 0..5.
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], ms)
	copy(b[0:6], ts[2:8])

	// 80 random bits in bytes 6..15.
	_, _ = rand.Read(b[6:16])

	// Version 7 (0111) in high nibble of byte 6; RFC 9562 variant (10xx) in byte 8.
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80

	h := hex.EncodeToString(b[:])
	return "req_" + h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
