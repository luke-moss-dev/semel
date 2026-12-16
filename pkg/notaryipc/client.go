package notaryipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

type requestIDContextKey struct{}

// WithRequestID attaches a validated req_<uuidv7> request identifier to ctx so
// NotaryRPC v1 calls correlate with CLI request logs.
func WithRequestID(ctx context.Context, requestID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if !IsValidRequestID(requestID) {
		return ctx
	}
	return context.WithValue(ctx, requestIDContextKey{}, requestID)
}

// RequestIDFromContext returns the valid req_<uuidv7> attached to ctx, or "".
func RequestIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if id, ok := ctx.Value(requestIDContextKey{}).(string); ok && IsValidRequestID(id) {
		return id
	}
	return ""
}

func resolveRequestID(ctx context.Context) string {
	if id := RequestIDFromContext(ctx); id != "" {
		return id
	}
	return NewRequestID()
}

// BuildNotaryPeerRequirement builds the macOS XPC designated code-signing requirement
// that verifies the Mach service peer is the signed SemelNotary bundle for teamID.
// Fails closed if teamID is empty or not a valid 10-character Apple Developer Team ID.
func BuildNotaryPeerRequirement(teamID string) (string, error) {
	if !IsValidTeamID(teamID) {
		return "", fmt.Errorf("invalid or unset Apple Developer Team ID %q", teamID)
	}
	return fmt.Sprintf(
		`anchor apple generic and identifier "%s" and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.13] and certificate leaf[subject.OU] = "%s"`,
		NotaryBundleID,
		teamID,
	), nil
}

// roundTripper executes one framed NotaryRPC v1 request/response exchange.
type roundTripper func(ctx context.Context, method string, payload []byte, timeout time.Duration) ([]byte, error)

// rpcClient implements Client over any framed byte-level transport.
type rpcClient struct {
	send roundTripper
}

func (c *rpcClient) call(ctx context.Context, method string, params any, timeout time.Duration, out any) error {
	reqID := resolveRequestID(ctx)
	frame, verr := MarshalRequest(reqID, method, params)
	if verr != nil {
		return verr
	}

	replyBytes, err := c.send(ctx, method, frame, timeout)
	if err != nil {
		var rpcErr *RPCError
		if errors.As(err, &rpcErr) && rpcErr != nil {
			cp := *rpcErr
			if cp.RequestID == "" {
				cp.RequestID = reqID
			}
			return &cp
		}
		return &RPCError{
			Code:            CodeUnreachable,
			Message:         err.Error(),
			Remediation:     "Ensure the Semel hardware notary service is installed, approved, and running, then retry.",
			FallbackAllowed: true,
			RequestID:       reqID,
		}
	}

	if ferr := ValidateFrameSize(replyBytes); ferr != nil {
		ferr.RequestID = reqID
		return ferr
	}

	var resp ResponseEnvelope
	if err := json.Unmarshal(replyBytes, &resp); err != nil {
		return &RPCError{
			Code:            CodeInvalidRequest,
			Message:         fmt.Sprintf("decode %s response envelope: %v", method, err),
			FallbackAllowed: true,
			RequestID:       reqID,
		}
	}
	if verr := ValidateResponse(resp, reqID); verr != nil {
		return verr
	}
	if !resp.OK {
		if resp.Error.RequestID == "" {
			resp.Error.RequestID = reqID
		}
		return resp.Error
	}
	if out != nil {
		if err := json.Unmarshal(resp.Result, out); err != nil {
			return &RPCError{
				Code:            CodeInvalidRequest,
				Message:         fmt.Sprintf("decode %s response result: %v", method, err),
				FallbackAllowed: true,
				RequestID:       reqID,
			}
		}
	}
	return nil
}

func (c *rpcClient) GetStatus(ctx context.Context) (*GetStatusResult, error) {
	var res GetStatusResult
	if err := c.call(ctx, MethodGetStatus, GetStatusParams{}, DefaultRPCTimeout, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *rpcClient) ExportIdentity(ctx context.Context, params ExportIdentityParams) (*ExportIdentityResult, error) {
	var res ExportIdentityResult
	if err := c.call(ctx, MethodExportIdentity, params, DefaultRPCTimeout, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *rpcClient) UnlockSession(ctx context.Context, params UnlockSessionParams) (*UnlockSessionResult, error) {
	reqID := resolveRequestID(ctx)
	if verr := ValidateUnlockParams(params, reqID); verr != nil {
		return nil, verr
	}
	var res UnlockSessionResult
	if err := c.call(ctx, MethodUnlockSession, params, InteractiveUnlockTimeout, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *rpcClient) LockSession(ctx context.Context) (*LockSessionResult, error) {
	var res LockSessionResult
	if err := c.call(ctx, MethodLockSession, LockSessionParams{}, DefaultRPCTimeout, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *rpcClient) SignProofBundle(ctx context.Context, params SignProofBundleParams) (*SignProofBundleResult, error) {
	reqID := resolveRequestID(ctx)
	if verr := ValidateSignProofBundleParams(params, reqID); verr != nil {
		return nil, verr
	}
	var res SignProofBundleResult
	if err := c.call(ctx, MethodSignProofBundle, params, DefaultRPCTimeout, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *rpcClient) SignHardwareQuote(ctx context.Context, params SignHardwareQuoteParams) (*SignHardwareQuoteResult, error) {
	reqID := resolveRequestID(ctx)
	if verr := ValidateSignHardwareQuoteParams(params, reqID); verr != nil {
		return nil, verr
	}
	var res SignHardwareQuoteResult
	if err := c.call(ctx, MethodSignHardwareQuote, params, DefaultRPCTimeout, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// NewUnreachableClient returns a Client whose RPC calls always fail with SEMEL_NOTARY_UNREACHABLE.
func NewUnreachableClient(message, remediation string) Client {
	if message == "" {
		message = "hardware notary service is unreachable"
	}
	if remediation == "" {
		remediation = "Install, approve, and start the platform Semel hardware notary service and retry."
	}
	return &rpcClient{
		send: func(_ context.Context, _ string, _ []byte, _ time.Duration) ([]byte, error) {
			return nil, &RPCError{
				Code:            CodeUnreachable,
				Message:         message,
				Remediation:     remediation,
				FallbackAllowed: true,
			}
		},
	}
}
