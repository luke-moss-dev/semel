//go:build darwin && cgo

package notaryipc

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Foundation
#include "xpc_darwin.h"
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"fmt"
	"math"
	"sync"
	"time"
	"unsafe"
)

const maxTimeoutMilliseconds = uint64(math.MaxInt64 / int64(time.Millisecond))

// XPCConfig configures the macOS Mach-service XPC notary client.
type XPCConfig struct {
	ServiceName string
	TeamID      string
}

// NewDefaultClient returns the hardened macOS XPC client targeting dev.semel.notary.xpc.
func NewDefaultClient() Client {
	return NewXPCClient(XPCConfig{})
}

// NewXPCClient constructs a macOS XPC NotaryRPC v1 client enforcing mutual peer
// code-signing verification against dev.semel.notary and the build-injected Team ID.
func NewXPCClient(cfg XPCConfig) Client {
	serviceName := cfg.ServiceName
	if serviceName == "" {
		serviceName = MachServiceName
	}
	teamID := cfg.TeamID
	if teamID == "" {
		teamID = TeamID
	}

	return &rpcClient{
		send: func(ctx context.Context, method string, payload []byte, timeout time.Duration) ([]byte, error) {
			interactive := (method == MethodUnlockSession)
			if err := ctx.Err(); err != nil {
				return nil, mapContextError(err, interactive)
			}
			if verr := ValidateFrameSize(payload); verr != nil {
				return nil, verr
			}
			requirement, err := BuildNotaryPeerRequirement(teamID)
			if err != nil {
				return nil, &RPCError{
					Code:            CodeUnreachable,
					Message:         "macOS hardware notary client is missing a valid build-time Apple Developer Team ID",
					Remediation:     "Install a signed Semel release built with SEMEL_TEAM_ID and approve SemelNotary.app in System Settings > General > Login Items & Extensions.",
					FallbackAllowed: true,
				}
			}

			effectiveTimeout := effectiveCallTimeout(ctx, timeout)
			if effectiveTimeout <= 0 {
				return nil, mapContextError(context.DeadlineExceeded, interactive)
			}
			timeoutMs := clampTimeoutMilliseconds(effectiveTimeout)

			handle := C.semel_xpc_call_new()
			if handle == nil {
				return nil, &RPCError{
					Code:            CodeUnreachable,
					Message:         "failed to allocate XPC call handle",
					Remediation:     "Retry the operation.",
					FallbackAllowed: true,
				}
			}

			var cancelMu sync.Mutex
			released := false
			stopCancel := context.AfterFunc(ctx, func() {
				cancelMu.Lock()
				if !released {
					C.semel_xpc_call_cancel(handle)
				}
				cancelMu.Unlock()
			})
			defer func() {
				stopCancel()
				cancelMu.Lock()
				released = true
				C.semel_xpc_call_release(handle)
				cancelMu.Unlock()
			}()

			cService := C.CString(serviceName)
			defer C.free(unsafe.Pointer(cService))
			cReq := C.CString(requirement)
			defer C.free(unsafe.Pointer(cReq))

			var outBuf *C.uint8_t
			var outLen C.size_t
			status := C.semel_xpc_send_mach(
				handle,
				cService,
				cReq,
				(*C.uint8_t)(unsafe.Pointer(&payload[0])),
				C.size_t(len(payload)),
				C.uint64_t(timeoutMs),
				&outBuf,
				&outLen,
			)
			if outBuf != nil {
				defer C.free(unsafe.Pointer(outBuf))
			}

			if status != C.SEMEL_XPC_OK {
				return nil, mapXPCStatus(int(status), serviceName, interactive)
			}

			reply := C.GoBytes(unsafe.Pointer(outBuf), C.int(outLen))
			return reply, nil
		},
	}
}

func effectiveCallTimeout(ctx context.Context, fallback time.Duration) time.Duration {
	if fallback <= 0 {
		fallback = DefaultRPCTimeout
	}
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining < fallback {
			return remaining
		}
	}
	return fallback
}

func clampTimeoutMilliseconds(d time.Duration) uint64 {
	if d <= 0 {
		return 1
	}
	ms := d.Milliseconds()
	if ms < 1 {
		return 1
	}
	if uint64(ms) > maxTimeoutMilliseconds {
		return maxTimeoutMilliseconds
	}
	return uint64(ms)
}

func mapContextError(err error, interactive bool) *RPCError {
	if err == context.Canceled || err == context.DeadlineExceeded {
		if interactive {
			return &RPCError{
				Code:            CodeAuthCancelled,
				Message:         fmt.Sprintf("notary unlock request cancelled or timed out: %v", err),
				Remediation:     "Retry the command and approve the macOS Touch ID or login-password prompt before the deadline expires.",
				FallbackAllowed: true,
				Retryable:       true,
			}
		}
		return &RPCError{
			Code:            CodeUnreachable,
			Message:         fmt.Sprintf("notary request cancelled or timed out before reply: %v", err),
			Remediation:     "Ensure SemelNotary.app is installed and running in System Settings > General > Login Items & Extensions, then retry.",
			FallbackAllowed: true,
			Retryable:       true,
		}
	}
	return &RPCError{
		Code:            CodeUnreachable,
		Message:         err.Error(),
		Remediation:     "Ensure SemelNotary.app is installed and enabled in System Settings > General > Login Items & Extensions.",
		FallbackAllowed: true,
	}
}

func mapXPCStatus(status int, serviceName string, interactive bool) *RPCError {
	switch status {
	case int(C.SEMEL_XPC_ERR_REQUIREMENT_REJECTED):
		return &RPCError{
			Code:            CodeUnauthorizedCaller,
			Message:         fmt.Sprintf("XPC peer code-signing verification failed for Mach service %q", serviceName),
			Remediation:     "Verify that both `semel` and `/Applications/SemelNotary.app` are officially signed with the matching Apple Developer Team ID and Hardened Runtime.",
			FallbackAllowed: true,
		}
	case int(C.SEMEL_XPC_ERR_UNREACHABLE):
		return &RPCError{
			Code:            CodeUnreachable,
			Message:         fmt.Sprintf("macOS hardware notary Mach service %q is unreachable", serviceName),
			Remediation:     "Install `/Applications/SemelNotary.app`, run `/Applications/SemelNotary.app/Contents/MacOS/SemelNotary --register`, and approve Semel in System Settings > General > Login Items & Extensions.",
			FallbackAllowed: true,
		}
	case int(C.SEMEL_XPC_ERR_TIMEOUT), int(C.SEMEL_XPC_ERR_CANCELED):
		if interactive {
			return &RPCError{
				Code:            CodeAuthCancelled,
				Message:         "timed out or cancelled waiting for interactive authentication from SemelNotary",
				Remediation:     "Confirm SemelNotary.app is running and complete any pending Touch ID or login-password prompt within 60 seconds.",
				FallbackAllowed: true,
				Retryable:       true,
			}
		}
		return &RPCError{
			Code:            CodeUnreachable,
			Message:         fmt.Sprintf("timed out waiting for a response from SemelNotary Mach service %q", serviceName),
			Remediation:     "Confirm SemelNotary.app is running and approved in System Settings > General > Login Items & Extensions, then retry.",
			FallbackAllowed: true,
			Retryable:       true,
		}
	case int(C.SEMEL_XPC_ERR_PROTOCOL):
		return &RPCError{
			Code:            CodeInvalidRequest,
			Message:         "received a malformed or oversized XPC reply frame from SemelNotary",
			Remediation:     "Ensure `semel` and `/Applications/SemelNotary.app` are updated to matching versions.",
			FallbackAllowed: false,
		}
	default:
		return &RPCError{
			Code:            CodeUnreachable,
			Message:         fmt.Sprintf("XPC transport failure (status %d)", status),
			Remediation:     "Restart SemelNotary.app in System Settings > General > Login Items & Extensions and retry.",
			FallbackAllowed: true,
		}
	}
}
