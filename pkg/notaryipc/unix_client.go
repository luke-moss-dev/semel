package notaryipc

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

const (
	// DefaultLinuxSocketPath is the default AF_UNIX socket path served by the
	// systemd-isolated Linux TPM 2.0 notary daemon.
	DefaultLinuxSocketPath = "/run/semel/notary.sock"

	// EnvNotarySocket overrides the Linux AF_UNIX notary socket path when set.
	EnvNotarySocket = "SEMEL_NOTARY_SOCKET"

	// LinuxTPMQuoteDomainV1 is the domain separator hashed into TPM2_Quote QualifyingData.
	LinuxTPMQuoteDomainV1 = "semel.tpm.quote.v1"
)

// LinuxTPMQualifyingData computes the canonical 32-byte QualifyingData digest passed
// to TPM2_Quote on Linux:
//
//	SHA256("semel.tpm.quote.v1\x00" || nonce || "\x00" || device_id || "\x00" || purpose || "\x00" || ci_spec_hash_or_empty)
func LinuxTPMQualifyingData(nonce []byte, deviceID, purpose, ciSpecHash string) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(LinuxTPMQuoteDomainV1))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(nonce)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(deviceID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(purpose))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(ciSpecHash))
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

// WriteFrame writes a length-prefixed NotaryRPC v1 frame (4-byte big-endian uint32
// length header followed by UTF-8 JSON bytes, bounded by MaxMessageBytes).
func WriteFrame(w io.Writer, payload []byte) error {
	if verr := ValidateFrameSize(payload); verr != nil {
		return verr
	}
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)

	for len(frame) > 0 {
		n, err := w.Write(frame)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}

// ReadFrame reads a single length-prefixed NotaryRPC v1 frame, rejecting zero-length
// or oversized headers (> MaxMessageBytes) before allocating the payload buffer.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(hdr[:])
	if length == 0 {
		return nil, &RPCError{
			Code:            CodeInvalidRequest,
			Message:         "IPC payload frame is empty",
			FallbackAllowed: false,
		}
	}
	if length > MaxMessageBytes {
		return nil, &RPCError{
			Code:            CodeInvalidRequest,
			Message:         fmt.Sprintf("IPC payload frame size %d exceeds %d-byte limit", length, MaxMessageBytes),
			FallbackAllowed: false,
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// NewUnixClient constructs a pure-Go NotaryRPC v1 Client communicating over a
// length-prefixed AF_UNIX SOCK_STREAM socket.
func NewUnixClient(socketPath string) Client {
	path := strings.TrimSpace(socketPath)
	if path == "" {
		path = DefaultLinuxSocketPath
	}
	return &rpcClient{
		send: func(ctx context.Context, _ string, payload []byte, timeout time.Duration) ([]byte, error) {
			return unixRoundTrip(ctx, path, payload, timeout)
		},
	}
}

func unixRoundTrip(ctx context.Context, socketPath string, payload []byte, timeout time.Duration) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = DefaultRPCTimeout
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	dialCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, "unix", socketPath)
	if err != nil {
		return nil, mapUnixDialError(socketPath, err)
	}
	defer func() { _ = conn.Close() }()

	if err := conn.SetDeadline(deadline); err != nil {
		return nil, &RPCError{
			Code:            CodeUnreachable,
			Message:         fmt.Sprintf("configure notary socket deadline on %s: %v", socketPath, err),
			Remediation:     linuxSocketRemediation(socketPath),
			FallbackAllowed: true,
			Retryable:       true,
		}
	}

	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stop()
	if ctx.Err() != nil {
		_ = conn.SetDeadline(time.Now())
	}

	if err := WriteFrame(conn, payload); err != nil {
		var rpcErr *RPCError
		if errors.As(err, &rpcErr) {
			return nil, rpcErr
		}
		return nil, mapUnixIOError(socketPath, "write", err)
	}

	reply, err := ReadFrame(conn)
	if err != nil {
		var rpcErr *RPCError
		if errors.As(err, &rpcErr) {
			return nil, rpcErr
		}
		return nil, mapUnixIOError(socketPath, "read", err)
	}
	return reply, nil
}

func mapUnixDialError(socketPath string, err error) error {
	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return &RPCError{
			Code:    CodeUnreachable,
			Message: fmt.Sprintf("permission denied connecting to Linux hardware notary socket %s: %v", socketPath, err),
			Remediation: fmt.Sprintf(
				"Add your user to the `semel` group (`sudo usermod -aG semel $USER`) and start a new login session, then verify %s has mode 0660 owned by semel-notary:semel.",
				socketPath,
			),
			FallbackAllowed: true,
		}
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
		return &RPCError{
			Code:            CodeUnreachable,
			Message:         fmt.Sprintf("Linux hardware notary socket %s is unreachable: %v", socketPath, err),
			Remediation:     linuxSocketRemediation(socketPath),
			FallbackAllowed: true,
			Retryable:       true,
		}
	}
	return &RPCError{
		Code:            CodeUnreachable,
		Message:         fmt.Sprintf("connect to Linux hardware notary socket %s: %v", socketPath, err),
		Remediation:     linuxSocketRemediation(socketPath),
		FallbackAllowed: true,
		Retryable:       true,
	}
}

func mapUnixIOError(socketPath, op string, err error) error {
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return &RPCError{
			Code:            CodeUnreachable,
			Message:         fmt.Sprintf("timed out waiting to %s Linux hardware notary socket %s: %v", op, socketPath, err),
			Remediation:     linuxSocketRemediation(socketPath),
			FallbackAllowed: true,
			Retryable:       true,
		}
	}
	return &RPCError{
		Code:            CodeUnreachable,
		Message:         fmt.Sprintf("%s Linux hardware notary socket %s failed: %v", op, socketPath, err),
		Remediation:     linuxSocketRemediation(socketPath),
		FallbackAllowed: true,
		Retryable:       true,
	}
}

func linuxSocketRemediation(socketPath string) string {
	return fmt.Sprintf(
		"Verify the systemd notary service is running (`sudo systemctl status semel-notary.service`), ensure %s exists (mode 0660 semel-notary:semel), and confirm your user is in the `semel` group.",
		socketPath,
	)
}
