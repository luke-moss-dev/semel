//go:build linux

package notaryipc

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
)

func TestNewDefaultClientLinuxSocketEnvAndFallback(t *testing.T) {
	t.Run("honors_SEMEL_NOTARY_SOCKET_override", func(t *testing.T) {
		sockPath := startTestUnixServer(t, func(conn net.Conn) {
			rawReq, err := ReadFrame(conn)
			if err != nil {
				return
			}
			var req RequestEnvelope
			_ = json.Unmarshal(rawReq, &req)
			resBytes, _ := json.Marshal(GetStatusResult{
				Platform:        "linux",
				HardwareBackend: BackendLinuxTPM2,
				SessionState:    SessionStateHardwareReady,
				AuthMethod:      AuthMethodTPMHardware,
				KeyProvisioned:  true,
			})
			resp, _ := json.Marshal(ResponseEnvelope{
				ProtocolVersion: ProtocolVersion,
				RequestID:       req.RequestID,
				OK:              true,
				Result:          resBytes,
			})
			_ = WriteFrame(conn, resp)
		})

		t.Setenv(EnvNotarySocket, sockPath)
		st, err := NewDefaultClient().GetStatus(context.Background())
		if err != nil {
			t.Fatalf("NewDefaultClient().GetStatus() with %s failed: %v", EnvNotarySocket, err)
		}
		if st.HardwareBackend != BackendLinuxTPM2 || st.SessionState != SessionStateHardwareReady {
			t.Fatalf("unexpected GetStatusResult: %+v", st)
		}
	})

	t.Run("unset_env_targets_default_socket_path", func(t *testing.T) {
		t.Setenv(EnvNotarySocket, "")
		_, err := NewDefaultClient().GetStatus(context.Background())
		var rpcErr *RPCError
		if !errors.As(err, &rpcErr) || rpcErr.Code != CodeUnreachable {
			t.Fatalf("expected %s when default socket is absent, got %v", CodeUnreachable, err)
		}
		if !strings.Contains(rpcErr.Message, DefaultLinuxSocketPath) && !strings.Contains(rpcErr.Remediation, DefaultLinuxSocketPath) {
			t.Fatalf("expected default socket path %q in error/remediation, got msg=%q rem=%q", DefaultLinuxSocketPath, rpcErr.Message, rpcErr.Remediation)
		}
	})
}
