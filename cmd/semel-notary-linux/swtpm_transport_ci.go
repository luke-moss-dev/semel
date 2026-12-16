//go:build semel_ci_swtpm

package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const (
	envSWTPMSocket       = "SEMEL_SWTPM_SOCKET"
	maxTPMResponseLength = 65536
	swtpmIOTimeout       = 10 * time.Second
)

var swtpmSocketFlag string

func registerExtraBackendFlags(fs *flag.FlagSet) {
	fs.StringVar(&swtpmSocketFlag, "swtpm-socket", "", "CI-only Unix socket path for swtpm (--server type=unixio)")
}

func openExtraBackend() (TPMBackend, bool, error) {
	sock := strings.TrimSpace(swtpmSocketFlag)
	if sock == "" {
		sock = strings.TrimSpace(os.Getenv(envSWTPMSocket))
	}
	if sock == "" {
		return nil, false, nil
	}
	drv := NewTPMDriver(func() (transport.TPMCloser, error) {
		return openSWTPMTransport(sock)
	})
	return drv, true, nil
}

// swtpmUnixTransport speaks raw TPM 2.0 command/response frames over a swtpm unixio socket.
type swtpmUnixTransport struct {
	mu   sync.Mutex
	path string
	conn net.Conn
}

func openSWTPMTransport(socketPath string) (transport.TPMCloser, error) {
	if _, err := os.Stat(socketPath); err != nil {
		return nil, fmt.Errorf("%w: swtpm socket %s: %v", ErrTPMMissing, socketPath, err)
	}
	conn, err := net.DialTimeout("unix", socketPath, swtpmIOTimeout)
	if err != nil {
		return nil, fmt.Errorf("%w: dial swtpm socket %s: %v", ErrTPMMissing, socketPath, err)
	}
	t := &swtpmUnixTransport{
		path: socketPath,
		conn: conn,
	}
	if err := t.ensureStartupLocked(); err != nil {
		_ = t.Close()
		return nil, err
	}
	return t, nil
}

func (t *swtpmUnixTransport) ensureStartupLocked() error {
	// Send TPM2_Startup(CLEAR) in case swtpm was launched or restarted without startup-clear;
	// ignore TPM_RC_INITIALIZE when already initialized.
	startupCmd := []byte{
		0x80, 0x01, // TPM_ST_NO_SESSIONS
		0x00, 0x00, 0x00, 0x0c, // length 12
		0x00, 0x00, 0x01, 0x44, // TPM_CC_Startup
		0x00, 0x00, // TPM_SU_CLEAR
	}
	rsp, err := t.sendRawLocked(startupCmd)
	if err != nil {
		return fmt.Errorf("swtpm startup failed: %w", err)
	}
	rc := tpm2.TPMRC(binary.BigEndian.Uint32(rsp[6:10]))
	if rc != 0 && !errors.Is(rc, tpm2.TPMRCInitialize) {
		return fmt.Errorf("swtpm startup returned %w", rc)
	}
	return nil
}

func (t *swtpmUnixTransport) Send(cmd []byte) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sendRawLocked(cmd)
}

func (t *swtpmUnixTransport) sendRawLocked(cmd []byte) ([]byte, error) {
	for attempt := uint(0); attempt < 12; attempt++ {
		if t.conn == nil {
			conn, err := net.DialTimeout("unix", t.path, swtpmIOTimeout)
			if err != nil {
				return nil, fmt.Errorf("%w: redial swtpm socket %s: %v", ErrTPMMissing, t.path, err)
			}
			t.conn = conn
			if err := t.ensureStartupLocked(); err != nil {
				_ = t.conn.Close()
				t.conn = nil
				return nil, err
			}
		}

		if err := t.conn.SetDeadline(time.Now().Add(swtpmIOTimeout)); err != nil {
			_ = t.conn.Close()
			t.conn = nil
			return nil, fmt.Errorf("set swtpm socket deadline: %w", err)
		}

		if err := writeAllBytes(t.conn, cmd); err != nil {
			_ = t.conn.Close()
			t.conn = nil
			return nil, fmt.Errorf("write swtpm command: %w", err)
		}

		var hdr [10]byte
		if _, err := io.ReadFull(t.conn, hdr[:]); err != nil {
			_ = t.conn.Close()
			t.conn = nil
			return nil, fmt.Errorf("read swtpm response header: %w", err)
		}
		totalLen := binary.BigEndian.Uint32(hdr[2:6])
		if totalLen < 10 || totalLen > maxTPMResponseLength {
			_ = t.conn.Close()
			t.conn = nil
			return nil, fmt.Errorf("invalid swtpm response length %d", totalLen)
		}

		resp := make([]byte, totalLen)
		copy(resp[:10], hdr[:])
		if totalLen > 10 {
			if _, err := io.ReadFull(t.conn, resp[10:]); err != nil {
				_ = t.conn.Close()
				t.conn = nil
				return nil, fmt.Errorf("read swtpm response body: %w", err)
			}
		}

		// Mirror tpmutil.RunCommandRaw's TPM_RC_RETRY backoff when TPM self-tests or DRBG reseed.
		if tpm2.TPMRC(binary.BigEndian.Uint32(resp[6:10])) == tpm2.TPMRCRetry {
			time.Sleep((1 << attempt) * time.Millisecond)
			continue
		}
		return resp, nil
	}
	return nil, tpm2.TPMRCRetry
}

func (t *swtpmUnixTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conn == nil {
		return nil
	}
	err := t.conn.Close()
	t.conn = nil
	return err
}

func writeAllBytes(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
