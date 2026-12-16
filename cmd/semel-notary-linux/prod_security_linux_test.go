//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/luke-moss-dev/semel/pkg/notaryipc"
	"golang.org/x/sys/unix"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// openRawLinuxPTY allocates a Linux PTY pair in raw binary mode so linuxtpm.Open
// sees a real character device node (/dev/pts/N) bridged to a simulated TPM socket.
// The caller must keep slaveHold open for the lifetime of the bridge so Linux does
// not return EIO on the master fd before the notary process opens the slave path.
func openRawLinuxPTY() (master *os.File, slaveHold *os.File, slavePath string, err error) {
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, "", fmt.Errorf("open /dev/ptmx: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = ptmx.Close()
		}
	}()

	// Unlock slave PTY (TIOCSPTLCK = 0).
	var unlock int32 = 0
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, ptmx.Fd(), unix.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		return nil, nil, "", fmt.Errorf("TIOCSPTLCK: %w", errno)
	}
	// Query slave PTY number (TIOCGPTN).
	var ptyNum uint32
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, ptmx.Fd(), unix.TIOCGPTN, uintptr(unsafe.Pointer(&ptyNum))); errno != 0 {
		return nil, nil, "", fmt.Errorf("TIOCGPTN: %w", errno)
	}
	slavePath = fmt.Sprintf("/dev/pts/%d", ptyNum)

	// Put the slave into raw mode (no echo, no canonical line buffering, no CR/LF mangling).
	slave, err := os.OpenFile(slavePath, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, "", fmt.Errorf("open %s: %w", slavePath, err)
	}

	termios, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		_ = slave.Close()
		return nil, nil, "", fmt.Errorf("TCGETS: %w", err)
	}
	termios.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	termios.Oflag &^= unix.OPOST
	termios.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	termios.Cflag &^= unix.CSIZE | unix.PARENB
	termios.Cflag |= unix.CS8
	termios.Cc[unix.VMIN] = 1
	termios.Cc[unix.VTIME] = 0
	if err := unix.IoctlSetTermios(int(slave.Fd()), unix.TCSETS, termios); err != nil {
		_ = slave.Close()
		return nil, nil, "", fmt.Errorf("TCSETS: %w", err)
	}

	cleanup = false
	return ptmx, slave, slavePath, nil
}

// bridgePTYToUnixTPM relays framed TPM2 commands from the PTY master fd to an
// already-connected swtpm unixio socket.
func bridgePTYToUnixTPM(ctx context.Context, ptmx *os.File, conn net.Conn) {
	defer func() { _ = conn.Close() }()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
			_ = ptmx.Close()
		case <-done:
		}
	}()

	for {
		var hdr [10]byte
		if _, err := io.ReadFull(ptmx, hdr[:]); err != nil {
			return
		}
		cmdSize := binary.BigEndian.Uint32(hdr[2:6])
		if cmdSize < 10 || cmdSize > 65536 {
			return
		}
		cmd := make([]byte, cmdSize)
		copy(cmd[:10], hdr[:])
		if cmdSize > 10 {
			if _, err := io.ReadFull(ptmx, cmd[10:]); err != nil {
				return
			}
		}

		if _, err := conn.Write(cmd); err != nil {
			return
		}

		var rspHdr [10]byte
		if _, err := io.ReadFull(conn, rspHdr[:]); err != nil {
			return
		}
		rspSize := binary.BigEndian.Uint32(rspHdr[2:6])
		if rspSize < 10 || rspSize > 65536 {
			return
		}
		rsp := make([]byte, rspSize)
		copy(rsp[:10], rspHdr[:])
		if rspSize > 10 {
			if _, err := io.ReadFull(conn, rsp[10:]); err != nil {
				return
			}
		}

		if _, err := ptmx.Write(rsp); err != nil {
			return
		}
	}
}

// TestProductionBinaryRejectsSimulatedTPMOverDevice compiles the unmodified production
// binary (no CI simulator tags), attaches it to a real swtpm instance through a raw Linux
// PTY character device, and verifies every RPC fails closed with
// SEMEL_NOTARY_SIMULATED_KEY_REJECTED (fallback_allowed: false).
func TestProductionBinaryRejectsSimulatedTPMOverDevice(t *testing.T) {
	swtpmBin, err := exec.LookPath("swtpm")
	if err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("swtpm binary is required in CI: %v", err)
		}
		t.Skipf("swtpm not installed locally; skipping production negative security test: %v", err)
	}

	dir, err := os.MkdirTemp("/tmp", "semel-prodsec-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	// 1. Compile unmodified production binary (no semel_ci_swtpm tag).
	binPath := filepath.Join(dir, "semel-notary-linux")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build production binary: %v\n%s", err, string(out))
	}

	// 2. Start real swtpm over unixio.
	tpmStateDir := filepath.Join(dir, "tpmstate")
	if err := os.MkdirAll(tpmStateDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	swtpmSock := filepath.Join(dir, "swtpm.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	swtpmCmd := exec.CommandContext(ctx, swtpmBin,
		"socket",
		"--tpm2",
		"--tpmstate", "dir="+tpmStateDir,
		"--server", "type=unixio,path="+swtpmSock,
		"--flags", "not-need-init,startup-clear",
	)
	var swtpmOut syncBuffer
	swtpmCmd.Stdout = &swtpmOut
	swtpmCmd.Stderr = &swtpmOut
	if err := swtpmCmd.Start(); err != nil {
		t.Fatalf("start swtpm: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = swtpmCmd.Wait()
	})

	// Wait until swtpm accepts a real unixio connection before starting the PTY bridge.
	var swtpmConn net.Conn
	readyDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(readyDeadline) {
		if fi, serr := os.Stat(swtpmSock); serr == nil && fi.Mode()&os.ModeSocket != 0 {
			if c, derr := net.DialTimeout("unix", swtpmSock, 500*time.Millisecond); derr == nil {
				swtpmConn = c
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if swtpmConn == nil {
		t.Fatalf("swtpm socket %s did not become connectable within 5s: %s", swtpmSock, swtpmOut.String())
	}

	// 3. Bridge raw Linux PTY slave (/dev/pts/N) to swtpm so linuxtpm.Open accepts it as a device.
	ptmx, slaveHold, slavePath, err := openRawLinuxPTY()
	if err != nil {
		_ = swtpmConn.Close()
		t.Fatalf("openRawLinuxPTY: %v", err)
	}
	t.Cleanup(func() {
		_ = slaveHold.Close()
		_ = ptmx.Close()
	})
	go bridgePTYToUnixTPM(ctx, ptmx, swtpmConn)

	// 4. Launch unmodified production binary pointing --tpm-device at the PTY slave.
	notarySock := filepath.Join(dir, "notary.sock")
	statePath := filepath.Join(dir, "state.json")
	notaryCmd := exec.CommandContext(ctx, binPath,
		"--socket", notarySock,
		"--state", statePath,
		"--tpm-device", slavePath,
	)
	var notaryOut syncBuffer
	notaryCmd.Stdout = &notaryOut
	notaryCmd.Stderr = &notaryOut
	if err := notaryCmd.Start(); err != nil {
		t.Fatalf("start production notary binary: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = notaryCmd.Wait()
	})

	notaryReady := false
	sockDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(sockDeadline) {
		if fi, serr := os.Stat(notarySock); serr == nil && fi.Mode()&os.ModeSocket != 0 {
			notaryReady = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !notaryReady {
		t.Fatalf("production notary socket %s did not appear within 5s: %s", notarySock, notaryOut.String())
	}

	// 5. Verify GetStatus, ExportIdentity, UnlockSession, SignProofBundle, and SignHardwareQuote
	//    all fail closed with SEMEL_NOTARY_SIMULATED_KEY_REJECTED (fallback_allowed=false).
	client := notaryipc.NewUnixClient(notarySock)

	assertRejected := func(name string, err error) {
		t.Helper()
		var rpcErr *notaryipc.RPCError
		if !errors.As(err, &rpcErr) {
			t.Fatalf("%s: expected *notaryipc.RPCError, got %v (notary log: %s)", name, err, notaryOut.String())
		}
		if rpcErr.Code != notaryipc.CodeSimulatedKeyRejected || rpcErr.FallbackAllowed {
			t.Fatalf("%s: expected non-fallback %s, got code=%s fallback=%v msg=%q",
				name, notaryipc.CodeSimulatedKeyRejected, rpcErr.Code, rpcErr.FallbackAllowed, rpcErr.Message)
		}
	}

	_, err = client.GetStatus(ctx)
	assertRejected("GetStatus", err)

	_, err = client.ExportIdentity(ctx, notaryipc.ExportIdentityParams{AutoProvision: notaryipc.BoolPtr(true)})
	assertRejected("ExportIdentity", err)

	_, err = client.UnlockSession(ctx, notaryipc.UnlockSessionParams{TTLSeconds: 14400})
	assertRejected("UnlockSession", err)

	_, err = client.SignProofBundle(ctx, validSignProofParams())
	assertRejected("SignProofBundle", err)

	_, err = client.SignHardwareQuote(ctx, notaryipc.SignHardwareQuoteParams{
		NonceB64: notaryipc.EncodeBase64(bytes.Repeat([]byte{0x99}, 16)),
		Purpose:  notaryipc.QuotePurposeDeviceEnrollment,
	})
	assertRejected("SignHardwareQuote", err)

	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("production binary must never persist state.json against a simulated TPM (err=%v)", err)
	}
}
