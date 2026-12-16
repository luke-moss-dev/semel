package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/luke-moss-dev/semel/pkg/notaryipc"
)

const (
	serverReadTimeout       = 5 * time.Second
	serverWriteTimeout      = 15 * time.Second
	acceptErrorBackoff      = 50 * time.Millisecond
	maxRequestsPerConn      = 16
	maxConcurrentConns      = 64
	defaultSocketMode       = os.FileMode(0o660)
	defaultSocketDirMode    = os.FileMode(0o755)
)

// Server serves length-prefixed NotaryRPC v1 frames over an AF_UNIX socket.
type Server struct {
	socketPath  string
	socketMode  os.FileMode
	socketGroup string
	service     *Service
	logger      *slog.Logger

	connSem chan struct{}

	mu          sync.Mutex
	listener    net.Listener
	activeConns map[net.Conn]struct{}
	wg          sync.WaitGroup
}

// ServerConfig configures the Linux AF_UNIX notary RPC listener.
type ServerConfig struct {
	SocketPath  string
	SocketMode  os.FileMode
	SocketGroup string
	Service     *Service
	Logger      *slog.Logger
}

// NewServer creates an AF_UNIX NotaryRPC v1 server.
func NewServer(cfg ServerConfig) *Server {
	sock := cfg.SocketPath
	if sock == "" {
		sock = notaryipc.DefaultLinuxSocketPath
	}
	mode := cfg.SocketMode
	if mode == 0 {
		mode = defaultSocketMode
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	return &Server{
		socketPath:  sock,
		socketMode:  mode,
		socketGroup: cfg.SocketGroup,
		service:     cfg.Service,
		logger:      logger,
		connSem:     make(chan struct{}, maxConcurrentConns),
		activeConns: make(map[net.Conn]struct{}),
	}
}

var socketUmaskMu sync.Mutex

// Listen binds the AF_UNIX socket, removes any stale socket file safely, and applies
// group ownership (when configured, skipping chown when the socket already inherits
// the target GID so seccomp filters denying @chown succeed) and 0660 permissions
// for kernel DAC enforcement.
func (s *Server) Listen() error {
	dir := filepath.Dir(s.socketPath)
	if err := os.MkdirAll(dir, defaultSocketDirMode); err != nil {
		return fmt.Errorf("create socket directory %s: %w", dir, err)
	}

	if info, err := os.Lstat(s.socketPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("refusing to remove non-socket file at %s (mode %s)", s.socketPath, info.Mode())
		}
		if err := os.Remove(s.socketPath); err != nil {
			return fmt.Errorf("remove stale socket %s: %w", s.socketPath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat socket path %s: %w", s.socketPath, err)
	}

	socketUmaskMu.Lock()
	oldMask := syscall.Umask(0o077)
	ln, err := net.Listen("unix", s.socketPath)
	syscall.Umask(oldMask)
	socketUmaskMu.Unlock()
	if err != nil {
		return fmt.Errorf("listen on unix socket %s: %w", s.socketPath, err)
	}
	cleanup := func() {
		_ = ln.Close()
		_ = os.Remove(s.socketPath)
	}

	if s.socketGroup != "" {
		grp, err := user.LookupGroup(s.socketGroup)
		if err != nil {
			cleanup()
			return fmt.Errorf("lookup socket group %q: %w", s.socketGroup, err)
		}
		gid, err := strconv.Atoi(grp.Gid)
		if err != nil {
			cleanup()
			return fmt.Errorf("parse GID %q for socket group %q: %w", grp.Gid, s.socketGroup, err)
		}
		needsChown := true
		if fi, serr := os.Lstat(s.socketPath); serr == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Gid == uint32(gid) {
				needsChown = false
			}
		}
		if needsChown {
			if err := os.Chown(s.socketPath, -1, gid); err != nil {
				cleanup()
				return fmt.Errorf("chown socket %s to group %q (gid %d): %w", s.socketPath, s.socketGroup, gid, err)
			}
		}
	}

	if err := os.Chmod(s.socketPath, s.socketMode); err != nil {
		cleanup()
		return fmt.Errorf("chmod socket %s to %#o: %w", s.socketPath, s.socketMode, err)
	}

	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()
	return nil
}

// Serve accepts incoming connections until ctx is cancelled or Close is called.
func (s *Server) Serve(ctx context.Context) error {
	s.mu.Lock()
	ln := s.listener
	s.mu.Unlock()
	if ln == nil {
		return errors.New("server listener is not initialized; call Listen first")
	}

	done := make(chan struct{})
	defer close(done)

	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-done:
		}
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				s.wg.Wait()
				return nil
			}
			s.logger.Warn("accept_error", slog.String("error", err.Error()))
			select {
			case <-time.After(acceptErrorBackoff):
			case <-ctx.Done():
				s.wg.Wait()
				return nil
			}
			continue
		}

		// Bound concurrent client connections to protect daemon file descriptors.
		select {
		case s.connSem <- struct{}{}:
		default:
			s.logger.Warn("connection_limit_reached", slog.Int("max_conns", maxConcurrentConns))
			_ = conn.Close()
			continue
		}

		s.mu.Lock()
		if s.listener == nil {
			s.mu.Unlock()
			<-s.connSem
			_ = conn.Close()
			s.wg.Wait()
			return nil
		}
		s.activeConns[conn] = struct{}{}
		s.mu.Unlock()

		s.wg.Add(1)
		go func(c net.Conn) {
			defer func() {
				s.mu.Lock()
				delete(s.activeConns, c)
				s.mu.Unlock()
				<-s.connSem
				s.wg.Done()
			}()
			s.handleConn(c)
		}(conn)
	}
}

// Close stops accepting new connections, closes active client connections, and unlinks
// the socket file if this server owns an active listener.
func (s *Server) Close() error {
	s.mu.Lock()
	ln := s.listener
	s.listener = nil
	conns := make([]net.Conn, 0, len(s.activeConns))
	for c := range s.activeConns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}

	if ln == nil {
		return nil
	}
	closeErr := ln.Close()
	if info, err := os.Lstat(s.socketPath); err == nil && info.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(s.socketPath)
	}
	return closeErr
}

func (s *Server) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	cred, credErr := readPeerCred(conn)
	if credErr != nil {
		s.logger.Warn("peercred_read_failed", slog.String("error", credErr.Error()))
	}

	for range maxRequestsPerConn {
		_ = conn.SetReadDeadline(time.Now().Add(serverReadTimeout))
		rawReq, err := notaryipc.ReadFrame(conn)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			var rpcErr *notaryipc.RPCError
			if errors.As(err, &rpcErr) {
				reply := marshalErrorResponse("", rpcErr)
				_ = conn.SetWriteDeadline(time.Now().Add(serverWriteTimeout))
				_ = notaryipc.WriteFrame(conn, reply)
				s.auditLog(cred, "", "", false, rpcErr.Code, 0)
			}
			return
		}

		start := time.Now()
		reply, method, reqID, rpcErr := s.service.HandleFrame(rawReq)
		durMs := time.Since(start).Milliseconds()

		_ = conn.SetWriteDeadline(time.Now().Add(serverWriteTimeout))
		if err := notaryipc.WriteFrame(conn, reply); err != nil {
			s.logger.Warn("write_response_failed", slog.String("request_id", reqID), slog.String("error", err.Error()))
			return
		}

		errCode := ""
		if rpcErr != nil {
			errCode = rpcErr.Code
		}
		s.auditLog(cred, reqID, method, rpcErr == nil, errCode, durMs)
	}
}

func (s *Server) auditLog(cred PeerCred, requestID, method string, ok bool, errCode string, durationMs int64) {
	attrs := []any{
		slog.String("request_id", requestID),
		slog.String("method", method),
		slog.Bool("ok", ok),
		slog.Int64("duration_ms", durationMs),
	}
	if cred.Available {
		attrs = append(attrs,
			slog.Uint64("peer_uid", uint64(cred.UID)),
			slog.Uint64("peer_gid", uint64(cred.GID)),
			slog.Int64("peer_pid", int64(cred.PID)),
		)
	}
	if errCode != "" {
		attrs = append(attrs, slog.String("error_code", errCode))
	}
	s.logger.Info("notary_rpc", attrs...)
}
