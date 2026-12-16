package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/luke-moss-dev/semel/pkg/notaryipc"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("semel-notary-linux", flag.ContinueOnError)
	defaultSocket := strings.TrimSpace(os.Getenv(notaryipc.EnvNotarySocket))
	if defaultSocket == "" {
		defaultSocket = notaryipc.DefaultLinuxSocketPath
	}

	var (
		socketPath     string
		statePath      string
		tpmDevicePath  string
		socketModeStr  string
		socketGroup    string
	)
	fs.StringVar(&socketPath, "socket", defaultSocket, "AF_UNIX socket path to serve NotaryRPC v1")
	fs.StringVar(&statePath, "state", DefaultStatePath, "Path to persistent Linux notary metadata JSON file")
	fs.StringVar(&tpmDevicePath, "tpm-device", DefaultTPMDevicePath, "Kernel TPM 2.0 resource manager device path")
	fs.StringVar(&socketModeStr, "socket-mode", "0660", "Octal file mode for the AF_UNIX socket")
	fs.StringVar(&socketGroup, "socket-group", "", "Optional Unix group name to assign to the AF_UNIX socket")
	registerExtraBackendFlags(fs)

	if err := fs.Parse(args); err != nil {
		return 2
	}

	modeVal, err := strconv.ParseUint(socketModeStr, 8, 32)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --socket-mode %q: %v\n", socketModeStr, err)
		return 2
	}

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	var backend TPMBackend
	extraBackend, usedExtra, err := openExtraBackend()
	if err != nil {
		logger.Error("backend_init_failed", slog.String("error", err.Error()))
		return 2
	}
	if usedExtra {
		backend = extraBackend
	} else {
		devPath := tpmDevicePath
		backend = NewTPMDriver(func() (transport.TPMCloser, error) {
			return openHardwareTPM(devPath)
		})
	}
	defer func() { _ = backend.Close() }()

	store := NewStateStore(statePath)
	svc := NewService(backend, store, time.Now, logger)
	srv := NewServer(ServerConfig{
		SocketPath:  socketPath,
		SocketMode:  os.FileMode(modeVal),
		SocketGroup: socketGroup,
		Service:     svc,
		Logger:      logger,
	})

	if err := srv.Listen(); err != nil {
		logger.Error("socket_listen_failed", slog.String("socket", socketPath), slog.String("error", err.Error()))
		return 2
	}

	logger.Info("notary_started",
		slog.String("socket", socketPath),
		slog.String("state", statePath),
		slog.String("tpm_device", tpmDevicePath),
	)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := srv.Serve(ctx); err != nil {
		logger.Error("server_failed", slog.String("error", err.Error()))
		return 2
	}
	logger.Info("notary_stopped")
	return 0
}
