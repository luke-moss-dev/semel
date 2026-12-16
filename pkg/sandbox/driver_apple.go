package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/luke-moss-dev/semel/internal/clierr"
)

// AppleContainerDriver implements ContainerRuntime for macOS 26+ Apple Silicon
// using the `apple/container` v1.0.0+ CLI (VM-per-container with native EXT4 volumes).
type AppleContainerDriver struct {
	runner CmdRunner
	probe  SystemProbe
}

// NewAppleContainerDriver constructs a ContainerRuntime backed by the `container` CLI.
func NewAppleContainerDriver(runner CmdRunner, probe SystemProbe) *AppleContainerDriver {
	if runner == nil {
		runner = ExecCmdRunner{}
	}
	if probe == nil {
		probe = NewHostProbe()
	}
	return &AppleContainerDriver{
		runner: runner,
		probe:  probe,
	}
}

func (d *AppleContainerDriver) Name() RuntimeKind { return RuntimeAppleContainer }

type appleSystemStatus struct {
	Status string `json:"status"`
	Client struct {
		Version string `json:"version"`
	} `json:"client"`
	Server struct {
		Version string `json:"version"`
	} `json:"server"`
}

// Probe inspects `container system status --format json` without starting services.
func (d *AppleContainerDriver) Probe(ctx context.Context) (RuntimeHealth, error) {
	start := time.Now()
	resp, err := d.runner.Run(ctx, CmdRequest{
		Name: "container",
		Args: []string{"system", "status", "--format", "json"},
	})
	health := RuntimeHealth{
		Driver:           RuntimeAppleContainer,
		RosettaAvailable: d.probe.RosettaInstalled(),
		ProbeDurationMs:  time.Since(start).Milliseconds(),
		StartHint:        StartHintFor(RuntimeAppleContainer),
	}
	if ctx.Err() != nil {
		return health, ctx.Err()
	}
	if err != nil || resp.ExitCode != 0 {
		health.Running = false
		return health, nil
	}

	var parsed appleSystemStatus
	if jerr := json.Unmarshal([]byte(resp.Stdout), &parsed); jerr != nil {
		lower := strings.ToLower(resp.Stdout)
		health.Running = strings.Contains(lower, "running") && !strings.Contains(lower, "not running")
		return health, nil
	}
	health.Running = strings.EqualFold(parsed.Status, "running")
	if parsed.Server.Version != "" {
		health.Version = parsed.Server.Version
	} else {
		health.Version = parsed.Client.Version
	}
	return health, nil
}

// EnsureNetwork creates or reuses an apple/container vmnet network with the requested CIDR/internal policy.
func (d *AppleContainerDriver) EnsureNetwork(ctx context.Context, cfg NetworkConfig) (string, error) {
	if err := ValidateSubnetCIDR(cfg.SubnetCIDR); err != nil {
		return "", err
	}
	if strings.TrimSpace(cfg.SubnetCIDR) == "" && !cfg.InternalOnly {
		return "", nil
	}

	netName := networkNameForConfig(cfg)
	inspectResp, err := d.runner.Run(ctx, CmdRequest{
		Name: "container",
		Args: []string{"network", "inspect", netName},
	})
	if err == nil && inspectResp.ExitCode == 0 {
		return netName, nil
	}

	args := []string{"network", "create"}
	if cidr := strings.TrimSpace(cfg.SubnetCIDR); cidr != "" {
		args = append(args, "--subnet", cidr)
	}
	if cfg.InternalOnly {
		args = append(args, "--internal")
	}
	args = append(args, netName)

	createResp, err := d.runner.Run(ctx, CmdRequest{
		Name: "container",
		Args: args,
	})
	if err != nil || createResp.ExitCode != 0 {
		// Handle concurrent creation by another local semel run.
		if reInspect, reErr := d.runner.Run(ctx, CmdRequest{
			Name: "container",
			Args: []string{"network", "inspect", netName},
		}); reErr == nil && reInspect.ExitCode == 0 {
			return netName, nil
		}
		msg := strings.TrimSpace(createResp.Stderr)
		if msg == "" && err != nil {
			msg = err.Error()
		}
		if looksLikeAppleDaemonStopped(msg) {
			return "", daemonStoppedError(RuntimeAppleContainer)
		}
		return "", clierr.New(
			clierr.CodeSandboxExecFailed,
			fmt.Sprintf("failed to create apple/container network %q: %s", netName, msg),
			"Verify `container system status` is running and SEMEL_CONTAINER_SUBNET is valid.",
		)
	}
	return netName, nil
}

// RunSnapshot creates an ephemeral Linux EXT4 volume inside apple/container, streams
// snap.TarStream directly into that EXT4 volume without host working-tree bind mounts,
// runs the pinned container with strict timeout handling, and deletes container + volume.
func (d *AppleContainerDriver) RunSnapshot(ctx context.Context, snap *SnapshotStream, spec ExecSpec) (*ExecResult, error) {
	if err := validateExecSpec(snap, &spec, d.probe); err != nil {
		if snap != nil && snap.TarStream != nil {
			_ = snap.TarStream.Close()
		}
		return nil, err
	}

	useRosetta := d.probe.GOOS() == "darwin" && d.probe.GOARCH() == "arm64" && spec.Platform == "linux/amd64"

	netID, err := d.EnsureNetwork(ctx, spec.Network)
	if err != nil {
		_ = snap.TarStream.Close()
		return nil, err
	}

	suffix := randomRunSuffix()
	volName := "semel-ws-" + suffix
	loaderName := "semel-load-" + suffix
	containerName := "semel-run-" + suffix

	// 1. Create an ephemeral Linux-local EXT4 volume (sparse 16 GiB ceiling accommodates custom snapshot size limits).
	volResp, err := d.runner.Run(ctx, CmdRequest{
		Name: "container",
		Args: []string{"volume", "create", "-s", "16G", volName},
	})
	if err != nil || volResp.ExitCode != 0 {
		_ = snap.TarStream.Close()
		msg := strings.TrimSpace(volResp.Stderr)
		if msg == "" && err != nil {
			msg = err.Error()
		}
		if looksLikeAppleDaemonStopped(msg) {
			return nil, daemonStoppedError(RuntimeAppleContainer)
		}
		return nil, clierr.New(
			clierr.CodeSandboxExecFailed,
			fmt.Sprintf("failed to create ephemeral EXT4 volume %q: %s", volName, msg),
			StartHintFor(RuntimeAppleContainer),
		)
	}

	loaderCreated := false
	containerCreated := false
	defer func() {
		cleanCtx, cancel := cleanupContext()
		defer cancel()
		if containerCreated {
			_, _ = d.runner.Run(cleanCtx, CmdRequest{
				Name: "container",
				Args: []string{"delete", "-f", containerName},
			})
		}
		if loaderCreated {
			_, _ = d.runner.Run(cleanCtx, CmdRequest{
				Name: "container",
				Args: []string{"delete", "-f", loaderName},
			})
		}
		_, _ = d.runner.Run(cleanCtx, CmdRequest{
			Name: "container",
			Args: []string{"volume", "delete", volName},
		})
	}()

	// Share a single wall-clock timeout across snapshot materialization and container execution.
	execCtx, execCancel := context.WithTimeout(ctx, spec.Timeout)
	defer execCancel()

	// 2. Unpack snap.TarStream directly into the Linux EXT4 volume via stdin (zero host bind mounts).
	loadArgs := []string{
		"run",
		"--name", loaderName,
		"-i",
		"--user", "0",
		"--platform", spec.Platform,
	}
	if useRosetta {
		loadArgs = append(loadArgs, "--rosetta")
	}
	loadArgs = append(loadArgs,
		"--volume", fmt.Sprintf("%s:%s", volName, spec.Workdir),
		"--entrypoint", "/bin/sh",
		spec.ImageDigest,
		"-c", `mkdir -p "$1" && tar -xf - -C "$1"`,
		"--", spec.Workdir,
	)

	loaderCreated = true
	loadResp, loadErr := d.runner.Run(execCtx, CmdRequest{
		Name:  "container",
		Args:  loadArgs,
		Stdin: snap.TarStream,
	})
	loadTimedOut := errors.Is(loadErr, context.DeadlineExceeded) || errors.Is(execCtx.Err(), context.DeadlineExceeded)
	_ = snap.TarStream.Close()

	if loadTimedOut {
		killCtx, killCancel := cleanupContext()
		_, _ = d.runner.Run(killCtx, CmdRequest{
			Name: "container",
			Args: []string{"kill", loaderName},
		})
		killCancel()
	}

	// Remove the loader container before launching the target container on the same volume.
	cleanLoaderCtx, cleanLoaderCancel := cleanupContext()
	_, _ = d.runner.Run(cleanLoaderCtx, CmdRequest{
		Name: "container",
		Args: []string{"delete", "-f", loaderName},
	})
	cleanLoaderCancel()
	loaderCreated = false

	if loadTimedOut {
		return nil, clierr.New(
			clierr.CodeSandboxExecTimeout,
			fmt.Sprintf("snapshot materialization exceeded wall-clock timeout (%s)", spec.Timeout),
			"Reduce repository snapshot size or increase SEMEL_RUN_TIMEOUT.",
		)
	}

	// Check finalized snapshot digest; prefer authoritative snapshot errors (such as size ceiling)
	// over loader exit codes, while not letting pipe-close errors mask loader or daemon failures.
	digest, snapErr := snap.Result()
	if snapErr != nil && !errors.Is(snapErr, io.ErrClosedPipe) {
		return nil, snapErr
	}
	if loadErr != nil || loadResp.ExitCode != 0 {
		msg := strings.TrimSpace(loadResp.Stderr)
		if msg == "" && loadErr != nil {
			msg = loadErr.Error()
		}
		if looksLikeAppleDaemonStopped(msg) {
			return nil, daemonStoppedError(RuntimeAppleContainer)
		}
		return nil, clierr.New(
			clierr.CodeSandboxExecFailed,
			fmt.Sprintf("failed to materialize workspace snapshot into EXT4 volume %q: %s", volName, msg),
			"Verify the container image is available and includes standard tar/sh utilities, and retry.",
		)
	}
	if snapErr != nil {
		return nil, snapErr
	}

	// 3. Execute the pinned container against the immutable Linux EXT4 snapshot volume.
	runArgs := []string{
		"run",
		"--name", containerName,
		"--platform", spec.Platform,
		"--workdir", spec.Workdir,
		"--volume", fmt.Sprintf("%s:%s", volName, spec.Workdir),
	}
	if useRosetta {
		runArgs = append(runArgs, "--rosetta")
	}
	if netID != "" {
		runArgs = append(runArgs, "--network", netID)
	}
	for _, dns := range spec.Network.DNSServers {
		if trimmed := strings.TrimSpace(dns); trimmed != "" {
			runArgs = append(runArgs, "--dns", trimmed)
		}
	}
	for _, m := range spec.ExtraMounts {
		mountArg := fmt.Sprintf("type=bind,source=%s,target=%s", m.Source, m.Target)
		if m.ReadOnly {
			mountArg += ",readonly"
		}
		runArgs = append(runArgs, "--mount", mountArg)
	}
	runArgs = append(runArgs, sortedEnvArgs(spec.Env)...)
	runArgs = append(runArgs, spec.ImageDigest)
	runArgs = append(runArgs, spec.Command...)

	startedAt := time.Now().UTC()

	containerCreated = true
	runResp, runErr := d.runner.Run(execCtx, CmdRequest{
		Name:   "container",
		Args:   runArgs,
		Stdout: spec.Stdout,
		Stderr: spec.Stderr,
	})
	finishedAt := time.Now().UTC()

	if errors.Is(runErr, context.DeadlineExceeded) || errors.Is(execCtx.Err(), context.DeadlineExceeded) {
		killCtx, killCancel := cleanupContext()
		_, _ = d.runner.Run(killCtx, CmdRequest{
			Name: "container",
			Args: []string{"kill", containerName},
		})
		killCancel()
		return nil, clierr.New(
			clierr.CodeSandboxExecTimeout,
			fmt.Sprintf("container execution exceeded wall-clock timeout (%s)", spec.Timeout),
			"Optimize the test command or increase SEMEL_RUN_TIMEOUT.",
		)
	}
	if runErr != nil {
		return nil, clierr.New(
			clierr.CodeSandboxExecFailed,
			fmt.Sprintf("apple/container execution failed: %v", runErr),
			StartHintFor(RuntimeAppleContainer),
		).WithCause(runErr)
	}

	return &ExecResult{
		ExitCode:            runResp.ExitCode,
		TreeSHA:             digest.TreeSHA,
		HashAlgorithm:       digest.HashAlgorithm,
		SnapshotBytes:       digest.TotalBytes,
		SnapshotFiles:       digest.FileCount,
		StartedAt:           startedAt,
		FinishedAt:          finishedAt,
		SnapshotDurationMs:  digest.CaptureDurationMs,
		ContainerDurationMs: finishedAt.Sub(startedAt).Milliseconds(),
		PlatformExecuted:    spec.Platform,
		RuntimeDriver:       RuntimeAppleContainer,
	}, nil
}

func looksLikeAppleDaemonStopped(stderr string) bool {
	lower := strings.ToLower(stderr)
	for _, ind := range []string{
		"apiserver",
		"not running",
		"unregistered",
		"connection interrupted",
		"connection invalid",
		"container system start",
	} {
		if strings.Contains(lower, ind) {
			return true
		}
	}
	return false
}
