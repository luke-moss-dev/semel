package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/luke-moss-dev/semel/internal/clierr"
)

// OCIDriver implements ContainerRuntime for Colima (`docker --context colima`),
// native Linux Docker (`docker`), and native Linux Podman (`podman`).
type OCIDriver struct {
	kind   RuntimeKind
	runner CmdRunner
	probe  SystemProbe
}

// NewOCIDriver constructs an OCI container runtime driver for colima, linux-docker, or linux-podman.
func NewOCIDriver(kind RuntimeKind, runner CmdRunner, probe SystemProbe) *OCIDriver {
	if runner == nil {
		runner = ExecCmdRunner{}
	}
	if probe == nil {
		probe = NewHostProbe()
	}
	return &OCIDriver{
		kind:   kind,
		runner: runner,
		probe:  probe,
	}
}

func (d *OCIDriver) Name() RuntimeKind { return d.kind }

func (d *OCIDriver) baseCommand() (string, []string) {
	switch d.kind {
	case RuntimeColima:
		return "docker", []string{"--context", "colima"}
	case RuntimeLinuxPodman:
		return "podman", nil
	default:
		return "docker", nil
	}
}

func (d *OCIDriver) runCLI(ctx context.Context, extraArgs []string, stdin io.Reader, stdout, stderr io.Writer) (CmdResponse, error) {
	bin, prefix := d.baseCommand()
	args := make([]string, 0, len(prefix)+len(extraArgs))
	args = append(args, prefix...)
	args = append(args, extraArgs...)
	return d.runner.Run(ctx, CmdRequest{
		Name:   bin,
		Args:   args,
		Stdin:  stdin,
		Stdout: stdout,
		Stderr: stderr,
	})
}

// Probe checks whether the OCI daemon is running without ever auto-starting it.
func (d *OCIDriver) Probe(ctx context.Context) (RuntimeHealth, error) {
	start := time.Now()
	format := "{{.ServerVersion}}"
	if d.kind == RuntimeLinuxPodman {
		format = "{{.Version.Version}}"
	}

	resp, err := d.runCLI(ctx, []string{"info", "--format", format}, nil, nil, nil)
	health := RuntimeHealth{
		Driver:           d.kind,
		RosettaAvailable: d.probe.RosettaInstalled(),
		ProbeDurationMs:  time.Since(start).Milliseconds(),
		StartHint:        StartHintFor(d.kind),
	}
	if ctx.Err() != nil {
		return health, ctx.Err()
	}
	if err != nil || resp.ExitCode != 0 {
		health.Running = false
		return health, nil
	}
	health.Running = true
	health.Version = strings.TrimSpace(resp.Stdout)
	return health, nil
}

// EnsureNetwork creates or reuses a dedicated OCI network when a CIDR subnet or
// internal-only isolation is requested.
func (d *OCIDriver) EnsureNetwork(ctx context.Context, cfg NetworkConfig) (string, error) {
	if err := ValidateSubnetCIDR(cfg.SubnetCIDR); err != nil {
		return "", err
	}
	if strings.TrimSpace(cfg.SubnetCIDR) == "" && !cfg.InternalOnly {
		return "", nil
	}

	netName := networkNameForConfig(cfg)
	inspectResp, err := d.runCLI(ctx, []string{"network", "inspect", netName}, nil, nil, nil)
	if err == nil && inspectResp.ExitCode == 0 {
		return netName, nil
	}

	createArgs := []string{"network", "create"}
	if cidr := strings.TrimSpace(cfg.SubnetCIDR); cidr != "" {
		createArgs = append(createArgs, "--subnet", cidr)
	}
	if cfg.InternalOnly {
		createArgs = append(createArgs, "--internal")
	}
	createArgs = append(createArgs, netName)

	createResp, err := d.runCLI(ctx, createArgs, nil, nil, nil)
	if err != nil || createResp.ExitCode != 0 {
		// Handle concurrent creation by another local semel run.
		if reInspect, reErr := d.runCLI(ctx, []string{"network", "inspect", netName}, nil, nil, nil); reErr == nil && reInspect.ExitCode == 0 {
			return netName, nil
		}
		msg := strings.TrimSpace(createResp.Stderr)
		if msg == "" && err != nil {
			msg = err.Error()
		}
		if looksLikeDaemonStopped(msg) {
			return "", daemonStoppedError(d.kind)
		}
		return "", clierr.New(
			clierr.CodeSandboxExecFailed,
			fmt.Sprintf("failed to create container network %q: %s", netName, msg),
			"Verify SEMEL_CONTAINER_SUBNET does not overlap an existing network and retry.",
		)
	}
	return netName, nil
}

// RunSnapshot creates an ephemeral container-local Linux volume, streams snap.TarStream
// into /workspace via `<bin> cp - <container>:<workdir>`, executes the pinned container
// with strict timeout enforcement, and removes the container and volume on exit.
func (d *OCIDriver) RunSnapshot(ctx context.Context, snap *SnapshotStream, spec ExecSpec) (*ExecResult, error) {
	if err := validateExecSpec(snap, &spec, d.probe); err != nil {
		if snap != nil && snap.TarStream != nil {
			_ = snap.TarStream.Close()
		}
		return nil, err
	}

	suffix := randomRunSuffix()
	volName := "semel-ws-" + suffix
	containerName := "semel-run-" + suffix

	netID, err := d.EnsureNetwork(ctx, spec.Network)
	if err != nil {
		_ = snap.TarStream.Close()
		return nil, err
	}

	// 1. Create ephemeral container-local Linux volume (never host VirtioFS bind mount).
	volResp, err := d.runCLI(ctx, []string{"volume", "create", volName}, nil, nil, nil)
	if err != nil || volResp.ExitCode != 0 {
		_ = snap.TarStream.Close()
		msg := strings.TrimSpace(volResp.Stderr)
		if msg == "" && err != nil {
			msg = err.Error()
		}
		if looksLikeDaemonStopped(msg) {
			return nil, daemonStoppedError(d.kind)
		}
		return nil, clierr.New(
			clierr.CodeSandboxExecFailed,
			fmt.Sprintf("failed to create ephemeral workspace volume %q: %s", volName, msg),
			"Verify the container runtime daemon is healthy and has free disk space.",
		)
	}

	containerCreated := false
	defer func() {
		cleanCtx, cancel := cleanupContext()
		defer cancel()
		if containerCreated {
			_, _ = d.runCLI(cleanCtx, []string{"rm", "-f", containerName}, nil, nil, nil)
		}
		_, _ = d.runCLI(cleanCtx, []string{"volume", "rm", "-f", volName}, nil, nil, nil)
	}()

	execCtx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()

	// 2. Create container with the ephemeral volume mounted at spec.Workdir.
	createArgs := []string{
		"create",
		"--name", containerName,
		"--platform", spec.Platform,
		"--workdir", spec.Workdir,
		"--mount", fmt.Sprintf("type=volume,source=%s,target=%s", volName, spec.Workdir),
	}
	if netID != "" {
		createArgs = append(createArgs, "--network", netID)
	}
	for _, dns := range spec.Network.DNSServers {
		if trimmed := strings.TrimSpace(dns); trimmed != "" {
			createArgs = append(createArgs, "--dns", trimmed)
		}
	}
	for _, m := range spec.ExtraMounts {
		mountArg := fmt.Sprintf("type=bind,source=%s,target=%s", m.Source, m.Target)
		if m.ReadOnly {
			mountArg += ",readonly"
		}
		createArgs = append(createArgs, "--mount", mountArg)
	}
	createArgs = append(createArgs, sortedEnvArgs(spec.Env)...)
	createArgs = append(createArgs, spec.ImageDigest)
	createArgs = append(createArgs, spec.Command...)

	createResp, err := d.runCLI(execCtx, createArgs, nil, nil, nil)
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(execCtx.Err(), context.DeadlineExceeded) {
		_ = snap.TarStream.Close()
		return nil, clierr.New(
			clierr.CodeSandboxExecTimeout,
			fmt.Sprintf("container creation exceeded wall-clock timeout (%s)", spec.Timeout),
			"Pre-pull the pinned image or increase SEMEL_RUN_TIMEOUT.",
		)
	}
	if err != nil || createResp.ExitCode != 0 {
		_ = snap.TarStream.Close()
		msg := strings.TrimSpace(createResp.Stderr)
		if msg == "" && err != nil {
			msg = err.Error()
		}
		if looksLikeDaemonStopped(msg) {
			return nil, daemonStoppedError(d.kind)
		}
		return nil, clierr.New(
			clierr.CodeSandboxExecFailed,
			fmt.Sprintf("failed to create container for %s: %s", spec.ImageDigest, msg),
			"Verify the pinned image digest is pullable for platform "+spec.Platform+" and the runtime is running.",
		)
	}
	containerCreated = true

	// 3. Stream uncompressed deterministic POSIX tar directly into container-local /workspace.
	cpResp, cpErr := d.runCLI(execCtx, []string{"cp", "-", containerName + ":" + spec.Workdir}, snap.TarStream, nil, nil)
	cpTimedOut := errors.Is(cpErr, context.DeadlineExceeded) || errors.Is(execCtx.Err(), context.DeadlineExceeded)
	_ = snap.TarStream.Close()

	if cpTimedOut {
		return nil, clierr.New(
			clierr.CodeSandboxExecTimeout,
			fmt.Sprintf("workspace snapshot copy exceeded wall-clock timeout (%s)", spec.Timeout),
			"Reduce repository snapshot size or increase SEMEL_RUN_TIMEOUT.",
		)
	}

	// Prefer authoritative snapshot errors (such as size limit exceeded) over cp exit codes,
	// while avoiding io.ErrClosedPipe masking genuine cp or daemon-stopped errors.
	digest, snapErr := snap.Result()
	if snapErr != nil && !errors.Is(snapErr, io.ErrClosedPipe) {
		return nil, snapErr
	}
	if cpErr != nil || cpResp.ExitCode != 0 {
		msg := strings.TrimSpace(cpResp.Stderr)
		if msg == "" && cpErr != nil {
			msg = cpErr.Error()
		}
		if looksLikeDaemonStopped(msg) {
			return nil, daemonStoppedError(d.kind)
		}
		return nil, clierr.New(
			clierr.CodeSandboxExecFailed,
			fmt.Sprintf("failed to load workspace snapshot into container %s: %s", containerName, msg),
			"Verify container runtime storage health and retry.",
		)
	}
	if snapErr != nil {
		return nil, snapErr
	}

	// 4. Start and attach to the container under the shared execution wall-clock timeout.
	startedAt := time.Now().UTC()
	startResp, startErr := d.runCLI(execCtx, []string{"start", "--attach", containerName}, nil, spec.Stdout, spec.Stderr)
	finishedAt := time.Now().UTC()

	if errors.Is(startErr, context.DeadlineExceeded) || errors.Is(execCtx.Err(), context.DeadlineExceeded) {
		killCtx, killCancel := cleanupContext()
		_, _ = d.runCLI(killCtx, []string{"kill", containerName}, nil, nil, nil)
		killCancel()
		return nil, clierr.New(
			clierr.CodeSandboxExecTimeout,
			fmt.Sprintf("container execution exceeded wall-clock timeout (%s)", spec.Timeout),
			"Optimize the test command or increase SEMEL_RUN_TIMEOUT.",
		)
	}
	if startErr != nil {
		return nil, clierr.New(
			clierr.CodeSandboxExecFailed,
			fmt.Sprintf("container execution failed: %v", startErr),
			"Inspect the runtime status and retry.",
		).WithCause(startErr)
	}

	return &ExecResult{
		ExitCode:            startResp.ExitCode,
		TreeSHA:             digest.TreeSHA,
		HashAlgorithm:       digest.HashAlgorithm,
		SnapshotBytes:       digest.TotalBytes,
		SnapshotFiles:       digest.FileCount,
		StartedAt:           startedAt,
		FinishedAt:          finishedAt,
		SnapshotDurationMs:  digest.CaptureDurationMs,
		ContainerDurationMs: finishedAt.Sub(startedAt).Milliseconds(),
		PlatformExecuted:    spec.Platform,
		RuntimeDriver:       d.kind,
	}, nil
}

func looksLikeDaemonStopped(stderr string) bool {
	lower := strings.ToLower(stderr)
	indicators := []string{
		"cannot connect to the docker daemon",
		"is the docker daemon running",
		"cannot connect to podman",
		"unable to connect to podman",
		"connection refused",
		"connect: no such file or directory",
		"dial unix",
		"daemon is not running",
	}
	for _, ind := range indicators {
		if strings.Contains(lower, ind) {
			return true
		}
	}
	return false
}
