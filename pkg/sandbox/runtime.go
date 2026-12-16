package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/luke-moss-dev/semel/internal/clierr"
)

// CmdRequest describes a single runtime CLI subprocess invocation.
type CmdRequest struct {
	Name   string
	Args   []string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Env    []string
	Dir    string
}

// CmdResponse carries exit status and captured outputs when stream writers were omitted.
type CmdResponse struct {
	ExitCode int
	Stdout   string
	Stderr   string
}

// CmdRunner abstracts subprocess execution for container runtime drivers.
type CmdRunner interface {
	Run(ctx context.Context, req CmdRequest) (CmdResponse, error)
}

// ExecCmdRunner executes commands using os/exec.
type ExecCmdRunner struct{}

// Run executes req via os/exec.CommandContext. Non-zero process exits are reported in
// CmdResponse.ExitCode with a nil error unless ctx expired, the process was terminated
// by a signal (ExitCode < 0), or the binary failed to launch.
func (ExecCmdRunner) Run(ctx context.Context, req CmdRequest) (CmdResponse, error) {
	cmd := exec.CommandContext(ctx, req.Name, req.Args...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Stdin = req.Stdin
	cmd.Dir = req.Dir
	if len(req.Env) > 0 {
		cmd.Env = req.Env
	}

	var outBuf, errBuf bytes.Buffer
	if req.Stdout != nil {
		cmd.Stdout = req.Stdout
	} else {
		cmd.Stdout = &outBuf
	}
	if req.Stderr != nil {
		cmd.Stderr = req.Stderr
	} else {
		cmd.Stderr = &errBuf
	}

	err := cmd.Run()
	resp := CmdResponse{
		Stdout: strings.TrimSpace(outBuf.String()),
		Stderr: strings.TrimSpace(errBuf.String()),
	}

	if err == nil {
		return resp, nil
	}
	if ctx.Err() != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			resp.ExitCode = exitErr.ExitCode()
		}
		return resp, ctx.Err()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if exitErr.ExitCode() < 0 {
			resp.ExitCode = exitErr.ExitCode()
			return resp, err
		}
		resp.ExitCode = exitErr.ExitCode()
		return resp, nil
	}
	return resp, err
}

// NewRuntime instantiates the ContainerRuntime implementation for kind.
func NewRuntime(kind RuntimeKind, runner CmdRunner, probe SystemProbe) (ContainerRuntime, error) {
	if runner == nil {
		runner = ExecCmdRunner{}
	}
	if probe == nil {
		probe = NewHostProbe()
	}
	switch kind {
	case RuntimeAppleContainer:
		return NewAppleContainerDriver(runner, probe), nil
	case RuntimeColima, RuntimeLinuxDocker, RuntimeLinuxPodman:
		return NewOCIDriver(kind, runner, probe), nil
	default:
		return nil, clierr.New(
			clierr.CodeRuntimeUnavailable,
			fmt.Sprintf("unknown container runtime driver %q", kind),
			"Set SEMEL_RUNTIME to apple-container, colima, linux-docker, or linux-podman.",
		)
	}
}

func validateExecSpec(snap *SnapshotStream, spec *ExecSpec, probe SystemProbe) error {
	if err := ValidateImageDigest(spec.ImageDigest); err != nil {
		return err
	}
	if err := ValidateMounts(spec.ExtraMounts); err != nil {
		return err
	}
	if err := ValidateSubnetCIDR(spec.Network.SubnetCIDR); err != nil {
		return err
	}
	if snap == nil || snap.TarStream == nil {
		return clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			"workspace snapshot stream is required before starting a container",
			"Capture a workspace snapshot before calling RunSnapshot.",
		)
	}
	if len(spec.Command) == 0 {
		return clierr.New(
			clierr.CodeSandboxInvalidSpec,
			"container execution command is empty",
			"Provide the command to execute after `--`.",
		)
	}
	if strings.TrimSpace(spec.Workdir) == "" {
		spec.Workdir = DefaultWorkdir
	}
	if !strings.HasPrefix(spec.Workdir, "/") || strings.ContainsAny(spec.Workdir, ":,\x00\r\n") {
		return clierr.New(
			clierr.CodeSandboxInvalidSpec,
			fmt.Sprintf("invalid container workdir %q", spec.Workdir),
			"Use an absolute non-root workdir without `:` or `,` delimiters (default `/workspace`).",
		)
	}
	cleanWorkdir := path.Clean(spec.Workdir)
	if cleanWorkdir == "/" {
		return clierr.New(
			clierr.CodeSandboxInvalidSpec,
			"container workdir cannot be `/`",
			"Use a dedicated absolute subdirectory such as `/workspace`.",
		)
	}
	spec.Workdir = cleanWorkdir

	for _, m := range spec.ExtraMounts {
		cleanTarget := path.Clean(m.Target)
		if cleanTarget == "/" || cleanTarget == cleanWorkdir || strings.HasPrefix(cleanTarget, cleanWorkdir+"/") {
			return clierr.New(
				clierr.CodeSandboxInvalidSpec,
				fmt.Sprintf("extra mount target %q cannot overlap container root `/` or workdir %q", m.Target, cleanWorkdir),
				"Mount auxiliary files outside the immutable workspace directory (for example, under `/etc/ssl/certs/`).",
			)
		}
	}

	if spec.Timeout <= 0 {
		spec.Timeout = DefaultRunTimeout
	}
	res, err := ResolvePlatform(spec.Platform, probe)
	if err != nil {
		return err
	}
	spec.Platform = res.Platform
	return nil
}

func networkNameForConfig(cfg NetworkConfig) string {
	h := sha256.New()
	fmt.Fprintf(h, "cidr=%s;internal=%t", strings.TrimSpace(cfg.SubnetCIDR), cfg.InternalOnly)
	return "semel-net-" + hex.EncodeToString(h.Sum(nil))[:12]
}

func randomRunSuffix() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func sortedEnvArgs(env map[string]string) []string {
	if len(env) == 0 {
		return nil
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	args := make([]string, 0, len(keys)*2)
	for _, k := range keys {
		args = append(args, "-e", k+"="+env[k])
	}
	return args
}

func daemonStoppedError(kind RuntimeKind) *clierr.Error {
	return clierr.New(
		clierr.CodeRuntimeDaemonStopped,
		fmt.Sprintf("container runtime %q daemon is stopped or unreachable", kind),
		StartHintFor(kind),
	)
}

func cleanupContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 20*time.Second)
}
