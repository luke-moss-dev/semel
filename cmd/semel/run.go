package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/luke-moss-dev/semel/internal/clierr"
	"github.com/luke-moss-dev/semel/internal/cliui"
	"github.com/luke-moss-dev/semel/internal/runlog"
	"github.com/luke-moss-dev/semel/pkg/attest"
	"github.com/luke-moss-dev/semel/pkg/notaryipc"
	"github.com/luke-moss-dev/semel/pkg/sandbox"
	"github.com/spf13/cobra"
)

type runFlags struct {
	image    string
	specHash string
	platform string
	workdir  string
	repo     string
	output   string
	harness  string
	mounts   []string
	envs     []string
}

func newRunCommand(app *appContext) *cobra.Command {
	var rf runFlags

	cmd := &cobra.Command{
		Use:     "run --image <ref@sha256:...> --spec-hash <sha256:...> [flags] -- <command...>",
		Short:   "Execute a command in a pinned Linux container against an immutable workspace snapshot",
		GroupID: "core",
		Example: `  semel run --image ghcr.io/acme/ci@sha256:<64-hex> --spec-hash sha256:<64-hex> -- go test ./...
  SEMEL_RUNTIME=colima semel run --image alpine@sha256:<64-hex> --spec-hash sha256:<64-hex> -- sh -c 'ls -la'`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return executeRun(cmd, args, app, rf)
		},
	}

	cmd.Flags().StringVar(&rf.image, "image", "", "Pinned Linux container image digest (<ref>@sha256:<64-hex>)")
	cmd.Flags().StringVar(&rf.specHash, "spec-hash", "", "Canonical CI specification hash (sha256:<64-hex>)")
	cmd.Flags().StringVar(&rf.platform, "platform", "", "Target Linux platform (linux/arm64 or linux/amd64)")
	cmd.Flags().StringVar(&rf.workdir, "workdir", sandbox.DefaultWorkdir, "Container workspace mount path")
	cmd.Flags().StringVar(&rf.repo, "repo", ".", "Path to local Git repository root")
	cmd.Flags().StringVar(&rf.output, "output", "", "Proof bundle output path (defaults to <repo>/.semel/proofs/<tree_sha>.dsse.json)")
	cmd.Flags().StringVar(&rf.harness, "harness", "cli", "Calling harness identifier")
	cmd.Flags().StringArrayVar(&rf.mounts, "mount", nil, "Extra bind mount (<src>:<dst>[:ro]); host container/notary sockets are forbidden")
	cmd.Flags().StringArrayVarP(&rf.envs, "env", "e", nil, "Environment variable passed into the container (KEY=VALUE)")

	return cmd
}

func executeRun(cmd *cobra.Command, args []string, app *appContext, rf runFlags) error {
	ctx := cmd.Context()
	getenv := app.deps.Getenv

	// 1. Validate policy, digest, spec hash, mounts, env bounds, and platform BEFORE runtime probing.
	if err := sandbox.ValidateImageDigest(rf.image); err != nil {
		return err
	}
	if err := sandbox.ValidateSpecHash(rf.specHash); err != nil {
		return err
	}
	if len(rf.harness) > 64 {
		return clierr.New(
			clierr.CodeSandboxInvalidSpec,
			fmt.Sprintf("harness identifier length %d exceeds 64 characters", len(rf.harness)),
			"Pass a `--harness` identifier of at most 64 characters.",
		)
	}
	if strings.TrimSpace(rf.output) != "" {
		if err := attest.ValidateProofOutputPath(rf.output); err != nil {
			return clierr.New(
				clierr.CodeProofWriteFailed,
				fmt.Sprintf("invalid proof bundle output path %q: %v", rf.output, err),
				"Pass a writable regular file path (not a directory or symbolic link) to `--output`.",
			).WithRequestID(app.requestID).WithCause(err)
		}
	}
	if len(args) == 0 {
		return clierr.New(
			clierr.CodeSandboxInvalidSpec,
			"missing container command after `--`",
			"Pass the command to execute inside the container, for example: `semel run --image ... --spec-hash ... -- sh -c 'echo ok'`.",
		)
	}

	mounts, err := parseMountSpecs(rf.mounts)
	if err != nil {
		return err
	}
	if err := sandbox.ValidateMounts(mounts); err != nil {
		return err
	}

	envMap, err := parseEnvPairs(rf.envs)
	if err != nil {
		return err
	}

	subnet := strings.TrimSpace(getenv("SEMEL_CONTAINER_SUBNET"))
	if err := sandbox.ValidateSubnetCIDR(subnet); err != nil {
		return err
	}

	maxBytes, err := parseEnvInt64(getenv("SEMEL_SNAPSHOT_MAX_BYTES"), sandbox.DefaultSnapshotMaxBytes, "SEMEL_SNAPSHOT_MAX_BYTES")
	if err != nil {
		return err
	}
	maxConcurrent, err := parseEnvInt(getenv("SEMEL_MAX_CONCURRENT_RUNS"), sandbox.DefaultMaxConcurrentRuns, "SEMEL_MAX_CONCURRENT_RUNS")
	if err != nil {
		return err
	}
	runTimeout, err := parseEnvDuration(getenv("SEMEL_RUN_TIMEOUT"), sandbox.DefaultRunTimeout, "SEMEL_RUN_TIMEOUT")
	if err != nil {
		return err
	}

	platformRes, err := sandbox.ResolvePlatform(rf.platform, app.deps.Probe)
	if err != nil {
		return err
	}

	// 2. Select container runtime and probe daemon health (never auto-start stopped VMs/daemons).
	sel, err := sandbox.SelectRuntime(ctx, getenv("SEMEL_RUNTIME"), app.deps.Probe)
	if err != nil {
		return err
	}

	rt, err := app.deps.NewRuntime(sel.Driver)
	if err != nil {
		return err
	}

	health, err := rt.Probe(ctx)
	if err != nil {
		return err
	}
	if !health.Running {
		return clierr.New(
			clierr.CodeRuntimeDaemonStopped,
			fmt.Sprintf("container runtime %q daemon is stopped", sel.Driver),
			health.StartHint,
		)
	}

	// 2b. On macOS and Linux with a configured notary client, verify hardware notary
	// readiness (or unlock a delegated session on macOS / auto-provision TPM on Linux)
	// before taking the concurrency slot, snapshotting, or starting the container.
	goos := app.deps.Probe.GOOS()
	useNotary := app.deps.Notary != nil && (goos == "darwin" || goos == "linux")
	notaryCtx := notaryipc.WithRequestID(ctx, app.requestID)
	preRunSessionActive := false
	notaryDeviceID := ""
	if useNotary {
		st, err := app.deps.Notary.GetStatus(notaryCtx)
		if err != nil {
			mapped := mapNotaryError(err, app.requestID, goos, false)
			logRunFailure(app, string(sel.Driver), platformRes.Platform, health.ProbeDurationMs, mapped)
			return mapped
		}
		notaryDeviceID = st.DeviceID
		switch st.SessionState {
		case notaryipc.SessionStateActive, notaryipc.SessionStateHardwareReady:
			preRunSessionActive = true
		case notaryipc.SessionStateLocked, notaryipc.SessionStateUnprovisioned, notaryipc.SessionStateExpired:
			unlockCtx, cancel := context.WithTimeout(notaryCtx, app.deps.UnlockTimeout)
			unlockRes, uerr := app.deps.Notary.UnlockSession(unlockCtx, notaryipc.UnlockSessionParams{
				TTLSeconds: notaryipc.DefaultSessionTTLSeconds,
			})
			cancel()
			if uerr != nil {
				mapped := mapNotaryError(uerr, app.requestID, goos, goos == "darwin")
				logRunFailure(app, string(sel.Driver), platformRes.Platform, health.ProbeDurationMs, mapped)
				return mapped
			}
			notaryDeviceID = unlockRes.DeviceID
			logOnboardingEvent(app, runlog.OnboardingRecord{
				RequestID:        app.requestID,
				Action:           "unlock",
				DeviceID:         unlockRes.DeviceID,
				HardwareBackend:  hardwareBackendForUnlock(unlockRes.AuthMethod, goos),
				AuthMethod:       unlockRes.AuthMethod,
				UnlockDurationMs: unlockRes.UnlockDurationMs,
			})
		case notaryipc.SessionStateTPMCleared:
			err := clierr.New(
				clierr.CodeNotaryTPMCleared,
				"stored TPM 2.0 key handle was invalidated by Clear-TPM; prior device identity is dead",
				defaultRemediationForNotaryCode(clierr.CodeNotaryTPMCleared, goos),
			).WithRequestID(app.requestID)
			logRunFailure(app, string(sel.Driver), platformRes.Platform, health.ProbeDurationMs, err)
			return err
		case notaryipc.SessionStateTPMLockout:
			err := clierr.New(
				clierr.CodeNotaryAuthLockout,
				"Linux TPM 2.0 is in dictionary-attack lockout mode (TPM_RC_LOCKOUT)",
				defaultRemediationForNotaryCode(clierr.CodeNotaryAuthLockout, goos),
			).WithRequestID(app.requestID)
			logRunFailure(app, string(sel.Driver), platformRes.Platform, health.ProbeDurationMs, err)
			return err
		default:
			err := clierr.New(
				clierr.CodeNotaryUnreachable,
				fmt.Sprintf("hardware notary is in non-ready state %q", st.SessionState),
				defaultRemediationForNotaryCode(clierr.CodeNotaryUnreachable, goos),
			).WithRequestID(app.requestID)
			logRunFailure(app, string(sel.Driver), platformRes.Platform, health.ProbeDurationMs, err)
			return err
		}
	}

	// 3. Acquire non-blocking flock(2) concurrency slot across active local runs.
	slot, err := sandbox.AcquireSlot(app.deps.LockDir, maxConcurrent)
	if err != nil {
		return err
	}
	defer func() { _ = slot.Release() }()

	repoRoot := rf.repo
	if repoRoot == "" || repoRoot == "." {
		if wd, wdErr := os.Getwd(); wdErr == nil {
			repoRoot = wd
		}
	}

	// 4. Capture immutable workspace snapshot before emitting notices or starting the container,
	// so any pre-run policy/daemon/concurrency/snapshot error emits only a clean JSON envelope on stderr.
	snap, err := app.deps.Snapshotter.Capture(ctx, repoRoot, sandbox.SnapshotOptions{
		MaxBytes: maxBytes,
	})
	if err != nil {
		logRunFailure(app, string(sel.Driver), platformRes.Platform, health.ProbeDurationMs, err)
		return err
	}

	if sel.FallbackNotice != "" && app.ui.IsTTYStderr {
		app.ui.RenderNotice("runtime fallback", sel.FallbackNotice)
	}
	app.ui.RenderRunHeader(cliui.RunHeader{
		RequestID:   app.requestID,
		ImageDigest: rf.image,
		Runtime:     string(sel.Driver),
		Platform:    platformRes.Platform,
		Workdir:     rf.workdir,
		RepoRoot:    repoRoot,
	})
	app.ui.RenderPhase("probe", fmt.Sprintf("%s ready (%dms)", sel.Driver, health.ProbeDurationMs))
	app.ui.RenderPhase("snapshot", "streaming immutable workspace snapshot")
	app.ui.RenderPhase("execute", strings.Join(args, " "))
	app.ui.RenderSectionBreak()

	containerStdout := io.Writer(app.deps.Stdout)
	containerStderr := io.Writer(app.deps.Stderr)
	if app.flags.jsonMode {
		// Preserve valid JSON on stdout by routing raw container output to stderr.
		containerStdout = app.deps.Stderr
	}

	res, err := rt.RunSnapshot(ctx, snap, sandbox.ExecSpec{
		ImageDigest: rf.image,
		Platform:    platformRes.Platform,
		Command:     args,
		Workdir:     rf.workdir,
		Env:         envMap,
		Timeout:     runTimeout,
		Network: sandbox.NetworkConfig{
			SubnetCIDR: subnet,
		},
		ExtraMounts: mounts,
		Stdout:      containerStdout,
		Stderr:      containerStderr,
	})
	// Release the container concurrency slot immediately once the container terminates so
	// subsequent runs are not starved during a 60-second mid-run re-auth wait or proof signing.
	_ = slot.Release()
	if err != nil {
		logRunFailure(app, string(sel.Driver), platformRes.Platform, health.ProbeDurationMs, err)
		return err
	}
	if sel.FallbackNotice != "" && !app.ui.IsTTYStderr {
		app.ui.RenderNotice("runtime fallback", sel.FallbackNotice)
	}

	// 5. Emit Rosetta AVX2 diagnostic hint if an amd64 container hit SIGILL (exit 132).
	avx2Hint := sandbox.RosettaAVX2Hint(platformRes, res.ExitCode)
	if avx2Hint != "" {
		app.ui.RenderNotice("rosetta diagnostic", avx2Hint)
	}

	platformExec := res.PlatformExecuted
	if platformExec == "" {
		platformExec = platformRes.Platform
	}
	driverExec := res.RuntimeDriver
	if driverExec == "" {
		driverExec = sel.Driver
	}

	// 5b. On macOS and Linux passing runs (exit 0), seal the execution statement through
	// the hardware notary, validate the returned DSSE envelope, and persist it atomically.
	// On macOS, pause up to 60s for mid-run session expiry re-auth.
	var signMs int64
	var sessionReused bool
	var proofPath string
	if useNotary && res.ExitCode == 0 {
		startedAt := res.StartedAt
		finishedAt := res.FinishedAt
		if startedAt.IsZero() {
			startedAt = app.deps.Clock().UTC()
		}
		if finishedAt.IsZero() {
			finishedAt = app.deps.Clock().UTC()
		}
		if finishedAt.Before(startedAt) {
			finishedAt = startedAt
		}
		harness := rf.harness
		if harness == "" {
			harness = "cli"
		}
		signParams := notaryipc.SignProofBundleParams{
			StatementInput: notaryipc.StatementInput{
				TreeSHA:             res.TreeSHA,
				TreeHashAlgorithm:   res.HashAlgorithm,
				CISpecHash:          rf.specHash,
				ContainerDigest:     rf.image,
				ContainerPlatform:   platformExec,
				SecretTier:          "Tier-1A",
				AgentHarnessID:      harness,
				RuntimeDriver:       string(driverExec),
				ExecutionStartedAt:  startedAt.UTC().Format(time.RFC3339),
				ExecutionFinishedAt: finishedAt.UTC().Format(time.RFC3339),
				ExitCode:            0,
			},
		}

		signRes, serr := app.deps.Notary.SignProofBundle(notaryCtx, signParams)
		if serr != nil {
			var rpcErr *notaryipc.RPCError
			if goos == "darwin" && errors.As(serr, &rpcErr) && rpcErr.Code == notaryipc.CodeSessionLocked {
				preRunSessionActive = false
				if app.ui.IsTTYStderr {
					app.ui.RenderNotice(
						"hardware session expired",
						"Hardware session expired during container execution; pausing up to 60s for re-authentication before signing.",
					)
				}
				reauthCtx, cancel := context.WithTimeout(notaryCtx, app.deps.UnlockTimeout)
				unlockRes, uerr := app.deps.Notary.UnlockSession(reauthCtx, notaryipc.UnlockSessionParams{
					TTLSeconds: notaryipc.DefaultSessionTTLSeconds,
				})
				cancel()
				if uerr != nil {
					mapped := mapNotaryError(uerr, app.requestID, goos, true)
					logRunFailure(app, string(driverExec), platformExec, health.ProbeDurationMs, mapped)
					return mapped
				}
				notaryDeviceID = unlockRes.DeviceID
				logOnboardingEvent(app, runlog.OnboardingRecord{
					RequestID:        app.requestID,
					Action:           "unlock",
					DeviceID:         unlockRes.DeviceID,
					HardwareBackend:  hardwareBackendForUnlock(unlockRes.AuthMethod, goos),
					AuthMethod:       unlockRes.AuthMethod,
					UnlockDurationMs: unlockRes.UnlockDurationMs,
				})

				signRes, serr = app.deps.Notary.SignProofBundle(notaryCtx, signParams)
				if serr != nil {
					mapped := mapNotaryError(serr, app.requestID, goos, false)
					logRunFailure(app, string(driverExec), platformExec, health.ProbeDurationMs, mapped)
					return mapped
				}
			} else {
				mapped := mapNotaryError(serr, app.requestID, goos, false)
				logRunFailure(app, string(driverExec), platformExec, health.ProbeDurationMs, mapped)
				return mapped
			}
		}

		var rootPub *ecdsa.PublicKey
		if expRes, eerr := app.deps.Notary.ExportIdentity(notaryCtx, notaryipc.ExportIdentityParams{
			AutoProvision: notaryipc.BoolPtr(false),
		}); eerr != nil {
			mapped := mapNotaryError(eerr, app.requestID, goos, false)
			logRunFailure(app, string(driverExec), platformExec, health.ProbeDurationMs, mapped)
			return mapped
		} else if expRes != nil && strings.TrimSpace(expRes.RootPublicKeyPEM) != "" {
			parsedPub, _, perr := attest.ParsePublicKeyPEM(expRes.RootPublicKeyPEM)
			if perr != nil {
				err := clierr.New(
					clierr.CodeProofInvalid,
					fmt.Sprintf("notary returned an invalid root_public_key_pem: %v", perr),
					"Verify the hardware notary service version and retry.",
				).WithRequestID(app.requestID).WithCause(perr)
				logRunFailure(app, string(driverExec), platformExec, health.ProbeDurationMs, err)
				return err
			}
			rootPub = parsedPub
		}

		bundleBytes, merr := json.Marshal(signRes.DSSEEnvelope)
		if merr != nil {
			err := clierr.New(
				clierr.CodeProofInvalid,
				fmt.Sprintf("failed to encode sealed proof bundle: %v", merr),
				"Retry the run or inspect the hardware notary service logs.",
			).WithRequestID(app.requestID).WithCause(merr)
			logRunFailure(app, string(driverExec), platformExec, health.ProbeDurationMs, err)
			return err
		}

		if _, verr := attest.ValidateSealedBundle(bundleBytes, attest.ExpectedBundleBinding{
			TreeSHA:           res.TreeSHA,
			TreeHashAlgorithm: res.HashAlgorithm,
			CISpecHash:        rf.specHash,
			ContainerDigest:   rf.image,
			Platform:          platformExec,
			RuntimeDriver:     string(driverExec),
			SecretTier:        "Tier-1A",
			DeviceID:          notaryDeviceID,
			AgentHarnessID:    harness,
			Now:               app.deps.Clock().UTC(),
			RootPublicKey:     rootPub,
		}); verr != nil {
			err := clierr.New(
				clierr.CodeProofInvalid,
				fmt.Sprintf("notary returned an invalid proof bundle: %v", verr),
				"Verify the hardware notary service version and retry.",
			).WithRequestID(app.requestID).WithCause(verr)
			logRunFailure(app, string(driverExec), platformExec, health.ProbeDurationMs, err)
			return err
		}

		destPath := strings.TrimSpace(rf.output)
		var writtenPath string
		var werr error
		if destPath == "" {
			proofRepoRoot := resolveProofRepoRoot(ctx, repoRoot)
			var perr error
			destPath, perr = attest.DefaultProofPath(proofRepoRoot, res.TreeSHA)
			if perr != nil {
				err := clierr.New(
					clierr.CodeProofWriteFailed,
					fmt.Sprintf("unable to determine proof bundle output path: %v", perr),
					"Pass an explicit `--output <file>` path or run from a valid Git repository.",
				).WithRequestID(app.requestID).WithCause(perr)
				logRunFailure(app, string(driverExec), platformExec, health.ProbeDurationMs, err)
				return err
			}
			writtenPath, werr = attest.WriteProofBundleAtomicUnderRoot(proofRepoRoot, destPath, bundleBytes)
		} else {
			writtenPath, werr = attest.WriteProofBundleAtomic(destPath, bundleBytes)
		}
		if werr != nil {
			err := clierr.New(
				clierr.CodeProofWriteFailed,
				fmt.Sprintf("unable to persist proof bundle to %q: %v", destPath, werr),
				"Check directory permissions and ensure the target path and parent directories contain no symbolic links.",
			).WithRequestID(app.requestID).WithCause(werr)
			logRunFailure(app, string(driverExec), platformExec, health.ProbeDurationMs, err)
			return err
		}

		proofPath = writtenPath
		signMs = signRes.SigningDurationMs
		sessionReused = preRunSessionActive
	}

	// 6. Write local structured slog JSON timing record with zero network egress.
	if logger := app.openLog(); logger != nil {
		logger.LogRun(runlog.RunRecord{
			RequestID:      app.requestID,
			DeviceID:       notaryDeviceID,
			Runtime:        string(driverExec),
			Platform:       platformExec,
			RuntimeProbeMs: health.ProbeDurationMs,
			SnapshotMs:     res.SnapshotDurationMs,
			ContainerMs:    res.ContainerDurationMs,
			SignMs:         signMs,
			SessionReused:  sessionReused,
			TreeSHA:        res.TreeSHA,
			SnapshotBytes:  res.SnapshotBytes,
			SnapshotFiles:  res.SnapshotFiles,
			ExitCode:       res.ExitCode,
		})
		_ = logger.Close()
	}

	statusStr := "passed"
	if res.ExitCode != 0 {
		statusStr = "failed"
		app.exitCode = clierr.ExitContainerFailed
	} else {
		app.exitCode = clierr.ExitSuccess
	}

	_ = app.ui.RenderRunSummary(cliui.RunSummary{
		RequestID:      app.requestID,
		Status:         statusStr,
		ExitCode:       res.ExitCode,
		Runtime:        string(driverExec),
		Platform:       platformExec,
		TreeSHA:        res.TreeSHA,
		HashAlgorithm:  res.HashAlgorithm,
		SnapshotBytes:  res.SnapshotBytes,
		SnapshotFiles:  res.SnapshotFiles,
		RuntimeProbeMs: health.ProbeDurationMs,
		SnapshotMs:     res.SnapshotDurationMs,
		ContainerMs:    res.ContainerDurationMs,
		SignMs:         signMs,
		SessionReused:  sessionReused,
		DeviceID:       notaryDeviceID,
		ProofPath:      proofPath,
		DiagnosticHint: avx2Hint,
		FallbackNotice: sel.FallbackNotice,
	})

	return nil
}

// resolveProofRepoRoot resolves the Git repository top-level directory for repoPath so
// default proof bundles always land at <git-toplevel>/.semel/proofs/<tree_sha>.dsse.json
// even when --repo points to a nested subdirectory.
func resolveProofRepoRoot(ctx context.Context, repoPath string) string {
	absPath, err := filepath.Abs(repoPath)
	if err != nil {
		absPath = repoPath
	}
	cmd := exec.CommandContext(ctx, "git", "-C", absPath, "rev-parse", "--show-toplevel")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err == nil {
		if top := strings.TrimSpace(out.String()); top != "" {
			return filepath.Clean(top)
		}
	}
	return filepath.Clean(absPath)
}

func logRunFailure(app *appContext, driver, platform string, probeMs int64, err error) {
	logger := app.openLog()
	if logger == nil {
		return
	}
	defer func() { _ = logger.Close() }()
	code := clierr.CodeSandboxExecFailed
	if ce, ok := clierr.As(err); ok {
		code = ce.Code
	}
	logger.LogRun(runlog.RunRecord{
		RequestID:      app.requestID,
		Runtime:        driver,
		Platform:       platform,
		RuntimeProbeMs: probeMs,
		ExitCode:       clierr.ExitPolicyOrFault,
		ErrorCode:      code,
	})
}

func parseMountSpecs(raw []string) ([]sandbox.MountSpec, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	specs := make([]sandbox.MountSpec, 0, len(raw))
	for _, item := range raw {
		parts := strings.Split(item, ":")
		if len(parts) < 2 || len(parts) > 3 || parts[0] == "" || parts[1] == "" {
			return nil, clierr.New(
				clierr.CodeSandboxInvalidSpec,
				fmt.Sprintf("invalid mount specification %q", item),
				"Use `--mount <host_path>:<container_path>[:ro]`.",
			)
		}
		ro := false
		if len(parts) == 3 {
			switch parts[2] {
			case "ro":
				ro = true
			case "rw":
				ro = false
			default:
				return nil, clierr.New(
					clierr.CodeSandboxInvalidSpec,
					fmt.Sprintf("invalid mount mode %q in %q", parts[2], item),
					"Mount mode suffix must be `ro` or `rw`.",
				)
			}
		}
		specs = append(specs, sandbox.MountSpec{
			Source:   parts[0],
			Target:   parts[1],
			ReadOnly: ro,
		})
	}
	return specs, nil
}

func parseEnvPairs(raw []string) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	m := make(map[string]string, len(raw))
	for _, pair := range raw {
		k, v, ok := strings.Cut(pair, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, clierr.New(
				clierr.CodeSandboxInvalidSpec,
				fmt.Sprintf("invalid environment variable %q", pair),
				"Pass environment variables as `--env KEY=VALUE`.",
			)
		}
		m[k] = v
	}
	return m, nil
}

func parseEnvInt64(raw string, def int64, name string) (int64, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def, nil
	}
	v, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || v <= 0 {
		return 0, clierr.New(
			clierr.CodeSandboxInvalidSpec,
			fmt.Sprintf("invalid %s value %q", name, raw),
			fmt.Sprintf("Set %s to a positive integer.", name),
		)
	}
	return v, nil
}

func parseEnvInt(raw string, def int, name string) (int, error) {
	v, err := parseEnvInt64(raw, int64(def), name)
	if err != nil {
		return 0, err
	}
	if v > 64 {
		return 0, clierr.New(
			clierr.CodeSandboxInvalidSpec,
			fmt.Sprintf("%s value %d exceeds maximum supported limit 64", name, v),
			fmt.Sprintf("Set %s to an integer between 1 and 64.", name),
		)
	}
	return int(v), nil
}

func parseEnvDuration(raw string, def time.Duration, name string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def, nil
	}
	if secs, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		if secs <= 0 || secs > math.MaxInt64/int64(time.Second) {
			return 0, clierr.New(
				clierr.CodeSandboxInvalidSpec,
				fmt.Sprintf("invalid %s value %q", name, raw),
				fmt.Sprintf("Set %s to a positive duration such as `15m` or `900s`.", name),
			)
		}
		return time.Duration(secs) * time.Second, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil || d <= 0 {
		return 0, clierr.New(
			clierr.CodeSandboxInvalidSpec,
			fmt.Sprintf("invalid %s duration %q", name, raw),
			fmt.Sprintf("Set %s to a valid positive Go duration such as `15m` or `300s`.", name),
		)
	}
	return d, nil
}
