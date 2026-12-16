package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/luke-moss-dev/semel/internal/clierr"
	"github.com/luke-moss-dev/semel/internal/cliui"
	"github.com/luke-moss-dev/semel/internal/runlog"
	"github.com/luke-moss-dev/semel/pkg/notaryipc"
	"github.com/luke-moss-dev/semel/pkg/sandbox"
	"github.com/spf13/cobra"
)

const (
	minSessionTTL = time.Duration(notaryipc.MinSessionTTLSeconds) * time.Second
	maxSessionTTL = time.Duration(notaryipc.MaxSessionTTLSeconds) * time.Second
	defSessionTTL = time.Duration(notaryipc.DefaultSessionTTLSeconds) * time.Second
)

func (a *appContext) currentGOOS() string {
	if a != nil && a.deps.Probe != nil {
		return a.deps.Probe.GOOS()
	}
	return ""
}

func (a *appContext) notaryClient() notaryipc.Client {
	if a.deps.Notary != nil {
		return a.deps.Notary
	}
	return notaryipc.NewUnreachableClient(
		"hardware notary service is unreachable",
		defaultRemediationForNotaryCode(clierr.CodeNotaryUnreachable, a.currentGOOS()),
	)
}

func mapNotaryError(err error, fallbackRequestID, goos string, interactive bool) *clierr.Error {
	if err == nil {
		return nil
	}
	if structured, ok := clierr.As(err); ok {
		if structured.RequestID == "" {
			return structured.WithRequestID(fallbackRequestID)
		}
		return structured
	}
	var rpcErr *notaryipc.RPCError
	if errors.As(err, &rpcErr) && rpcErr != nil {
		reqID := rpcErr.RequestID
		if reqID == "" {
			reqID = fallbackRequestID
		}
		remediation := rpcErr.Remediation
		if remediation == "" {
			remediation = defaultRemediationForNotaryCode(rpcErr.Code, goos)
		}
		return &clierr.Error{
			Code:            rpcErr.Code,
			Message:         rpcErr.Message,
			Remediation:     remediation,
			FallbackAllowed: rpcErr.FallbackAllowed,
			RequestID:       reqID,
			ExitCode:        clierr.ExitPolicyOrFault,
			Cause:           rpcErr,
		}
	}
	if interactive && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return clierr.New(
			clierr.CodeNotaryAuthCancelled,
			fmt.Sprintf("hardware authentication timed out or was cancelled: %v", err),
			defaultRemediationForNotaryCode(clierr.CodeNotaryAuthCancelled, goos),
		).WithRequestID(fallbackRequestID).WithCause(err)
	}
	return clierr.New(
		clierr.CodeNotaryUnreachable,
		fmt.Sprintf("hardware notary service is unreachable: %v", err),
		defaultRemediationForNotaryCode(clierr.CodeNotaryUnreachable, goos),
	).WithRequestID(fallbackRequestID).WithCause(err)
}

func defaultRemediationForNotaryCode(code, goos string) string {
	isLinux := goos == "linux"
	switch code {
	case clierr.CodeNotaryUnreachable:
		if isLinux {
			return "Verify the systemd notary service is running (`sudo systemctl status semel-notary.service`), ensure `/run/semel/notary.sock` exists (`0660 semel-notary:semel`), and confirm your user belongs to the `semel` group (`sudo usermod -aG semel $USER`)."
		}
		return "Install `/Applications/SemelNotary.app`, run `/Applications/SemelNotary.app/Contents/MacOS/SemelNotary --register`, and approve Semel in System Settings > General > Login Items & Extensions."
	case clierr.CodeNotaryAuthUnavailable:
		return "Run `semel unlock` from an interactive macOS desktop session (Touch ID or login password is unavailable over headless SSH)."
	case clierr.CodeNotaryAuthLockout:
		if isLinux {
			return "TPM 2.0 dictionary-attack lockout is active (`TPM_RC_LOCKOUT`). Wait for the lockout recovery interval or clear lockout with platform privileges (`tpm2_dictionarylockout --clear-lockout`), then retry."
		}
		return "Unlock macOS with your login password to clear biometric lockout, then retry `semel unlock`."
	case clierr.CodeNotaryAuthCancelled:
		if isLinux {
			return "Check `sudo systemctl status semel-notary.service` and retry."
		}
		return "Retry the command and approve the Touch ID or login-password prompt within 60 seconds."
	case clierr.CodeNotarySessionLocked:
		if isLinux {
			return "Check `sudo systemctl status semel-notary.service` and run `semel status` to verify Linux TPM 2.0 readiness."
		}
		return "Run `semel unlock` to mint a 1h-8h delegated hardware session and retry."
	case clierr.CodeNotaryInvalidTTL:
		return "Pass `--ttl` between `1h` and `8h` (default `4h`)."
	case clierr.CodeNotaryUnauthorizedCaller:
		if isLinux {
			return "Ensure your user belongs to the `semel` group (`sudo usermod -aG semel $USER`) and `/run/semel/notary.sock` has mode `0660 semel-notary:semel`."
		}
		return "Ensure both `semel` and `/Applications/SemelNotary.app` are officially signed with the same Apple Developer Team ID and Hardened Runtime."
	case clierr.CodeNotaryTPMMissing:
		return "Enable TPM 2.0 in BIOS/UEFI, verify `/dev/tpmrm0` exists, and confirm `semel-notary.service` runs with `SupplementaryGroups=tss` and `DeviceAllow=/dev/tpmrm0 rwm`. Software-key fallback is never permitted."
	case clierr.CodeNotaryTPMCleared:
		return "Your previous TPM 2.0 Device Identity is permanently invalidated after a Clear-TPM or firmware reset. Run `semel identity export --force-reprovision` to mint a replacement hardware identity, then re-enroll the new public key."
	case clierr.CodeNotarySimulatedKeyRejected:
		return "Production builds require genuine hardware TPM 2.0 or Secure Enclave keys and strictly reject simulated or software-backed keys."
	default:
		return "Inspect the local Semel log for details and retry."
	}
}

func hardwareBackendForUnlock(authMethod, goos string) string {
	if authMethod == notaryipc.AuthMethodTPMHardware || goos == "linux" {
		return notaryipc.BackendLinuxTPM2
	}
	if goos == "darwin" {
		return notaryipc.BackendAppleSecureEnclave
	}
	return ""
}

func logOnboardingEvent(app *appContext, rec runlog.OnboardingRecord) {
	logger := app.openLog()
	if logger == nil {
		return
	}
	defer func() { _ = logger.Close() }()
	logger.LogOnboarding(rec)
}

func newUnlockCommand(app *appContext) *cobra.Command {
	var ttl time.Duration

	cmd := &cobra.Command{
		Use:     "unlock",
		Short:   "Unlock a delegated hardware signing session (1h to 8h)",
		GroupID: "session",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if ttl < minSessionTTL || ttl > maxSessionTTL || ttl%time.Second != 0 {
				return clierr.NewNoFallback(
					clierr.CodeNotaryInvalidTTL,
					fmt.Sprintf("requested session duration %s is outside allowed bounds (1h to 8h)", ttl),
					"Pass `--ttl` between `1h` and `8h` (default `4h`).",
				).WithRequestID(app.requestID)
			}

			unlockCtx, cancel := context.WithTimeout(notaryipc.WithRequestID(cmd.Context(), app.requestID), app.deps.UnlockTimeout)
			defer cancel()

			res, err := app.notaryClient().UnlockSession(unlockCtx, notaryipc.UnlockSessionParams{
				TTLSeconds: int(ttl / time.Second),
			})
			if err != nil {
				goos := app.currentGOOS()
				mapped := mapNotaryError(err, app.requestID, goos, goos == "darwin")
				logOnboardingEvent(app, runlog.OnboardingRecord{
					RequestID: app.requestID,
					Action:    "unlock",
					ErrorCode: mapped.Code,
				})
				return mapped
			}

			logOnboardingEvent(app, runlog.OnboardingRecord{
				RequestID:        app.requestID,
				Action:           "unlock",
				DeviceID:         res.DeviceID,
				HardwareBackend:  hardwareBackendForUnlock(res.AuthMethod, app.currentGOOS()),
				AuthMethod:       res.AuthMethod,
				UnlockDurationMs: res.UnlockDurationMs,
			})

			return app.ui.RenderUnlock(cliui.UnlockInfo{
				SessionState:     res.SessionState,
				SessionID:        res.SessionID,
				DeviceID:         res.DeviceID,
				IssuedAt:         res.IssuedAt,
				ExpiresAt:        res.ExpiresAt,
				AuthMethod:       res.AuthMethod,
				UnlockDurationMs: res.UnlockDurationMs,
			})
		},
	}

	cmd.Flags().DurationVar(&ttl, "ttl", defSessionTTL, "Delegated hardware session lifetime (1h-8h)")
	return cmd
}

func newLockCommand(app *appContext) *cobra.Command {
	return &cobra.Command{
		Use:     "lock",
		Short:   "Revoke the active delegated hardware signing session",
		GroupID: "session",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := app.notaryClient().LockSession(notaryipc.WithRequestID(cmd.Context(), app.requestID))
			if err != nil {
				return mapNotaryError(err, app.requestID, app.currentGOOS(), false)
			}
			return app.ui.RenderLock(cliui.LockInfo{
				Locked:           res.Locked,
				RevokedSessionID: res.RevokedSessionID,
			})
		},
	}
}

func newStatusCommand(app *appContext) *cobra.Command {
	return &cobra.Command{
		Use:     "status",
		Short:   "Show local container runtime and hardware notary readiness",
		GroupID: "identity",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			info := cliui.StatusInfo{
				PlatformDefault: sandbox.DefaultPlatform(app.deps.Probe),
			}

			sel, selErr := sandbox.SelectRuntime(ctx, app.deps.Getenv("SEMEL_RUNTIME"), app.deps.Probe)
			if selErr != nil {
				norm := clierr.Normalize(selErr, clierr.CodeRuntimeUnavailable, app.requestID)
				info.Runtime = "unavailable"
				info.RuntimeRunning = false
				info.RuntimeErrorCode = norm.Code
				info.RuntimeStartHint = norm.Remediation
				if info.RuntimeStartHint == "" {
					info.RuntimeStartHint = norm.Message
				}
			} else if rt, rerr := app.deps.NewRuntime(sel.Driver); rerr != nil {
				norm := clierr.Normalize(rerr, clierr.CodeRuntimeUnavailable, app.requestID)
				info.Runtime = string(sel.Driver)
				info.RuntimeRunning = false
				info.RuntimeErrorCode = norm.Code
				info.RuntimeStartHint = norm.Remediation
				if info.RuntimeStartHint == "" {
					info.RuntimeStartHint = norm.Message
				}
				info.FallbackNotice = sel.FallbackNotice
			} else if health, perr := rt.Probe(ctx); perr != nil {
				norm := clierr.Normalize(perr, clierr.CodeRuntimeUnavailable, app.requestID)
				info.Runtime = string(sel.Driver)
				info.RuntimeRunning = false
				info.RuntimeErrorCode = norm.Code
				info.RuntimeStartHint = norm.Remediation
				if info.RuntimeStartHint == "" {
					info.RuntimeStartHint = norm.Message
				}
				info.FallbackNotice = sel.FallbackNotice
			} else {
				info.Runtime = string(health.Driver)
				info.RuntimeRunning = health.Running
				info.RuntimeVersion = health.Version
				info.RosettaAvailable = health.RosettaAvailable
				info.RuntimeStartHint = health.StartHint
				info.FallbackNotice = sel.FallbackNotice
			}

			notaryStatus, nerr := app.notaryClient().GetStatus(notaryipc.WithRequestID(ctx, app.requestID))
			if nerr != nil {
				mapped := mapNotaryError(nerr, app.requestID, app.currentGOOS(), false)
				if mapped.Code == clierr.CodeNotaryUnreachable {
					info.NotaryState = "unreachable"
				} else {
					info.NotaryState = "error"
				}
				info.NotaryDetail = mapped.Message
				info.NotaryErrorCode = mapped.Code
				info.NotaryRemediation = mapped.Remediation
				return app.ui.RenderStatus(info)
			}

			provisioned := notaryStatus.KeyProvisioned
			info.NotaryState = notaryStatus.SessionState
			info.NotaryDetail = describeNotaryState(notaryStatus)
			info.HardwareBackend = notaryStatus.HardwareBackend
			info.DeviceID = notaryStatus.DeviceID
			info.KeyProvisioned = &provisioned
			info.SessionID = notaryStatus.SessionID
			info.SessionExpiresAt = notaryStatus.SessionExpiresAt
			info.AuthMethod = notaryStatus.AuthMethod
			info.Simulated = notaryStatus.Simulated
			switch notaryStatus.SessionState {
			case notaryipc.SessionStateTPMCleared:
				info.NotaryErrorCode = clierr.CodeNotaryTPMCleared
				info.NotaryRemediation = defaultRemediationForNotaryCode(clierr.CodeNotaryTPMCleared, app.currentGOOS())
			case notaryipc.SessionStateTPMLockout:
				info.NotaryErrorCode = clierr.CodeNotaryAuthLockout
				info.NotaryRemediation = defaultRemediationForNotaryCode(clierr.CodeNotaryAuthLockout, app.currentGOOS())
			case notaryipc.SessionStateError:
				info.NotaryErrorCode = clierr.CodeNotaryInvalidRequest
				info.NotaryRemediation = "Re-export with `semel identity export --force-reprovision` to repair the local hardware identity and re-enroll it."
			}
			return app.ui.RenderStatus(info)
		},
	}
}

func describeNotaryState(st *notaryipc.GetStatusResult) string {
	switch st.SessionState {
	case notaryipc.SessionStateActive:
		return fmt.Sprintf("delegated hardware session active (%s)", st.AuthMethod)
	case notaryipc.SessionStateHardwareReady:
		return "hardware notary ready"
	case notaryipc.SessionStateLocked:
		return "hardware session locked (run `semel unlock`)"
	case notaryipc.SessionStateExpired:
		return "hardware session expired (run `semel unlock`)"
	case notaryipc.SessionStateUnprovisioned:
		return "device identity not provisioned (run `semel identity export`)"
	case notaryipc.SessionStateTPMCleared:
		return "TPM key handle invalidated by Clear-TPM (prior device identity is dead; run `semel identity export --force-reprovision`)"
	case notaryipc.SessionStateTPMLockout:
		return "TPM dictionary-attack lockout active (TPM_RC_LOCKOUT)"
	case notaryipc.SessionStateError:
		return "hardware identity metadata and hardware key are out of sync (run `semel identity export --force-reprovision`)"
	default:
		return st.SessionState
	}
}

func newIdentityCommand(app *appContext) *cobra.Command {
	idCmd := &cobra.Command{
		Use:     "identity",
		Short:   "Manage workstation hardware signing identity",
		GroupID: "identity",
		RunE: func(cmd *cobra.Command, _ []string) error {
			app.refreshUI()
			app.ui.RenderHelp(cmd)
			return nil
		},
	}

	var format string
	var forceReprovision bool
	exportCmd := &cobra.Command{
		Use:   "export",
		Short: "Export the workstation hardware device public key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if format != "json" && format != "text" {
				return clierr.New(
					clierr.CodeSandboxInvalidSpec,
					fmt.Sprintf("unsupported identity export format %q", format),
					"Use `--format json` or `--format text`.",
				)
			}

			res, err := app.notaryClient().ExportIdentity(notaryipc.WithRequestID(cmd.Context(), app.requestID), notaryipc.ExportIdentityParams{
				AutoProvision:    notaryipc.BoolPtr(true),
				ForceReprovision: forceReprovision,
			})
			if err != nil {
				mapped := mapNotaryError(err, app.requestID, app.currentGOOS(), false)
				logOnboardingEvent(app, runlog.OnboardingRecord{
					RequestID: app.requestID,
					Action:    "identity_export",
					ErrorCode: mapped.Code,
				})
				return mapped
			}

			logOnboardingEvent(app, runlog.OnboardingRecord{
				RequestID:           app.requestID,
				Action:              "identity_export",
				DeviceID:            res.DeviceID,
				HardwareBackend:     res.HardwareBackend,
				ProvisionDurationMs: res.ProvisionDurationMs,
			})

			return app.ui.RenderIdentityExport(cliui.IdentityExportInfo{
				DeviceID:             res.DeviceID,
				HardwareBackend:      res.HardwareBackend,
				KeyAlgorithm:         res.KeyAlgorithm,
				RootPublicKeyPEM:     res.RootPublicKeyPEM,
				KeyFingerprintSHA256: res.KeyFingerprintSHA256,
				ProvisionedAt:        res.ProvisionedAt,
				TPMAttestationKeyPEM: res.TPMAttestationKeyPEM,
				TPMSKCertifyInfoB64:  res.TPMSKCertifyInfoB64,
				TPMSKCertifySigB64:   res.TPMSKCertifySigB64,
				TPMEKCertPEM:         res.TPMEKCertPEM,
				ProvisionDurationMs:  res.ProvisionDurationMs,
			}, format)
		},
	}
	exportCmd.Flags().StringVar(&format, "format", "json", "Output format (json or text)")
	exportCmd.Flags().BoolVar(&forceReprovision, "force-reprovision", false, "Explicitly mint a replacement hardware device identity")

	idCmd.AddCommand(exportCmd)
	return idCmd
}
