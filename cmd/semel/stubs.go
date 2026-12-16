package main

import (
	"fmt"
	"time"

	"github.com/luke-moss-dev/semel/internal/clierr"
	"github.com/luke-moss-dev/semel/internal/cliui"
	"github.com/luke-moss-dev/semel/pkg/sandbox"
	"github.com/spf13/cobra"
)

const (
	minSessionTTL = 1 * time.Hour
	maxSessionTTL = 8 * time.Hour
	defSessionTTL = 4 * time.Hour
)

func notaryUnavailableError(action string) *clierr.Error {
	return clierr.New(
		clierr.CodeNotaryUnavailable,
		fmt.Sprintf("hardware notary service is unavailable for %s", action),
		"Install and start the platform Semel hardware notary service (macOS SemelNotary.app or Linux semel-notary-linux) and retry.",
	)
}

func newUnlockCommand(app *appContext) *cobra.Command {
	var ttl time.Duration

	cmd := &cobra.Command{
		Use:     "unlock",
		Short:   "Unlock a delegated hardware signing session (1h to 8h)",
		GroupID: "session",
		Args:    cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if ttl < minSessionTTL || ttl > maxSessionTTL {
				return clierr.New(
					clierr.CodeSandboxInvalidSpec,
					fmt.Sprintf("requested session duration %s is outside allowed bounds (1h to 8h)", ttl),
					"Pass `--ttl` between `1h` and `8h` (default `4h`).",
				)
			}
			return notaryUnavailableError("unlock")
		},
	}

	cmd.Flags().DurationVar(&ttl, "ttl", defSessionTTL, "Delegated hardware session lifetime (1h-8h)")
	return cmd
}

func newLockCommand(_ *appContext) *cobra.Command {
	return &cobra.Command{
		Use:     "lock",
		Short:   "Revoke the active delegated hardware signing session",
		GroupID: "session",
		Args:    cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return notaryUnavailableError("lock")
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
			sel, err := sandbox.SelectRuntime(ctx, app.deps.Getenv("SEMEL_RUNTIME"), app.deps.Probe)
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
			return app.ui.RenderStatus(cliui.StatusInfo{
				Runtime:          string(health.Driver),
				RuntimeRunning:   health.Running,
				RuntimeVersion:   health.Version,
				PlatformDefault:  sandbox.DefaultPlatform(app.deps.Probe),
				RosettaAvailable: health.RosettaAvailable,
				RuntimeStartHint: health.StartHint,
				FallbackNotice:   sel.FallbackNotice,
				NotaryState:      "UNAVAILABLE",
				NotaryDetail:     "hardware notary service not configured",
			})
		},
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
	exportCmd := &cobra.Command{
		Use:   "export",
		Short: "Export the workstation hardware device public key",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if format != "json" && format != "text" {
				return clierr.New(
					clierr.CodeSandboxInvalidSpec,
					fmt.Sprintf("unsupported identity export format %q", format),
					"Use `--format json` or `--format text`.",
				)
			}
			return notaryUnavailableError("identity export")
		},
	}
	exportCmd.Flags().StringVar(&format, "format", "json", "Output format (json or text)")

	idCmd.AddCommand(exportCmd)
	return idCmd
}
