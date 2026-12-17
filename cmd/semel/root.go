package main

import (
	"context"
	"io"
	"os"
	"time"

	"github.com/luke-moss-dev/semel/internal/clierr"
	"github.com/luke-moss-dev/semel/internal/cliui"
	"github.com/luke-moss-dev/semel/internal/runlog"
	"github.com/luke-moss-dev/semel/pkg/notaryipc"
	"github.com/luke-moss-dev/semel/pkg/sandbox"
	"github.com/spf13/cobra"
)

// Deps bundles external dependencies so the CLI is deterministically testable.
type Deps struct {
	Stdout         io.Writer
	Stderr         io.Writer
	ForceTTYStdout *bool
	ForceTTYStderr *bool
	Getenv         func(string) string
	Probe          sandbox.SystemProbe
	Snapshotter    sandbox.Snapshotter
	NewRuntime     func(kind sandbox.RuntimeKind) (sandbox.ContainerRuntime, error)
	Notary         notaryipc.Client
	Clock          func() time.Time
	UnlockTimeout  time.Duration
	LockDir        string
	LogPath        string
}

// DefaultDeps returns production workstation dependencies.
func DefaultDeps() Deps {
	probe := sandbox.NewHostProbe()
	runner := sandbox.ExecCmdRunner{}
	return Deps{
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
		Getenv:      os.Getenv,
		Probe:       probe,
		Snapshotter: sandbox.NewGitSnapshotter(),
		NewRuntime: func(kind sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) {
			return sandbox.NewRuntime(kind, runner, probe)
		},
		Notary:        notaryipc.NewDefaultClient(),
		Clock:         time.Now,
		UnlockTimeout: notaryipc.InteractiveUnlockTimeout,
	}
}

type globalFlags struct {
	jsonMode bool
	noColor  bool
}

type appContext struct {
	deps      Deps
	flags     *globalFlags
	ui        *cliui.UI
	requestID string
	exitCode  int
}

func (a *appContext) refreshUI() {
	a.ui = cliui.New(cliui.Options{
		Stdout:         a.deps.Stdout,
		Stderr:         a.deps.Stderr,
		NoColor:        a.flags.noColor,
		JSONMode:       a.flags.jsonMode,
		ForceTTYStdout: a.deps.ForceTTYStdout,
		ForceTTYStderr: a.deps.ForceTTYStderr,
	})
}

func (a *appContext) openLog() *runlog.Logger {
	logger, err := runlog.Open(runlog.Options{Path: a.deps.LogPath})
	if err != nil {
		return nil
	}
	return logger
}

// Execute builds and runs the semel CLI command tree, returning strict exit code 0, 1, or 2.
func Execute(ctx context.Context, args []string, deps Deps) int {
	if deps.Stdout == nil {
		deps.Stdout = os.Stdout
	}
	if deps.Stderr == nil {
		deps.Stderr = os.Stderr
	}
	if deps.Getenv == nil {
		deps.Getenv = os.Getenv
	}
	if deps.Probe == nil {
		deps.Probe = sandbox.NewHostProbe()
	}
	if deps.Snapshotter == nil {
		deps.Snapshotter = sandbox.NewGitSnapshotter()
	}
	if deps.NewRuntime == nil {
		runner := sandbox.ExecCmdRunner{}
		probe := deps.Probe
		deps.NewRuntime = func(kind sandbox.RuntimeKind) (sandbox.ContainerRuntime, error) {
			return sandbox.NewRuntime(kind, runner, probe)
		}
	}
	if deps.Notary == nil {
		deps.Notary = notaryipc.NewDefaultClient()
	}
	if deps.Clock == nil {
		deps.Clock = time.Now
	}
	if deps.UnlockTimeout <= 0 {
		deps.UnlockTimeout = notaryipc.InteractiveUnlockTimeout
	}

	app := &appContext{
		deps:      deps,
		flags:     &globalFlags{},
		requestID: clierr.NewRequestID(),
		exitCode:  clierr.ExitSuccess,
	}
	app.refreshUI()

	root := newRootCommand(app)
	root.SetArgs(args)
	root.SetOut(deps.Stdout)
	root.SetErr(deps.Stderr)

	err := root.ExecuteContext(ctx)
	if err == nil {
		return app.exitCode
	}

	// Ensure UI reflects --json / --no-color flags parsed before command failure.
	app.refreshUI()
	structured := clierr.Normalize(err, clierr.CodeSandboxInvalidSpec, app.requestID)
	_ = app.ui.RenderError(structured)
	return clierr.ExitPolicyOrFault
}

func newRootCommand(app *appContext) *cobra.Command {
	root := &cobra.Command{
		Use:           "semel",
		Short:         "Run pinned Linux containers against immutable local workspace snapshots",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRun: func(_ *cobra.Command, _ []string) {
			app.refreshUI()
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			app.refreshUI()
			app.ui.RenderHelp(cmd)
			return nil
		},
	}

	root.PersistentFlags().BoolVar(&app.flags.jsonMode, "json", false, "Emit machine-readable JSON output and JSON error envelopes")
	root.PersistentFlags().BoolVar(&app.flags.noColor, "no-color", false, "Disable ANSI terminal colors")

	root.AddGroup(
		&cobra.Group{ID: "core", Title: "Core Execution"},
		&cobra.Group{ID: "session", Title: "Hardware Session"},
		&cobra.Group{ID: "identity", Title: "Identity & Diagnostics"},
	)

	root.AddCommand(
		newRunCommand(app),
		newSpecCommand(app),
		newUnlockCommand(app),
		newLockCommand(app),
		newStatusCommand(app),
		newIdentityCommand(app),
	)

	root.SetHelpFunc(func(cmd *cobra.Command, _ []string) {
		app.refreshUI()
		app.ui.RenderHelp(cmd)
	})
	return root
}
