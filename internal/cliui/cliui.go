package cliui

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/luke-moss-dev/semel/internal/clierr"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// ANSI 24-bit truecolor dark/neon palette sequences.
const (
	ansiReset   = "\x1b[0m"
	ansiBold    = "\x1b[1m"
	ansiDim     = "\x1b[2m"
	ansiCyan    = "\x1b[38;2;0;240;255m"
	ansiMint    = "\x1b[38;2;0;255;163m"
	ansiViolet  = "\x1b[38;2;168;85;247m"
	ansiAmber   = "\x1b[38;2;255;184;0m"
	ansiRed     = "\x1b[38;2;255;77;109m"
	ansiSlate   = "\x1b[38;2;148;163;184m"
	ansiBorder  = "\x1b[38;2;71;85;105m"
	ansiWhite   = "\x1b[38;2;248;250;252m"
	ansiBgRed   = "\x1b[48;2;69;10;26m"
	ansiBgMint  = "\x1b[48;2;6;54;38m"
	ansiBgAmber = "\x1b[48;2;66;32;6m"
)

// Options configures TTY detection, color rendering, and JSON mode.
type Options struct {
	Stdout   io.Writer
	Stderr   io.Writer
	NoColor  bool
	JSONMode bool
	// ForceTTY overrides automatic character-device detection when non-nil (for tests).
	ForceTTYStdout *bool
	ForceTTYStderr *bool
}

// UI renders developer-facing dark/neon output on interactive TTYs and strict
// ANSI-free machine-readable output on non-TTY pipes or --json invocations.
type UI struct {
	Stdout      io.Writer
	Stderr      io.Writer
	IsTTYStdout bool
	IsTTYStderr bool
	ColorStdout bool
	ColorStderr bool
	JSONMode    bool
}

// New constructs a UI configured for the supplied streams and flags.
func New(opts Options) *UI {
	stdout := opts.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	ttyOut := isCharDevice(stdout)
	if opts.ForceTTYStdout != nil {
		ttyOut = *opts.ForceTTYStdout
	}
	ttyErr := isCharDevice(stderr)
	if opts.ForceTTYStderr != nil {
		ttyErr = *opts.ForceTTYStderr
	}

	colorDisabled := opts.NoColor || opts.JSONMode || envDisablesColor()
	return &UI{
		Stdout:      stdout,
		Stderr:      stderr,
		IsTTYStdout: ttyOut,
		IsTTYStderr: ttyErr,
		ColorStdout: ttyOut && !colorDisabled,
		ColorStderr: ttyErr && !colorDisabled,
		JSONMode:    opts.JSONMode,
	}
}

func envDisablesColor() bool {
	if v, ok := os.LookupEnv("NO_COLOR"); ok && v != "" {
		return true
	}
	if strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return true
	}
	return false
}

func isCharDevice(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

func style(enabled bool, seq, text string) string {
	if !enabled {
		return text
	}
	return seq + text + ansiReset
}

// RunHeader describes the metadata displayed before container execution starts.
type RunHeader struct {
	RequestID   string
	ImageDigest string
	Runtime     string
	Platform    string
	Workdir     string
	RepoRoot    string
}

// RenderRunHeader writes the pre-execution summary banner to stderr on interactive TTYs
// so container stdout remains cleanly separable.
func (u *UI) RenderRunHeader(h RunHeader) {
	if u.JSONMode || !u.IsTTYStderr {
		return
	}
	c := u.ColorStderr
	b := style(c, ansiBorder, "│")
	top := style(c, ansiBorder, "╭─ ") + style(c, ansiBold+ansiCyan, "SEMEL") + style(c, ansiSlate, " · hermetic local run ") + style(c, ansiBorder, "──────────────────────────────╮")
	bot := style(c, ansiBorder, "╰──────────────────────────────────────────────────────────────────╯")

	fmt.Fprintln(u.Stderr, top)
	fmt.Fprintf(u.Stderr, "%s %s %s\n", b, style(c, ansiSlate, "image   "), style(c, ansiWhite, shortenDigest(h.ImageDigest)))
	fmt.Fprintf(u.Stderr, "%s %s %s  %s %s\n",
		b,
		style(c, ansiSlate, "runtime "),
		style(c, ansiViolet+ansiBold, h.Runtime),
		style(c, ansiSlate, "platform"),
		style(c, ansiCyan, h.Platform),
	)
	fmt.Fprintf(u.Stderr, "%s %s %s  %s %s\n",
		b,
		style(c, ansiSlate, "workdir "),
		style(c, ansiWhite, h.Workdir),
		style(c, ansiSlate, "request "),
		style(c, ansiDim+ansiSlate, h.RequestID),
	)
	fmt.Fprintln(u.Stderr, bot)
}

// RenderPhase prints a concise live phase status line on interactive TTYs.
func (u *UI) RenderPhase(phase, detail string) {
	if u.JSONMode || !u.IsTTYStderr {
		return
	}
	c := u.ColorStderr
	fmt.Fprintf(u.Stderr, "  %s %s %s\n",
		style(c, ansiCyan, "▸"),
		style(c, ansiBold+ansiWhite, fmt.Sprintf("%-10s", phase)),
		style(c, ansiSlate, detail),
	)
}

// RenderNotice emits a high-visibility amber callout box on TTY stderr or a single-line
// plain notice on non-TTY stderr. Suppressed in --json mode (carried in RunSummary JSON).
func (u *UI) RenderNotice(title, body string) {
	if u.JSONMode {
		return
	}
	if u.IsTTYStderr {
		c := u.ColorStderr
		fmt.Fprintln(u.Stderr, style(c, ansiAmber, "╭─ ")+style(c, ansiBold+ansiAmber+ansiBgAmber, " "+strings.ToUpper(title)+" ")+style(c, ansiAmber, " ─────────────────────────────────────────"))
		for _, line := range wrapLines(body, 66) {
			fmt.Fprintf(u.Stderr, "%s %s\n", style(c, ansiAmber, "│"), style(c, ansiWhite, line))
		}
		fmt.Fprintln(u.Stderr, style(c, ansiAmber, "╰──────────────────────────────────────────────────────────────────"))
		return
	}
	fmt.Fprintf(u.Stderr, "semel: %s: %s\n", title, body)
}

// RunSummary captures the post-execution metrics for the summary footer or JSON payload.
type RunSummary struct {
	RequestID       string `json:"request_id"`
	Status          string `json:"status"`
	ExitCode        int    `json:"exit_code"`
	Runtime         string `json:"runtime"`
	Platform        string `json:"platform"`
	TreeSHA         string `json:"tree_sha"`
	HashAlgorithm   string `json:"hash_algorithm"`
	SnapshotBytes   int64  `json:"snapshot_bytes"`
	SnapshotFiles   int    `json:"snapshot_files"`
	RuntimeProbeMs  int64  `json:"runtime_probe_ms"`
	SnapshotMs      int64  `json:"snapshot_ms"`
	ContainerMs     int64  `json:"container_ms"`
	DiagnosticHint  string `json:"diagnostic_hint,omitempty"`
	FallbackNotice  string `json:"fallback_notice,omitempty"`
}

// RenderRunSummary outputs a structured JSON summary in --json mode, or a scannable
// dark/neon summary card on interactive TTY stderr. On non-TTY non-JSON invocations,
// container stdout/stderr remain clean and untouched.
func (u *UI) RenderRunSummary(s RunSummary) error {
	if u.JSONMode {
		raw, err := json.Marshal(s)
		if err != nil {
			return err
		}
		_, err = u.Stdout.Write(append(raw, '\n'))
		return err
	}
	if !u.IsTTYStderr {
		return nil
	}

	c := u.ColorStderr
	var badge string
	var borderSeq string
	if s.ExitCode == 0 {
		badge = style(c, ansiBold+ansiMint+ansiBgMint, " PASS ")
		borderSeq = ansiMint
	} else {
		badge = style(c, ansiBold+ansiRed+ansiBgRed, fmt.Sprintf(" FAIL (exit %d) ", s.ExitCode))
		borderSeq = ansiRed
	}

	b := style(c, borderSeq, "│")
	fmt.Fprintf(u.Stderr, "\n%s %s %s\n",
		style(c, borderSeq, "╭─"),
		badge,
		style(c, borderSeq, "─────────────────────────────────────────────────────────"),
	)
	fmt.Fprintf(u.Stderr, "%s %s %s  %s\n",
		b,
		style(c, ansiSlate, "tree_sha"),
		style(c, ansiCyan+ansiBold, s.TreeSHA),
		style(c, ansiDim+ansiSlate, "("+s.HashAlgorithm+")"),
	)
	fmt.Fprintf(u.Stderr, "%s %s %d files · %s   %s %s (%s)\n",
		b,
		style(c, ansiSlate, "snapshot"),
		s.SnapshotFiles,
		formatBytes(s.SnapshotBytes),
		style(c, ansiSlate, "runtime"),
		style(c, ansiViolet, s.Runtime),
		s.Platform,
	)
	fmt.Fprintf(u.Stderr, "%s %s probe %dms · snapshot %dms · container %dms\n",
		b,
		style(c, ansiSlate, "timings "),
		s.RuntimeProbeMs,
		s.SnapshotMs,
		s.ContainerMs,
	)
	fmt.Fprintln(u.Stderr, style(c, borderSeq, "╰──────────────────────────────────────────────────────────────────"))
	return nil
}

// RenderError prints a styled dark/neon error card when stderr is an interactive TTY
// and --json is false; otherwise writes the strict single-line JSON error envelope.
func (u *UI) RenderError(err *clierr.Error) error {
	if err == nil {
		return nil
	}
	if !u.IsTTYStderr || u.JSONMode {
		return clierr.WriteJSON(u.Stderr, err)
	}

	env := err.Envelope()
	c := u.ColorStderr
	b := style(c, ansiRed, "│")

	fmt.Fprintf(u.Stderr, "%s %s %s\n",
		style(c, ansiRed, "╭─"),
		style(c, ansiBold+ansiRed+ansiBgRed, " "+env.Code+" "),
		style(c, ansiRed, "────────────────────────────────────"),
	)
	for _, line := range wrapLines(env.Message, 64) {
		fmt.Fprintf(u.Stderr, "%s %s\n", b, style(c, ansiWhite+ansiBold, line))
	}
	if env.Remediation != "" {
		fmt.Fprintf(u.Stderr, "%s\n", b)
		fmt.Fprintf(u.Stderr, "%s %s\n", b, style(c, ansiAmber+ansiBold, "Remediation:"))
		for _, line := range wrapLines(env.Remediation, 64) {
			fmt.Fprintf(u.Stderr, "%s   %s\n", b, style(c, ansiCyan, line))
		}
	}
	fbText := "allowed"
	fbSeq := ansiMint
	if !env.FallbackAllowed {
		fbText = "denied (hard policy violation)"
		fbSeq = ansiRed + ansiBold
	}
	fmt.Fprintf(u.Stderr, "%s\n", b)
	fmt.Fprintf(u.Stderr, "%s %s %s   %s %s\n",
		b,
		style(c, ansiSlate, "fallback:"),
		style(c, fbSeq, fbText),
		style(c, ansiSlate, "request:"),
		style(c, ansiDim+ansiSlate, env.RequestID),
	)
	fmt.Fprintln(u.Stderr, style(c, ansiRed, "╰──────────────────────────────────────────────────────────────────"))
	return nil
}

// StatusInfo represents runtime and notary readiness for `semel status`.
type StatusInfo struct {
	Runtime          string `json:"runtime"`
	RuntimeRunning   bool   `json:"runtime_running"`
	RuntimeVersion   string `json:"runtime_version,omitempty"`
	PlatformDefault  string `json:"platform_default"`
	RosettaAvailable bool   `json:"rosetta_available"`
	RuntimeStartHint string `json:"runtime_start_hint,omitempty"`
	FallbackNotice   string `json:"fallback_notice,omitempty"`
	NotaryState      string `json:"notary_state"`
	NotaryDetail     string `json:"notary_detail"`
}

// RenderStatus writes the workstation readiness view in JSON or styled terminal format.
func (u *UI) RenderStatus(st StatusInfo) error {
	if u.JSONMode {
		raw, err := json.Marshal(st)
		if err != nil {
			return err
		}
		_, err = u.Stdout.Write(append(raw, '\n'))
		return err
	}

	c := u.ColorStdout
	rtBadge := style(c, ansiBold+ansiMint, "RUNNING")
	if !st.RuntimeRunning {
		rtBadge = style(c, ansiBold+ansiRed, "STOPPED")
	}

	fmt.Fprintf(u.Stdout, "%s %s\n",
		style(c, ansiBold+ansiCyan, "SEMEL"),
		style(c, ansiSlate, "workstation status"),
	)
	fmt.Fprintln(u.Stdout, style(c, ansiBorder, "────────────────────────────────────────────────────"))
	label := func(name string) string {
		return style(c, ansiSlate, fmt.Sprintf("%-16s", name))
	}
	fmt.Fprintf(u.Stdout, "  %s %s  %s", label("Runtime"), style(c, ansiViolet+ansiBold, st.Runtime), rtBadge)
	if st.RuntimeVersion != "" {
		fmt.Fprintf(u.Stdout, "  %s", style(c, ansiDim+ansiSlate, "v"+strings.TrimPrefix(st.RuntimeVersion, "v")))
	}
	fmt.Fprintln(u.Stdout)
	fmt.Fprintf(u.Stdout, "  %s %s\n", label("Platform"), style(c, ansiCyan, st.PlatformDefault))
	if st.RosettaAvailable || st.PlatformDefault == "linux/arm64" {
		rosettaText := style(c, ansiSlate, "unavailable")
		if st.RosettaAvailable {
			rosettaText = style(c, ansiMint, "available (linux/amd64)")
		}
		fmt.Fprintf(u.Stdout, "  %s %s\n", label("Rosetta"), rosettaText)
	}
	if st.FallbackNotice != "" {
		fmt.Fprintf(u.Stdout, "  %s %s\n", label("Notice"), style(c, ansiAmber, st.FallbackNotice))
	}
	if !st.RuntimeRunning && st.RuntimeStartHint != "" {
		fmt.Fprintf(u.Stdout, "  %s %s\n", label("Start hint"), style(c, ansiAmber, st.RuntimeStartHint))
	}
	fmt.Fprintf(u.Stdout, "  %s %s  %s\n",
		label("Hardware Notary"),
		style(c, ansiAmber+ansiBold, st.NotaryState),
		style(c, ansiSlate, st.NotaryDetail),
	)
	return nil
}

// ConfigureHelp installs the custom grouped dark/neon help renderer on cmd and its children.
func (u *UI) ConfigureHelp(root *cobra.Command) {
	root.SetHelpFunc(func(cmd *cobra.Command, _ []string) {
		u.RenderHelp(cmd)
	})
}

// RenderHelp writes a clean, grouped help screen respecting TTY/color settings.
func (u *UI) RenderHelp(cmd *cobra.Command) {
	c := u.ColorStdout
	out := u.Stdout

	if cmd.Parent() == nil {
		fmt.Fprintf(out, "%s  %s\n",
			style(c, ansiBold+ansiCyan, "SEMEL"),
			style(c, ansiSlate, "Hermetic local CI execution & hardware attestation"),
		)
		fmt.Fprintln(out, style(c, ansiBorder, "──────────────────────────────────────────────────────────────"))
	} else {
		fmt.Fprintf(out, "%s  %s\n",
			style(c, ansiBold+ansiCyan, cmd.CommandPath()),
			style(c, ansiSlate, cmd.Short),
		)
		fmt.Fprintln(out, style(c, ansiBorder, "──────────────────────────────────────────────────────────────"))
	}

	if cmd.Long != "" {
		fmt.Fprintf(out, "\n%s\n", style(c, ansiWhite, cmd.Long))
	} else if cmd.Short != "" && cmd.Parent() == nil {
		fmt.Fprintf(out, "\n%s\n", style(c, ansiWhite, cmd.Short))
	}

	fmt.Fprintf(out, "\n%s\n  %s\n",
		style(c, ansiBold+ansiViolet, "USAGE"),
		style(c, ansiCyan, cmd.UseLine()),
	)

	if cmd.HasAvailableSubCommands() {
		groups := cmd.Groups()
		if len(groups) > 0 {
			for _, g := range groups {
				var cmds []*cobra.Command
				for _, sub := range cmd.Commands() {
					if sub.IsAvailableCommand() && sub.GroupID == g.ID {
						cmds = append(cmds, sub)
					}
				}
				if len(cmds) == 0 {
					continue
				}
				fmt.Fprintf(out, "\n%s\n", style(c, ansiBold+ansiViolet, strings.ToUpper(g.Title)))
				for _, sub := range cmds {
					fmt.Fprintf(out, "  %s  %s\n",
						style(c, ansiCyan+ansiBold, fmt.Sprintf("%-16s", sub.Name())),
						style(c, ansiWhite, sub.Short),
					)
				}
			}
		}
		var ungrouped []*cobra.Command
		for _, sub := range cmd.Commands() {
			if sub.IsAvailableCommand() && (len(groups) == 0 || sub.GroupID == "") {
				ungrouped = append(ungrouped, sub)
			}
		}
		if len(ungrouped) > 0 {
			title := "COMMANDS"
			if len(groups) > 0 {
				title = "ADDITIONAL COMMANDS"
			}
			fmt.Fprintf(out, "\n%s\n", style(c, ansiBold+ansiViolet, title))
			for _, sub := range ungrouped {
				fmt.Fprintf(out, "  %s  %s\n",
					style(c, ansiCyan+ansiBold, fmt.Sprintf("%-16s", sub.Name())),
					style(c, ansiWhite, sub.Short),
				)
			}
		}
	}

	if cmd.HasAvailableLocalFlags() {
		fmt.Fprintf(out, "\n%s\n", style(c, ansiBold+ansiViolet, "FLAGS"))
		renderFlagSet(out, c, cmd.LocalFlags())
	}
	if cmd.HasAvailableInheritedFlags() {
		fmt.Fprintf(out, "\n%s\n", style(c, ansiBold+ansiViolet, "GLOBAL FLAGS"))
		renderFlagSet(out, c, cmd.InheritedFlags())
	}
	if cmd.Example != "" {
		fmt.Fprintf(out, "\n%s\n", style(c, ansiBold+ansiViolet, "EXAMPLES"))
		for _, line := range strings.Split(strings.TrimRight(cmd.Example, "\n"), "\n") {
			fmt.Fprintf(out, "  %s\n", style(c, ansiSlate, line))
		}
	}
	fmt.Fprintln(out)
}

func renderFlagSet(out io.Writer, color bool, fs *pflag.FlagSet) {
	fs.VisitAll(func(f *pflag.Flag) {
		if f.Hidden {
			return
		}
		var name string
		if f.Shorthand != "" {
			name = fmt.Sprintf("-%s, --%s", f.Shorthand, f.Name)
		} else {
			name = fmt.Sprintf("    --%s", f.Name)
		}
		if f.Value.Type() != "bool" {
			name += " " + f.Value.Type()
		}
		usage := f.Usage
		if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "[]" {
			usage += fmt.Sprintf(" (default %s)", f.DefValue)
		}
		fmt.Fprintf(out, "  %s  %s\n",
			style(color, ansiCyan, fmt.Sprintf("%-26s", name)),
			style(color, ansiWhite, usage),
		)
	})
}

func shortenDigest(image string) string {
	idx := strings.Index(image, "@sha256:")
	if idx == -1 || len(image) <= idx+20 {
		return image
	}
	return image[:idx+20] + "…"
}

func formatBytes(n int64) string {
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case n >= gb:
		return fmt.Sprintf("%.2f GiB", float64(n)/float64(gb))
	case n >= mb:
		return fmt.Sprintf("%.2f MiB", float64(n)/float64(mb))
	case n >= kb:
		return fmt.Sprintf("%.1f KiB", float64(n)/float64(kb))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func wrapLines(text string, width int) []string {
	if width <= 0 || len(text) <= width {
		return []string{text}
	}
	words := strings.Fields(text)
	if len(words) == 0 {
		return []string{""}
	}
	var lines []string
	cur := words[0]
	for _, w := range words[1:] {
		if len(cur)+1+len(w) > width {
			lines = append(lines, cur)
			cur = w
		} else {
			cur += " " + w
		}
	}
	lines = append(lines, cur)
	return lines
}
