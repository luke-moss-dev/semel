package cliui

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/luke-moss-dev/semel/internal/clierr"
	"github.com/luke-moss-dev/semel/pkg/spec"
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

var ansiSeqPattern = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func visibleWidth(s string) int {
	return utf8.RuneCountInString(ansiSeqPattern.ReplaceAllString(s, ""))
}

// renderBox draws a symmetric rounded box with exact left and right borders aligned
// to visible rune width (ignoring ANSI escape codes).
func renderBox(w io.Writer, color bool, borderSeq, titleStyled string, rows []string) {
	innerWidth := 68
	titleW := visibleWidth(titleStyled)
	if minForTitle := titleW + 4; minForTitle > innerWidth {
		innerWidth = minForTitle
	}
	for _, r := range rows {
		if rw := visibleWidth(r); rw > innerWidth {
			innerWidth = rw
		}
	}

	fillDashes := innerWidth + 1 - titleW
	if fillDashes < 2 {
		fillDashes = 2
	}

	top := style(color, borderSeq, "╭─ ") + titleStyled + style(color, borderSeq, " "+strings.Repeat("─", fillDashes)+"╮")
	bot := style(color, borderSeq, "╰"+strings.Repeat("─", innerWidth+4)+"╯")
	bar := style(color, borderSeq, "│")

	fmt.Fprintln(w, top)
	for _, r := range rows {
		pad := innerWidth - visibleWidth(r)
		if pad < 0 {
			pad = 0
		}
		fmt.Fprintf(w, "%s  %s%s  %s\n", bar, r, strings.Repeat(" ", pad), bar)
	}
	fmt.Fprintln(w, bot)
}

// RenderRunHeader writes the pre-execution summary banner to stderr on interactive TTYs
// so container stdout remains cleanly separable.
func (u *UI) RenderRunHeader(h RunHeader) {
	if u.JSONMode || !u.IsTTYStderr {
		return
	}
	c := u.ColorStderr
	title := style(c, ansiBold+ansiCyan, "SEMEL") + style(c, ansiSlate, " · hermetic local run")
	rows := []string{
		fmt.Sprintf("%s %s", style(c, ansiSlate, "image   "), style(c, ansiWhite, shortenDigest(h.ImageDigest))),
		fmt.Sprintf("%s %s   %s %s",
			style(c, ansiSlate, "runtime "),
			style(c, ansiViolet+ansiBold, h.Runtime),
			style(c, ansiSlate, "platform"),
			style(c, ansiCyan, h.Platform),
		),
		fmt.Sprintf("%s %s   %s %s",
			style(c, ansiSlate, "workdir "),
			style(c, ansiWhite, h.Workdir),
			style(c, ansiSlate, "request "),
			style(c, ansiDim+ansiSlate, h.RequestID),
		),
	}
	fmt.Fprintln(u.Stderr)
	renderBox(u.Stderr, c, ansiBorder, title, rows)
	fmt.Fprintln(u.Stderr)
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

// RenderSectionBreak writes a single blank separator line on interactive TTY stderr
// so container output has breathing room below phase lines.
func (u *UI) RenderSectionBreak() {
	if u.JSONMode || !u.IsTTYStderr {
		return
	}
	fmt.Fprintln(u.Stderr)
}

// RenderNotice emits a high-visibility amber callout box on TTY stderr or a single-line
// plain notice on non-TTY stderr. Suppressed in --json mode (carried in RunSummary JSON).
func (u *UI) RenderNotice(title, body string) {
	if u.JSONMode {
		return
	}
	if u.IsTTYStderr {
		c := u.ColorStderr
		titleStyled := style(c, ansiBold+ansiAmber+ansiBgAmber, " "+strings.ToUpper(title)+" ")
		wrapped := wrapLines(body, 66)
		rows := make([]string, 0, len(wrapped))
		for _, line := range wrapped {
			rows = append(rows, style(c, ansiWhite, line))
		}
		fmt.Fprintln(u.Stderr)
		renderBox(u.Stderr, c, ansiAmber, titleStyled, rows)
		fmt.Fprintln(u.Stderr)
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
	SignMs         int64  `json:"sign_ms,omitempty"`
	SessionReused  bool   `json:"session_reused,omitempty"`
	DeviceID       string `json:"device_id,omitempty"`
	ProofPath      string `json:"proof_path,omitempty"`
	DiagnosticHint string `json:"diagnostic_hint,omitempty"`
	FallbackNotice string `json:"fallback_notice,omitempty"`
}

func writeJSONLine(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// RenderRunSummary outputs a structured JSON summary in --json mode, or a scannable
// dark/neon summary card on interactive TTY stderr. On non-TTY non-JSON invocations,
// container stdout/stderr remain clean and untouched.
func (u *UI) RenderRunSummary(s RunSummary) error {
	if u.JSONMode {
		return writeJSONLine(u.Stdout, s)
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

	timingsLine := fmt.Sprintf("%s probe %dms · snapshot %dms · container %dms",
		style(c, ansiSlate, "timings "),
		s.RuntimeProbeMs,
		s.SnapshotMs,
		s.ContainerMs,
	)
	if s.SignMs > 0 || s.SessionReused || s.DeviceID != "" {
		timingsLine += fmt.Sprintf(" · sign %dms", s.SignMs)
		if s.SessionReused {
			timingsLine += " " + style(c, ansiMint, "(session reused)")
		}
	}
	rows := []string{
		fmt.Sprintf("%s %s  %s",
			style(c, ansiSlate, "tree_sha"),
			style(c, ansiCyan+ansiBold, s.TreeSHA),
			style(c, ansiDim+ansiSlate, "("+s.HashAlgorithm+")"),
		),
		fmt.Sprintf("%s %d files · %s   %s %s (%s)",
			style(c, ansiSlate, "snapshot"),
			s.SnapshotFiles,
			formatBytes(s.SnapshotBytes),
			style(c, ansiSlate, "runtime"),
			style(c, ansiViolet, s.Runtime),
			s.Platform,
		),
		timingsLine,
	}
	if s.ProofPath != "" {
		rows = append(rows, fmt.Sprintf("%s %s",
			style(c, ansiSlate, "proof   "),
			style(c, ansiMint, s.ProofPath),
		))
	}
	fmt.Fprintln(u.Stderr)
	renderBox(u.Stderr, c, borderSeq, badge, rows)
	fmt.Fprintln(u.Stderr)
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
	title := style(c, ansiBold+ansiRed+ansiBgRed, " "+env.Code+" ")

	var rows []string
	for _, line := range wrapLines(env.Message, 64) {
		rows = append(rows, style(c, ansiWhite+ansiBold, line))
	}
	if env.Remediation != "" {
		rows = append(rows, "")
		rows = append(rows, style(c, ansiAmber+ansiBold, "Remediation:"))
		for _, line := range wrapLines(env.Remediation, 62) {
			rows = append(rows, "  "+style(c, ansiCyan, line))
		}
	}
	fbText := "allowed"
	fbSeq := ansiMint
	if !env.FallbackAllowed {
		fbText = "denied (hard policy violation)"
		fbSeq = ansiRed + ansiBold
	}
	rows = append(rows, "")
	rows = append(rows, fmt.Sprintf("%s %s   %s %s",
		style(c, ansiSlate, "fallback:"),
		style(c, fbSeq, fbText),
		style(c, ansiSlate, "request:"),
		style(c, ansiDim+ansiSlate, env.RequestID),
	))

	fmt.Fprintln(u.Stderr)
	renderBox(u.Stderr, c, ansiRed, title, rows)
	fmt.Fprintln(u.Stderr)
	return nil
}

// StatusInfo represents runtime and notary readiness for `semel status`.
type StatusInfo struct {
	Runtime           string `json:"runtime"`
	RuntimeRunning    bool   `json:"runtime_running"`
	RuntimeVersion    string `json:"runtime_version,omitempty"`
	RuntimeErrorCode  string `json:"runtime_error_code,omitempty"`
	PlatformDefault   string `json:"platform_default"`
	RosettaAvailable  bool   `json:"rosetta_available"`
	RuntimeStartHint  string `json:"runtime_start_hint,omitempty"`
	FallbackNotice    string `json:"fallback_notice,omitempty"`
	NotaryState       string `json:"notary_state"`
	NotaryDetail      string `json:"notary_detail"`
	NotaryErrorCode   string `json:"notary_error_code,omitempty"`
	NotaryRemediation string `json:"notary_remediation,omitempty"`
	HardwareBackend   string `json:"hardware_backend,omitempty"`
	DeviceID          string `json:"device_id,omitempty"`
	KeyProvisioned    *bool  `json:"key_provisioned,omitempty"`
	SessionID         string `json:"session_id,omitempty"`
	SessionExpiresAt  string `json:"session_expires_at,omitempty"`
	AuthMethod        string `json:"auth_method,omitempty"`
	Simulated         bool   `json:"simulated,omitempty"`
}

// RenderStatus writes the workstation readiness view in JSON or styled terminal format.
func (u *UI) RenderStatus(st StatusInfo) error {
	if u.JSONMode {
		return writeJSONLine(u.Stdout, st)
	}

	c := u.ColorStdout
	rtBadge := style(c, ansiBold+ansiMint, "RUNNING")
	if !st.RuntimeRunning {
		if st.Runtime == "unavailable" {
			rtBadge = style(c, ansiBold+ansiRed, "UNAVAILABLE")
		} else {
			rtBadge = style(c, ansiBold+ansiRed, "STOPPED")
		}
	}

	notarySeq := ansiAmber + ansiBold
	switch strings.ToLower(st.NotaryState) {
	case "active", "hardware_ready":
		notarySeq = ansiMint + ansiBold
	case "unreachable", "error", "tpm_cleared", "tpm_lockout":
		notarySeq = ansiRed + ansiBold
	}

	fmt.Fprintln(u.Stdout)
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
	isMacRuntime := st.Runtime == "apple-container" || st.Runtime == "colima" || st.HardwareBackend == "apple_secure_enclave"
	if st.RosettaAvailable || (isMacRuntime && st.PlatformDefault == "linux/arm64") {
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
		style(c, notarySeq, st.NotaryState),
		style(c, ansiSlate, st.NotaryDetail),
	)
	if st.HardwareBackend != "" {
		fmt.Fprintf(u.Stdout, "  %s %s\n", label("Backend"), style(c, ansiWhite, st.HardwareBackend))
	}
	if st.Simulated {
		fmt.Fprintf(u.Stdout, "  %s %s\n", label("Simulated"), style(c, ansiAmber+ansiBold, "true (CI test emulator only)"))
	}
	if st.DeviceID != "" {
		fmt.Fprintf(u.Stdout, "  %s %s\n", label("Device ID"), style(c, ansiCyan, st.DeviceID))
	}
	if st.SessionID != "" {
		fmt.Fprintf(u.Stdout, "  %s %s\n", label("Session ID"), style(c, ansiWhite, st.SessionID))
	}
	if st.AuthMethod != "" && st.AuthMethod != "none" {
		fmt.Fprintf(u.Stdout, "  %s %s\n", label("Auth method"), style(c, ansiMint, st.AuthMethod))
	}
	if st.SessionExpiresAt != "" {
		fmt.Fprintf(u.Stdout, "  %s %s\n", label("Session expires"), style(c, ansiWhite, st.SessionExpiresAt))
	}
	if st.NotaryErrorCode != "" {
		fmt.Fprintf(u.Stdout, "  %s %s\n", label("Notary code"), style(c, ansiRed, st.NotaryErrorCode))
	}
	if st.NotaryRemediation != "" {
		fmt.Fprintf(u.Stdout, "  %s %s\n", label("Remediation"), style(c, ansiAmber, st.NotaryRemediation))
	}
	fmt.Fprintln(u.Stdout)
	return nil
}

// UnlockInfo carries the unlocked delegated hardware session summary for `semel unlock`.
type UnlockInfo struct {
	SessionState     string `json:"session_state"`
	SessionID        string `json:"session_id,omitempty"`
	DeviceID         string `json:"device_id"`
	IssuedAt         string `json:"issued_at,omitempty"`
	ExpiresAt        string `json:"expires_at,omitempty"`
	AuthMethod       string `json:"auth_method"`
	UnlockDurationMs int64  `json:"unlock_duration_ms"`
}

// RenderUnlock renders the `semel unlock` result in JSON or styled terminal format.
func (u *UI) RenderUnlock(info UnlockInfo) error {
	if u.JSONMode {
		return writeJSONLine(u.Stdout, info)
	}

	c := u.ColorStdout
	label := func(name string) string {
		return style(c, ansiSlate, fmt.Sprintf("%-14s", name))
	}
	fmt.Fprintln(u.Stdout)
	fmt.Fprintf(u.Stdout, "%s %s  %s\n",
		style(c, ansiBold+ansiCyan, "SEMEL"),
		style(c, ansiSlate, "hardware session"),
		style(c, ansiBold+ansiMint, strings.ToUpper(info.SessionState)),
	)
	fmt.Fprintln(u.Stdout, style(c, ansiBorder, "────────────────────────────────────────────────────"))
	fmt.Fprintf(u.Stdout, "  %s %s\n", label("Device ID"), style(c, ansiCyan, info.DeviceID))
	if info.SessionID != "" {
		fmt.Fprintf(u.Stdout, "  %s %s\n", label("Session ID"), style(c, ansiWhite, info.SessionID))
	}
	fmt.Fprintf(u.Stdout, "  %s %s\n", label("Auth method"), style(c, ansiMint, info.AuthMethod))
	if info.ExpiresAt != "" {
		fmt.Fprintf(u.Stdout, "  %s %s\n", label("Expires at"), style(c, ansiWhite, info.ExpiresAt))
	}
	fmt.Fprintf(u.Stdout, "  %s %dms\n", label("Duration"), info.UnlockDurationMs)
	fmt.Fprintln(u.Stdout)
	return nil
}

// LockInfo carries the session revocation result for `semel lock`.
type LockInfo struct {
	Locked           bool   `json:"locked"`
	RevokedSessionID string `json:"revoked_session_id"`
}

// RenderLock renders the `semel lock` result in JSON or styled terminal format.
func (u *UI) RenderLock(info LockInfo) error {
	if u.JSONMode {
		return writeJSONLine(u.Stdout, info)
	}

	c := u.ColorStdout
	fmt.Fprintln(u.Stdout)
	if info.RevokedSessionID != "" {
		fmt.Fprintf(u.Stdout, "%s %s %s\n",
			style(c, ansiBold+ansiCyan, "SEMEL"),
			style(c, ansiBold+ansiAmber, "LOCKED"),
			style(c, ansiSlate, fmt.Sprintf("revoked session %s", info.RevokedSessionID)),
		)
	} else {
		fmt.Fprintf(u.Stdout, "%s %s %s\n",
			style(c, ansiBold+ansiCyan, "SEMEL"),
			style(c, ansiBold+ansiAmber, "LOCKED"),
			style(c, ansiSlate, "no active hardware session to revoke"),
		)
	}
	fmt.Fprintln(u.Stdout)
	return nil
}

// IdentityExportInfo carries exported hardware identity public key material.
type IdentityExportInfo struct {
	DeviceID             string `json:"device_id"`
	HardwareBackend      string `json:"hardware_backend"`
	KeyAlgorithm         string `json:"key_algorithm"`
	RootPublicKeyPEM     string `json:"root_public_key_pem"`
	KeyFingerprintSHA256 string `json:"key_fingerprint_sha256"`
	ProvisionedAt        string `json:"provisioned_at"`
	TPMAttestationKeyPEM string `json:"tpm_attestation_key_pem,omitempty"`
	TPMSKCertifyInfoB64  string `json:"tpm_sk_certify_info_b64,omitempty"`
	TPMSKCertifySigB64   string `json:"tpm_sk_certify_sig_b64,omitempty"`
	TPMEKCertPEM         string `json:"tpm_ek_cert_pem,omitempty"`
	ProvisionDurationMs  int64  `json:"provision_duration_ms"`
}

// RenderIdentityExport writes exported device identity in JSON or plain-text format.
func (u *UI) RenderIdentityExport(info IdentityExportInfo, format string) error {
	if u.JSONMode || format == "json" {
		return writeJSONLine(u.Stdout, info)
	}

	c := u.ColorStdout
	label := func(name string) string {
		return style(c, ansiSlate, fmt.Sprintf("%-14s", name))
	}
	fmt.Fprintln(u.Stdout)
	fmt.Fprintf(u.Stdout, "%s %s\n",
		style(c, ansiBold+ansiCyan, "SEMEL"),
		style(c, ansiSlate, "hardware device identity"),
	)
	fmt.Fprintln(u.Stdout, style(c, ansiBorder, "────────────────────────────────────────────────────"))
	fmt.Fprintf(u.Stdout, "  %s %s\n", label("Device ID"), style(c, ansiCyan, info.DeviceID))
	fmt.Fprintf(u.Stdout, "  %s %s (%s)\n", label("Backend"), style(c, ansiWhite, info.HardwareBackend), info.KeyAlgorithm)
	fmt.Fprintf(u.Stdout, "  %s %s\n", label("Fingerprint"), style(c, ansiMint, info.KeyFingerprintSHA256))
	fmt.Fprintf(u.Stdout, "  %s %s\n", label("Provisioned"), style(c, ansiWhite, info.ProvisionedAt))
	if info.TPMSKCertifyInfoB64 != "" && info.TPMSKCertifySigB64 != "" {
		fmt.Fprintf(u.Stdout, "  %s %s\n", label("SK Certify"), style(c, ansiMint, "present (TPM2_Certify under AK)"))
	}
	fmt.Fprintln(u.Stdout)
	fmt.Fprint(u.Stdout, strings.TrimRight(info.RootPublicKeyPEM, "\n")+"\n")
	if info.TPMAttestationKeyPEM != "" {
		fmt.Fprintln(u.Stdout)
		fmt.Fprintf(u.Stdout, "%s\n", style(c, ansiSlate, "Attestation Key (AK):"))
		fmt.Fprint(u.Stdout, strings.TrimRight(info.TPMAttestationKeyPEM, "\n")+"\n")
	}
	if info.TPMEKCertPEM != "" {
		fmt.Fprintln(u.Stdout)
		fmt.Fprintf(u.Stdout, "%s\n", style(c, ansiSlate, "Endorsement Key Certificate (EK):"))
		fmt.Fprint(u.Stdout, strings.TrimRight(info.TPMEKCertPEM, "\n")+"\n")
	}
	fmt.Fprintln(u.Stdout)
	return nil
}

// SpecHashInfo carries canonical workflow spec hashing results and base-branch
// trust-file readiness diagnostics for `semel spec hash`.
type SpecHashInfo struct {
	RepoRoot   string                   `json:"repo_root"`
	Ref        string                   `json:"ref,omitempty"`
	Source     string                   `json:"source"`
	Report     *spec.ParseReport        `json:"report"`
	TrustRoots spec.TrustRootsReadiness `json:"trust_roots"`
}

// RenderSpecHash renders canonical workflow hashes, coverage summary, and
// trust-file readiness diagnostics in single-line JSON or styled text format.
func (u *UI) RenderSpecHash(info SpecHashInfo) error {
	if u.JSONMode {
		return writeJSONLine(u.Stdout, info)
	}

	c := u.ColorStdout
	label := func(name string) string {
		return style(c, ansiSlate, fmt.Sprintf("%-16s", name))
	}

	fmt.Fprintln(u.Stdout)
	fmt.Fprintf(u.Stdout, "%s %s\n",
		style(c, ansiBold+ansiCyan, "SEMEL"),
		style(c, ansiSlate, "canonical workflow spec & readiness"),
	)
	fmt.Fprintln(u.Stdout, style(c, ansiBorder, "──────────────────────────────────────────────────────────────"))

	fmt.Fprintf(u.Stdout, "  %s %s\n", label("Repository"), style(c, ansiWhite, sanitizeTerminalText(info.RepoRoot)))
	if info.Ref != "" {
		fmt.Fprintf(u.Stdout, "  %s %s %s\n",
			label("Source"),
			style(c, ansiCyan, sanitizeTerminalText(info.Ref)),
			style(c, ansiDim+ansiSlate, "(git ref)"),
		)
	} else {
		fmt.Fprintf(u.Stdout, "  %s %s\n", label("Source"), style(c, ansiWhite, "working tree"))
	}

	if info.Report != nil {
		fmt.Fprintf(u.Stdout, "  %s mode=%s · fallback=%s · registry=%s\n",
			label("Policy"),
			style(c, ansiWhite, sanitizeTerminalText(string(info.Report.PolicyMode))),
			style(c, ansiWhite, sanitizeTerminalText(string(info.Report.FallbackMode))),
			style(c, ansiCyan, sanitizeTerminalText(info.Report.Registry)),
		)
		if info.Report.DispatchWorkflow != "" {
			fmt.Fprintf(u.Stdout, "  %s %s\n", label("Dispatch file"), style(c, ansiWhite, sanitizeTerminalText(info.Report.DispatchWorkflow)))
		}
	}

	trustBadgeSeq := ansiAmber + ansiBold
	switch info.TrustRoots.Status {
	case spec.TrustRootsStatusReady:
		trustBadgeSeq = ansiMint + ansiBold
	case spec.TrustRootsStatusInvalid:
		trustBadgeSeq = ansiRed + ansiBold
	}
	trustPath := sanitizeTerminalText(info.TrustRoots.Path)
	trustDetail := trustPath
	if info.TrustRoots.Organization != "" {
		trustDetail = fmt.Sprintf("%s (org=%s, active=%d, revoked=%d)",
			trustPath,
			sanitizeTerminalText(info.TrustRoots.Organization),
			info.TrustRoots.ActiveDevices,
			info.TrustRoots.RevokedDevices,
		)
	} else if info.TrustRoots.Status == spec.TrustRootsStatusMissing {
		trustDetail = fmt.Sprintf("%s (not found; add enrolled hardware devices on base branch)", trustPath)
	}
	fmt.Fprintf(u.Stdout, "  %s %s  %s\n",
		label("Trust roots"),
		style(c, trustBadgeSeq, strings.ToUpper(sanitizeTerminalText(string(info.TrustRoots.Status)))),
		style(c, ansiSlate, trustDetail),
	)
	if info.TrustRoots.Error != "" {
		fmt.Fprintf(u.Stdout, "  %s %s\n", label("Trust error"), style(c, ansiRed, sanitizeTerminalText(info.TrustRoots.Error)))
	}

	if info.Report != nil {
		s := info.Report.Summary
		prTotal, prTier1A, prTier1B, prHosted := 0, 0, 0, 0
		for _, job := range info.Report.Jobs {
			if job.Triggers.PullRequest != nil && job.Triggers.PullRequest.Enabled {
				prTotal++
				switch job.SecretTier {
				case spec.SecretTier1A:
					prTier1A++
				case spec.SecretTier1B:
					prTier1B++
				default:
					prHosted++
				}
			}
		}
		nonPRTotal := s.TotalJobs - prTotal
		if nonPRTotal > 0 {
			fmt.Fprintf(u.Stdout, "  %s %d total (%d PR · %d non-PR) · %s · %s · %s\n",
				label("Coverage"),
				s.TotalJobs,
				prTotal,
				nonPRTotal,
				style(c, ansiMint, fmt.Sprintf("%d Tier-1A", s.EligibleTier1A)),
				style(c, ansiCyan, fmt.Sprintf("%d Tier-1B", s.EligibleTier1B)),
				style(c, ansiAmber, fmt.Sprintf("%d Hosted-Only", s.HostedOnly)),
			)
			if prTotal > 0 {
				fmt.Fprintf(u.Stdout, "  %s %d/%d PR jobs eligible (%s · %s · %s)\n",
					label("PR coverage"),
					prTier1A+prTier1B,
					prTotal,
					style(c, ansiMint, fmt.Sprintf("%d Tier-1A", prTier1A)),
					style(c, ansiCyan, fmt.Sprintf("%d Tier-1B", prTier1B)),
					style(c, ansiAmber, fmt.Sprintf("%d Hosted-Only", prHosted)),
				)
			}
		} else {
			fmt.Fprintf(u.Stdout, "  %s %d total · %s · %s · %s\n",
				label("Coverage"),
				s.TotalJobs,
				style(c, ansiMint, fmt.Sprintf("%d Tier-1A", s.EligibleTier1A)),
				style(c, ansiCyan, fmt.Sprintf("%d Tier-1B", s.EligibleTier1B)),
				style(c, ansiAmber, fmt.Sprintf("%d Hosted-Only", s.HostedOnly)),
			)
		}

		if len(info.Report.Jobs) == 0 {
			fmt.Fprintln(u.Stdout)
			fmt.Fprintf(u.Stdout, "  %s\n", style(c, ansiSlate, "No workflow jobs found under .github/workflows/*.y(a)ml."))
		} else {
			fmt.Fprintln(u.Stdout)
			fmt.Fprintf(u.Stdout, "%s\n", style(c, ansiBold+ansiViolet, "JOBS"))
			for _, job := range info.Report.Jobs {
				tierSeq := ansiAmber + ansiBold
				switch job.SecretTier {
				case spec.SecretTier1A:
					tierSeq = ansiMint + ansiBold
				case spec.SecretTier1B:
					tierSeq = ansiCyan + ansiBold
				}
				jobTitle := fmt.Sprintf("%s :: %s", sanitizeTerminalText(job.WorkflowPath), sanitizeTerminalText(job.JobID))
				if job.MatrixLabel != "" {
					jobTitle += fmt.Sprintf(" (%s)", sanitizeTerminalText(job.MatrixLabel))
				}
				fmt.Fprintf(u.Stdout, "  %s  %s\n",
					style(c, tierSeq, fmt.Sprintf("%-11s", sanitizeTerminalText(string(job.SecretTier)))),
					style(c, ansiWhite+ansiBold, jobTitle),
				)
				if job.CheckRunName != "" {
					fmt.Fprintf(u.Stdout, "               %s %s\n",
						style(c, ansiSlate, "check "),
						style(c, ansiCyan, sanitizeTerminalText(job.CheckRunName)),
					)
				}
				if job.CISpecHash != "" {
					fmt.Fprintf(u.Stdout, "               %s %s\n",
						style(c, ansiSlate, "hash  "),
						style(c, ansiWhite, sanitizeTerminalText(job.CISpecHash)),
					)
				}
				if job.ImageDigest != "" {
					fmt.Fprintf(u.Stdout, "               %s %s\n",
						style(c, ansiSlate, "image "),
						style(c, ansiDim+ansiSlate, shortenDigest(sanitizeTerminalText(job.ImageDigest))),
					)
				}
				if trig := formatTriggersSummary(job.Triggers); trig != "" {
					fmt.Fprintf(u.Stdout, "               %s %s\n",
						style(c, ansiSlate, "on    "),
						style(c, ansiDim+ansiSlate, trig),
					)
				}
				if job.JobCondition != "" {
					fmt.Fprintf(u.Stdout, "               %s %s\n",
						style(c, ansiSlate, "if    "),
						style(c, ansiDim+ansiSlate, sanitizeTerminalText(job.JobCondition)),
					)
				}
				if len(job.Reasons) > 0 {
					sanitizedReasons := make([]string, len(job.Reasons))
					for i, r := range job.Reasons {
						sanitizedReasons[i] = sanitizeTerminalText(r)
					}
					fmt.Fprintf(u.Stdout, "               %s %s\n",
						style(c, ansiSlate, "reason"),
						style(c, ansiAmber, strings.Join(sanitizedReasons, ", ")),
					)
				}
			}
		}
	}

	fmt.Fprintln(u.Stdout)
	return nil
}

// sanitizeTerminalText removes ASCII and Unicode C1 control characters from
// untrusted repository strings before rendering to terminal stdout, preventing
// ANSI escape or terminal-control injection.
func sanitizeTerminalText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func formatTriggersSummary(t spec.WorkflowTriggers) string {
	var parts []string
	if t.PullRequest != nil && t.PullRequest.Enabled {
		parts = append(parts, "pull_request")
	}
	if t.WorkflowDispatch != nil && t.WorkflowDispatch.Enabled {
		if t.WorkflowDispatch.HasSemelInputs {
			parts = append(parts, "workflow_dispatch(semel)")
		} else {
			parts = append(parts, "workflow_dispatch")
		}
	}
	return strings.Join(parts, ", ")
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
