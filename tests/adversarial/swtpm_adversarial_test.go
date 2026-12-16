//go:build semel_ci_swtpm

package adversarial

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luke-moss-dev/semel/pkg/attest"
	"github.com/luke-moss-dev/semel/pkg/notaryipc"
	"github.com/luke-moss-dev/semel/pkg/sandbox"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestAdversarialSWTPMRealNotaryBundlesQuotesAndProdRejection(t *testing.T) {
	swtpmBin, err := exec.LookPath("swtpm")
	if err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("swtpm binary is required in CI: %v", err)
		}
		t.Skipf("swtpm not installed locally: %v", err)
	}

	root := repoRootFromTests(t)
	tmpDir, err := os.MkdirTemp("/tmp", "semel-adv-swtpm-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })

	// 1. Build CI-tagged semel-notary-linux, production semel-notary-linux, and proxy-fixture.
	ciNotaryBin := filepath.Join(tmpDir, "semel-notary-linux-ci")
	buildCI := exec.Command("go", "build", "-tags", "semel_ci_swtpm", "-o", ciNotaryBin, "./cmd/semel-notary-linux")
	buildCI.Dir = root
	if out, err := buildCI.CombinedOutput(); err != nil {
		t.Fatalf("build CI notary binary: %v\n%s", err, string(out))
	}

	prodNotaryBin := filepath.Join(tmpDir, "semel-notary-linux-prod")
	buildProd := exec.Command("go", "build", "-o", prodNotaryBin, "./cmd/semel-notary-linux")
	buildProd.Dir = root
	if out, err := buildProd.CombinedOutput(); err != nil {
		t.Fatalf("build prod notary binary: %v\n%s", err, string(out))
	}

	proxyFixtureBin := filepath.Join(tmpDir, "semel-proxy-fixture")
	buildProxy := exec.Command("go", "build", "-o", proxyFixtureBin, "./tests/adversarial/cmd/proxy-fixture")
	buildProxy.Dir = root
	if out, err := buildProxy.CombinedOutput(); err != nil {
		t.Fatalf("build proxy-fixture binary: %v\n%s", err, string(out))
	}

	// Production binary must refuse --swtpm-socket (unknown flag) and have zero swtpm symbols.
	if out, err := exec.Command(prodNotaryBin, "--swtpm-socket", "/tmp/nonexistent.sock").CombinedOutput(); err == nil {
		t.Fatalf("ADVERSARIAL VIOLATION: production binary accepted --swtpm-socket flag:\n%s", string(out))
	}
	nmOut, err := exec.Command("go", "tool", "nm", prodNotaryBin).CombinedOutput()
	if err != nil {
		t.Fatalf("go tool nm prod binary: %v", err)
	}
	if strings.Contains(strings.ToLower(string(nmOut)), "swtpm") {
		t.Fatalf("ADVERSARIAL VIOLATION: production binary contains swtpm symbols")
	}

	// 2. Start real swtpm TPM 2.0 emulator and CI semel-notary-linux daemon.
	tpmStateDir := filepath.Join(tmpDir, "tpmstate")
	if err := os.MkdirAll(tpmStateDir, 0o700); err != nil {
		t.Fatalf("MkdirAll tpmstate: %v", err)
	}
	swtpmSock := filepath.Join(tmpDir, "swtpm.sock")
	notarySock := filepath.Join(tmpDir, "notary.sock")
	statePath := filepath.Join(tmpDir, "state.json")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	swtpmCmd := exec.CommandContext(ctx, swtpmBin,
		"socket", "--tpm2",
		"--tpmstate", "dir="+tpmStateDir,
		"--server", "type=unixio,path="+swtpmSock,
		"--flags", "not-need-init,startup-clear",
	)
	if err := swtpmCmd.Start(); err != nil {
		t.Fatalf("start swtpm: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = swtpmCmd.Wait()
	})
	waitForSocket(t, swtpmSock)

	notaryCmd := exec.CommandContext(ctx, ciNotaryBin,
		"--socket", notarySock,
		"--state", statePath,
		"--socket-mode", "0660",
		"--swtpm-socket", swtpmSock,
	)
	var notaryErr syncBuffer
	notaryCmd.Stderr = &notaryErr
	if err := notaryCmd.Start(); err != nil {
		t.Fatalf("start semel-notary-linux-ci: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = notaryCmd.Wait()
	})
	waitForSocket(t, notarySock)

	client := notaryipc.NewUnixClient(notarySock)

	// 3. ExportIdentity and parse SK + AK public keys.
	exp, err := client.ExportIdentity(ctx, notaryipc.ExportIdentityParams{AutoProvision: notaryipc.BoolPtr(true)})
	if err != nil {
		t.Fatalf("ExportIdentity failed: %v (notary stderr=%s)", err, notaryErr.String())
	}
	skPub, skSPKI, err := attest.ParsePublicKeyPEM(exp.RootPublicKeyPEM)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM(SK): %v", err)
	}
	skFP := attest.SPKIFingerprint(skSPKI)
	akPub, _, err := attest.ParsePublicKeyPEM(exp.TPMAttestationKeyPEM)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM(AK): %v", err)
	}

	// 4. Real GitSnapshotter + spoofed git config + live swtpm SignProofBundle + WriteProofBundleAtomicUnderRoot.
	repoDir := t.TempDir()
	for _, a := range [][]string{
		{"init", "-q", "-b", "main"},
		{"config", "user.name", "Spoofed Admin"},
		{"config", "user.email", "admin@spoofed.example"},
		{"config", "commit.gpgsign", "false"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", repoDir}, a...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", a, err, string(out))
		}
	}
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	if out, err := exec.Command("git", "-C", repoDir, "add", "-A").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v\n%s", err, string(out))
	}
	if out, err := exec.Command("git", "-C", repoDir, "commit", "-q", "-m", "init").CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v\n%s", err, string(out))
	}

	snapStream, err := sandbox.NewGitSnapshotter().Capture(ctx, repoDir, sandbox.SnapshotOptions{})
	if err != nil {
		t.Fatalf("GitSnapshotter.Capture: %v", err)
	}
	_, _ = io.Copy(io.Discard, snapStream.TarStream)
	_ = snapStream.TarStream.Close()
	snapDigest, err := snapStream.Result()
	if err != nil {
		t.Fatalf("GitSnapshotter.Result: %v", err)
	}

	now := time.Now().UTC()
	signRes, err := client.SignProofBundle(ctx, notaryipc.SignProofBundleParams{
		StatementInput: notaryipc.StatementInput{
			TreeSHA:             snapDigest.TreeSHA,
			TreeHashAlgorithm:   snapDigest.HashAlgorithm,
			CISpecHash:          advSpecHash,
			ContainerDigest:     advImageDig,
			ContainerPlatform:   "linux/amd64",
			SecretTier:          "Tier-1A",
			AgentHarnessID:      "cli",
			RuntimeDriver:       "linux-docker",
			ExecutionStartedAt:  now.Add(-10 * time.Second).Format(time.RFC3339),
			ExecutionFinishedAt: now.Add(-1 * time.Second).Format(time.RFC3339),
			ExitCode:            0,
		},
	})
	if err != nil {
		t.Fatalf("SignProofBundle failed: %v", err)
	}

	bundleBytes, err := json.Marshal(signRes.DSSEEnvelope)
	if err != nil {
		t.Fatalf("marshal DSSE envelope: %v", err)
	}

	defaultDest, err := attest.DefaultProofPath(repoDir, snapDigest.TreeSHA)
	if err != nil {
		t.Fatalf("DefaultProofPath: %v", err)
	}
	writtenPath, err := attest.WriteProofBundleAtomicUnderRoot(repoDir, defaultDest, bundleBytes)
	if err != nil {
		t.Fatalf("WriteProofBundleAtomicUnderRoot: %v", err)
	}
	diskBytes, err := os.ReadFile(writtenPath)
	if err != nil {
		t.Fatalf("ReadFile persisted swtpm bundle: %v", err)
	}

	// Production VerifyOffline MUST reject swtpm-signed bundle (simulated manufacturer, e.g. IBM\x00 / SWTP).
	if _, err := attest.VerifyOffline(diskBytes, skPub, time.Now().UTC()); err == nil {
		t.Fatalf("ADVERSARIAL BYPASS: production VerifyOffline accepted swtpm-signed Proof Bundle")
	}

	// CI test mode VerifyOfflineWithOptions(AllowSimulatedTPM=true) + Draft 2020-12 + go-securesystemslib MUST pass.
	verified, err := attest.VerifyOfflineWithOptions(diskBytes, skPub, time.Now().UTC(), attest.VerifyOptions{AllowSimulatedTPM: true})
	if err != nil {
		t.Fatalf("VerifyOfflineWithOptions(AllowSimulatedTPM=true) failed on real swtpm bundle: %v", err)
	}
	if verified.TreeSHA != snapDigest.TreeSHA {
		t.Fatalf("persisted bundle tree_sha %q != snapshot %q", verified.TreeSHA, snapDigest.TreeSHA)
	}
	if verified.Statement.Predicate.Identity.HumanIdentity != "unenrolled:"+exp.DeviceID {
		t.Fatalf("expected notary-owned human_identity ignoring spoofed git config, got %q", verified.Statement.Predicate.Identity.HumanIdentity)
	}
	assertProofSchemaAndInterop(t, diskBytes, skPub, skFP)

	// Non-zero exit code refused by live daemon.
	if _, err := client.SignProofBundle(ctx, notaryipc.SignProofBundleParams{
		StatementInput: notaryipc.StatementInput{
			TreeSHA:             snapDigest.TreeSHA,
			TreeHashAlgorithm:   snapDigest.HashAlgorithm,
			CISpecHash:          advSpecHash,
			ContainerDigest:     advImageDig,
			ContainerPlatform:   "linux/amd64",
			SecretTier:          "Tier-1A",
			AgentHarnessID:      "cli",
			RuntimeDriver:       "linux-docker",
			ExecutionStartedAt:  now.Add(-10 * time.Second).Format(time.RFC3339),
			ExecutionFinishedAt: now.Add(-1 * time.Second).Format(time.RFC3339),
			ExitCode:            1,
		},
	}); err == nil {
		t.Fatalf("ADVERSARIAL BYPASS: live daemon accepted exit_code=1")
	}

	// 5. Execute proxy-fixture binary against live swtpm notary via SEMEL_NOTARY_SOCKET and verify tier1b_lease quote.
	nonce := bytes.Repeat([]byte{0x3c}, 32)
	nonceB64 := notaryipc.EncodeBase64(nonce)

	proxyCmd := exec.CommandContext(ctx, proxyFixtureBin,
		"--nonce-b64", nonceB64,
		"--purpose", notaryipc.QuotePurposeTier1BLease,
		"--spec-hash", advSpecHash,
		"--pcrs", "0,1,2,3,4,5,6,7,8,9",
	)
	proxyCmd.Env = append(os.Environ(), "SEMEL_NOTARY_SOCKET="+notarySock)
	var proxyOut, proxyErr bytes.Buffer
	proxyCmd.Stdout = &proxyOut
	proxyCmd.Stderr = &proxyErr
	if err := proxyCmd.Run(); err != nil {
		t.Fatalf("proxy-fixture failed: %v (stderr=%s)", err, proxyErr.String())
	}
	tenPCRs := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	if _, err := attest.VerifyHardwareQuote(bytes.TrimSpace(proxyOut.Bytes()), akPub, attest.QuoteVerifyOptions{
		Now:                time.Now().UTC(),
		ExpectedNonce:      nonce,
		ExpectedPurpose:    attest.QuotePurposeTier1BLease,
		ExpectedCISpecHash: advSpecHash,
		ExpectedDeviceID:   exp.DeviceID,
		ExpectedPCRs:       tenPCRs,
	}); err != nil {
		t.Fatalf("VerifyHardwareQuote on proxy-fixture tier1b_lease quote failed: %v", err)
	}

	// Also verify direct device_enrollment quote and tampered PCR rejection.
	enrollQuote, err := client.SignHardwareQuote(ctx, notaryipc.SignHardwareQuoteParams{
		NonceB64: nonceB64,
		Purpose:  notaryipc.QuotePurposeDeviceEnrollment,
	})
	if err != nil {
		t.Fatalf("SignHardwareQuote(device_enrollment) failed: %v", err)
	}
	enrollJSON, _ := json.Marshal(enrollQuote)
	if _, err := attest.VerifyHardwareQuote(enrollJSON, akPub, attest.QuoteVerifyOptions{
		Now:              time.Now().UTC(),
		ExpectedNonce:    nonce,
		ExpectedPurpose:  attest.QuotePurposeDeviceEnrollment,
		ExpectedDeviceID: exp.DeviceID,
		ExpectedPCRs:     []int{0, 7},
	}); err != nil {
		t.Fatalf("VerifyHardwareQuote(real swtpm device_enrollment) failed: %v", err)
	}

	var leaseQuote attest.HardwareQuote
	if err := json.Unmarshal(bytes.TrimSpace(proxyOut.Bytes()), &leaseQuote); err != nil {
		t.Fatalf("unmarshal proxy-fixture quote: %v", err)
	}
	tamperedQuote := leaseQuote
	tamperedQuote.TPMPCRValues = map[string]string{}
	for k, v := range leaseQuote.TPMPCRValues {
		tamperedQuote.TPMPCRValues[k] = v
	}
	tamperedQuote.TPMPCRValues["0"] = strings.Repeat("f", 64)
	tamperedJSON, _ := json.Marshal(tamperedQuote)
	if _, err := attest.VerifyHardwareQuote(tamperedJSON, akPub, attest.QuoteVerifyOptions{
		Now:           time.Now().UTC(),
		ExpectedNonce: nonce,
	}); err == nil {
		t.Fatalf("ADVERSARIAL BYPASS: tampered PCR value on real swtpm quote accepted")
	}

	// Raw frame with explicit `"ci_spec_hash": ""` on device_enrollment must be rejected by live daemon.
	rawConn, err := net.DialTimeout("unix", notarySock, 2*time.Second)
	if err != nil {
		t.Fatalf("dial notary unix socket: %v", err)
	}
	defer func() { _ = rawConn.Close() }()
	reqID := notaryipc.NewRequestID()
	badFrame := []byte(`{"protocol_version":1,"request_id":"` + reqID + `","method":"SignHardwareQuote","params":{"nonce_b64":"` + nonceB64 + `","purpose":"device_enrollment","ci_spec_hash":""}}`)
	if err := notaryipc.WriteFrame(rawConn, badFrame); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	replyBytes, err := notaryipc.ReadFrame(rawConn)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	var resp notaryipc.ResponseEnvelope
	if err := json.Unmarshal(replyBytes, &resp); err != nil {
		t.Fatalf("unmarshal raw response: %v", err)
	}
	if resp.OK || resp.Error == nil || resp.Error.Code != notaryipc.CodeInvalidRequest || resp.Error.FallbackAllowed {
		t.Fatalf("ADVERSARIAL BYPASS: explicit empty ci_spec_hash on device_enrollment accepted: %+v", resp)
	}

	_, qerr := client.SignHardwareQuote(ctx, notaryipc.SignHardwareQuoteParams{
		NonceB64: nonceB64,
		Purpose:  notaryipc.QuotePurposeTier1BLease,
	})
	var rpcErr *notaryipc.RPCError
	if !errors.As(qerr, &rpcErr) || rpcErr.Code != notaryipc.CodeInvalidRequest {
		t.Fatalf("expected %s for tier1b_lease without ci_spec_hash, got %v", notaryipc.CodeInvalidRequest, qerr)
	}
}

func waitForSocket(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if fi, err := os.Stat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("unix socket %s did not appear before timeout", path)
}
