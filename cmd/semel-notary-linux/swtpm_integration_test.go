//go:build semel_ci_swtpm

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/luke-moss-dev/semel/pkg/notaryipc"
)

type swtpmSyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *swtpmSyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *swtpmSyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func startSWTPMSocket(t *testing.T) (string, func()) {
	t.Helper()
	swtpmBin, err := exec.LookPath("swtpm")
	if err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("swtpm binary is required in CI: %v", err)
		}
		t.Skipf("swtpm not installed locally; skipping real-TPM integration test: %v", err)
	}

	dir, err := os.MkdirTemp("/tmp", "semel-swtpm-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	stateDir := filepath.Join(dir, "tpmstate")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("MkdirAll: %v", err)
	}
	sockPath := filepath.Join(dir, "swtpm.sock")

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, swtpmBin,
		"socket",
		"--tpm2",
		"--tpmstate", "dir="+stateDir,
		"--server", "type=unixio,path="+sockPath,
		"--flags", "not-need-init,startup-clear",
	)
	var outBuf swtpmSyncBuffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Start(); err != nil {
		cancel()
		_ = os.RemoveAll(dir)
		t.Fatalf("start swtpm: %v", err)
	}

	cleanup := func() {
		cancel()
		_ = cmd.Wait()
		_ = os.RemoveAll(dir)
	}
	t.Cleanup(cleanup)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if fi, err := os.Stat(sockPath); err == nil && fi.Mode()&os.ModeSocket != 0 {
			return sockPath, cleanup
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("swtpm socket %s did not become ready: %s", sockPath, outBuf.String())
	return "", cleanup
}

func sendRawDictionaryAttackParams(t transport.TPM, maxTries, recoveryTime, lockoutRecovery uint32) error {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, uint16(tpm2.TPMSTSessions))
	_ = binary.Write(&buf, binary.BigEndian, uint32(39))
	_ = binary.Write(&buf, binary.BigEndian, uint32(tpm2.TPMCCDictionaryAttackParameters))
	_ = binary.Write(&buf, binary.BigEndian, uint32(tpm2.TPMRHLockout))
	_ = binary.Write(&buf, binary.BigEndian, uint32(9))
	_ = binary.Write(&buf, binary.BigEndian, uint32(tpm2.TPMRSPW))
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))
	_ = binary.Write(&buf, binary.BigEndian, uint8(0))
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))
	_ = binary.Write(&buf, binary.BigEndian, maxTries)
	_ = binary.Write(&buf, binary.BigEndian, recoveryTime)
	_ = binary.Write(&buf, binary.BigEndian, lockoutRecovery)

	rsp, err := t.Send(buf.Bytes())
	if err != nil {
		return err
	}
	if len(rsp) < 10 {
		return fmt.Errorf("short TPM response (%d bytes)", len(rsp))
	}
	if rc := binary.BigEndian.Uint32(rsp[6:10]); rc != 0 {
		return tpm2.TPMRC(rc)
	}
	return nil
}

func sendRawDictionaryAttackLockReset(t transport.TPM) error {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, uint16(tpm2.TPMSTSessions))
	_ = binary.Write(&buf, binary.BigEndian, uint32(27))
	_ = binary.Write(&buf, binary.BigEndian, uint32(tpm2.TPMCCDictionaryAttackLockReset))
	_ = binary.Write(&buf, binary.BigEndian, uint32(tpm2.TPMRHLockout))
	_ = binary.Write(&buf, binary.BigEndian, uint32(9))
	_ = binary.Write(&buf, binary.BigEndian, uint32(tpm2.TPMRSPW))
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))
	_ = binary.Write(&buf, binary.BigEndian, uint8(0))
	_ = binary.Write(&buf, binary.BigEndian, uint16(0))

	rsp, err := t.Send(buf.Bytes())
	if err != nil {
		return err
	}
	if len(rsp) < 10 {
		return fmt.Errorf("short TPM response (%d bytes)", len(rsp))
	}
	if rc := binary.BigEndian.Uint32(rsp[6:10]); rc != 0 {
		return tpm2.TPMRC(rc)
	}
	return nil
}

func TestSWTPMEndToEndLifecycle(t *testing.T) {
	swtpmSock, _ := startSWTPMSocket(t)

	drv := NewTPMDriver(func() (transport.TPMCloser, error) {
		return openSWTPMTransport(swtpmSock)
	})
	defer func() { _ = drv.Close() }()

	tmpDir, err := os.MkdirTemp("/tmp", "semel-e2e-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })

	statePath := filepath.Join(tmpDir, "state.json")
	notarySock := filepath.Join(tmpDir, "notary.sock")

	var auditLog swtpmSyncBuffer
	logger := slog.New(slog.NewJSONHandler(&auditLog, nil))

	svc := NewService(drv, NewStateStore(statePath), time.Now, logger)
	srv := NewServer(ServerConfig{
		SocketPath: notarySock,
		SocketMode: 0o660,
		Service:    svc,
		Logger:     logger,
	})
	if err := srv.Listen(); err != nil {
		t.Fatalf("server listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-srvDone
	})

	client := notaryipc.NewUnixClient(notarySock)

	// 1. Fresh swtpm starts unprovisioned and reports simulated=true.
	st, err := client.GetStatus(ctx)
	if err != nil {
		t.Fatalf("GetStatus failed: %v", err)
	}
	if st.Platform != "linux" || st.HardwareBackend != notaryipc.BackendLinuxTPM2 || st.SessionState != notaryipc.SessionStateUnprovisioned || !st.Simulated {
		t.Fatalf("unexpected initial status: %+v", st)
	}

	// 2. First ExportIdentity provisions persistent SK (0x81008101) + AK (0x81008102) and runs TPM2_Certify.
	exp, err := client.ExportIdentity(ctx, notaryipc.ExportIdentityParams{AutoProvision: notaryipc.BoolPtr(true)})
	if err != nil {
		t.Fatalf("ExportIdentity failed: %v", err)
	}
	if !notaryipc.IsValidDeviceID(exp.DeviceID) || exp.TPMAttestationKeyPEM == "" || exp.TPMSKCertifyInfoB64 == "" || exp.TPMSKCertifySigB64 == "" {
		t.Fatalf("incomplete ExportIdentity result: %+v", exp)
	}

	// Verify idempotent second ExportIdentity returns identical identity with ProvisionDurationMs == 0.
	exp2, err := client.ExportIdentity(ctx, notaryipc.ExportIdentityParams{AutoProvision: notaryipc.BoolPtr(true)})
	if err != nil {
		t.Fatalf("second ExportIdentity failed: %v", err)
	}
	if exp2.DeviceID != exp.DeviceID || exp2.KeyFingerprintSHA256 != exp.KeyFingerprintSHA256 || exp2.ProvisionDurationMs != 0 {
		t.Fatalf("second ExportIdentity was not idempotent: got %+v vs %+v", exp2, exp)
	}

	// Inspect persistent SK and AK ObjectAttributes directly via TPM2_ReadPublic.
	drv.mu.Lock()
	rawTPM, err := drv.ensureOpenLocked()
	if err != nil {
		drv.mu.Unlock()
		t.Fatalf("ensureOpenLocked: %v", err)
	}
	skPubRsp, err := tpm2.ReadPublic{ObjectHandle: tpm2.TPMHandle(DefaultSKHandle)}.Execute(rawTPM)
	if err != nil {
		drv.mu.Unlock()
		t.Fatalf("TPM2_ReadPublic SK: %v", err)
	}
	akPubRsp, err := tpm2.ReadPublic{ObjectHandle: tpm2.TPMHandle(DefaultAKHandle)}.Execute(rawTPM)
	drv.mu.Unlock()
	if err != nil {
		t.Fatalf("TPM2_ReadPublic AK: %v", err)
	}

	skPubArea, err := skPubRsp.OutPublic.Contents()
	if err != nil {
		t.Fatalf("SK OutPublic.Contents: %v", err)
	}
	if !skPubArea.ObjectAttributes.FixedTPM || !skPubArea.ObjectAttributes.FixedParent ||
		!skPubArea.ObjectAttributes.SensitiveDataOrigin || !skPubArea.ObjectAttributes.SignEncrypt ||
		skPubArea.ObjectAttributes.Restricted {
		t.Fatalf("unexpected SK ObjectAttributes: %+v", skPubArea.ObjectAttributes)
	}
	akPubArea, err := akPubRsp.OutPublic.Contents()
	if err != nil {
		t.Fatalf("AK OutPublic.Contents: %v", err)
	}
	if !akPubArea.ObjectAttributes.FixedTPM || !akPubArea.ObjectAttributes.FixedParent ||
		!akPubArea.ObjectAttributes.SensitiveDataOrigin || !akPubArea.ObjectAttributes.SignEncrypt ||
		!akPubArea.ObjectAttributes.Restricted {
		t.Fatalf("unexpected AK ObjectAttributes: %+v", akPubArea.ObjectAttributes)
	}

	// Verify TPM2_Certify TPMS_ATTEST Magic, Type, certified SK Name, and ECDSA signature under AK.
	akPub := parseECDSAPublicKeyPEM(t, exp.TPMAttestationKeyPEM)
	skPub := parseECDSAPublicKeyPEM(t, exp.RootPublicKeyPEM)

	certifyBytes, err := notaryipc.DecodeBase64Strict(exp.TPMSKCertifyInfoB64)
	if err != nil {
		t.Fatalf("decode certify info: %v", err)
	}
	certifyAttest, err := tpm2.Unmarshal[tpm2.TPMSAttest](certifyBytes)
	if err != nil {
		t.Fatalf("unmarshal TPMS_ATTEST certify: %v", err)
	}
	if certifyAttest.Magic != tpm2.TPMGeneratedValue {
		t.Fatalf("expected TPM_GENERATED_VALUE, got 0x%08x", uint32(certifyAttest.Magic))
	}
	if certifyAttest.Type != tpm2.TPMSTAttestCertify {
		t.Fatalf("expected TPM_ST_ATTEST_CERTIFY, got %v", certifyAttest.Type)
	}
	certInfo, err := certifyAttest.Attested.Certify()
	if err != nil {
		t.Fatalf("extract TPMS_CERTIFY_INFO: %v", err)
	}
	if !bytes.Equal(certInfo.Name.Buffer, skPubRsp.Name.Buffer) {
		t.Fatalf("certified SK Name mismatch: got %x, want %x", certInfo.Name.Buffer, skPubRsp.Name.Buffer)
	}
	certifySig, err := notaryipc.DecodeBase64Strict(exp.TPMSKCertifySigB64)
	if err != nil {
		t.Fatalf("decode certify sig: %v", err)
	}
	certifyDigest := sha256.Sum256(certifyBytes)
	if !ecdsa.VerifyASN1(akPub, certifyDigest[:], certifySig) {
		t.Fatalf("TPM2_Certify ECDSA verification failed under AK")
	}

	// Verify state.json exists with mode 0600.
	fi, err := os.Lstat(statePath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 state.json, got info=%v err=%v", fi, err)
	}

	// 3. UnlockSession returns hardware_ready + tpm_hardware.
	un, err := client.UnlockSession(ctx, notaryipc.UnlockSessionParams{TTLSeconds: 14400})
	if err != nil || un.SessionState != notaryipc.SessionStateHardwareReady || un.AuthMethod != notaryipc.AuthMethodTPMHardware || un.SessionID != "" {
		t.Fatalf("unexpected UnlockSession: un=%+v err=%v", un, err)
	}

	// 4. SignProofBundle produces a crypto/ecdsa-verifiable linux_tpm2_v1 DSSE envelope.
	sp, err := client.SignProofBundle(ctx, validSignProofParams())
	if err != nil {
		t.Fatalf("SignProofBundle failed: %v", err)
	}
	stmtBytes, err := notaryipc.DecodeBase64Strict(sp.DSSEEnvelope.Payload)
	if err != nil {
		t.Fatalf("decode DSSE payload: %v", err)
	}
	var stmt notaryipc.InTotoStatement
	if err := json.Unmarshal(stmtBytes, &stmt); err != nil {
		t.Fatalf("unmarshal in-toto statement: %v", err)
	}
	if stmt.Predicate.Hardware.AttestationFormat != notaryipc.AttestationFormatLinuxTPM2 ||
		stmt.Predicate.Hardware.RootKeyFingerprint != exp.KeyFingerprintSHA256 ||
		stmt.Predicate.Hardware.TPM2Evidence == nil {
		t.Fatalf("unexpected hardware predicate: %+v", stmt.Predicate.Hardware)
	}
	sigDER, err := notaryipc.DecodeBase64Strict(sp.DSSEEnvelope.Signatures[0].Sig)
	if err != nil {
		t.Fatalf("decode DSSE sig: %v", err)
	}
	pae := notaryipc.DSSEPAE(notaryipc.DSSEPayloadTypeInToto, stmtBytes)
	paeDigest := sha256.Sum256(pae)
	if !ecdsa.VerifyASN1(skPub, paeDigest[:], sigDER) {
		t.Fatalf("DSSE proof signature failed Go crypto/ecdsa verification under SK")
	}

	// 5. SignHardwareQuote with >8 PCRs (0..9) verifies pagination, 32-byte QualifyingData,
	//    AK ECDSA signature, and SHA256(concat(ordered PCR digests)) == PCRDigest.
	nonce := bytes.Repeat([]byte{0x5a}, 32)
	nonceB64 := notaryipc.EncodeBase64(nonce)
	specHash := "sha256:" + strings.Repeat("f", 64)
	tenPCRs := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	q, err := client.SignHardwareQuote(ctx, notaryipc.SignHardwareQuoteParams{
		NonceB64:     nonceB64,
		Purpose:      notaryipc.QuotePurposeTier1BLease,
		CISpecHash:   specHash,
		PCRSelection: tenPCRs,
	})
	if err != nil {
		t.Fatalf("SignHardwareQuote (>8 PCRs) failed: %v", err)
	}
	quoteBytes, err := notaryipc.DecodeBase64Strict(q.QuotePayloadB64)
	if err != nil {
		t.Fatalf("decode quote payload: %v", err)
	}
	quoteAttest, err := tpm2.Unmarshal[tpm2.TPMSAttest](quoteBytes)
	if err != nil {
		t.Fatalf("unmarshal quote TPMS_ATTEST: %v", err)
	}
	if quoteAttest.Magic != tpm2.TPMGeneratedValue || quoteAttest.Type != tpm2.TPMSTAttestQuote {
		t.Fatalf("unexpected quote attestation header: magic=0x%08x type=%v", uint32(quoteAttest.Magic), quoteAttest.Type)
	}
	wantQD := notaryipc.LinuxTPMQualifyingData(nonce, exp.DeviceID, notaryipc.QuotePurposeTier1BLease, specHash)
	if !bytes.Equal(quoteAttest.ExtraData.Buffer, wantQD[:]) {
		t.Fatalf("quote ExtraData mismatch:\ngot:  %x\nwant: %x", quoteAttest.ExtraData.Buffer, wantQD[:])
	}
	quoteInfo, err := quoteAttest.Attested.Quote()
	if err != nil {
		t.Fatalf("extract TPMS_QUOTE_INFO: %v", err)
	}
	pcrHash := sha256.New()
	for _, idx := range tenPCRs {
		hexVal, ok := q.TPMPCRValues[strconv.Itoa(idx)]
		if !ok || len(hexVal) != 64 {
			t.Fatalf("missing or malformed PCR %d value: %q", idx, hexVal)
		}
		rawVal, err := hex.DecodeString(hexVal)
		if err != nil {
			t.Fatalf("decode PCR %d hex: %v", idx, err)
		}
		_, _ = pcrHash.Write(rawVal)
	}
	if !bytes.Equal(pcrHash.Sum(nil), quoteInfo.PCRDigest.Buffer) {
		t.Fatalf("TPMS_QUOTE_INFO.PCRDigest mismatch: computed %x vs signed %x", pcrHash.Sum(nil), quoteInfo.PCRDigest.Buffer)
	}
	quoteSig, err := notaryipc.DecodeBase64Strict(q.SignatureB64)
	if err != nil {
		t.Fatalf("decode quote sig: %v", err)
	}
	quoteDigest := sha256.Sum256(quoteBytes)
	if !ecdsa.VerifyASN1(akPub, quoteDigest[:], quoteSig) {
		t.Fatalf("TPM2_Quote signature failed Go crypto/ecdsa verification under AK")
	}

	// 6. Verify --force-reprovision on already-occupied handles (EvictControl rotation).
	rotated, err := client.ExportIdentity(ctx, notaryipc.ExportIdentityParams{ForceReprovision: true})
	if err != nil {
		t.Fatalf("force_reprovision on occupied handles failed: %v", err)
	}
	if rotated.DeviceID == exp.DeviceID || rotated.KeyFingerprintSHA256 == exp.KeyFingerprintSHA256 {
		t.Fatalf("expected rotated DeviceID and SK fingerprint on occupied handles")
	}

	// 7. Trigger real TPM dictionary-attack lockout and verify SEMEL_NOTARY_AUTH_LOCKOUT.
	drv.mu.Lock()
	rawTPM, err = drv.ensureOpenLocked()
	if err != nil {
		drv.mu.Unlock()
		t.Fatalf("ensureOpenLocked: %v", err)
	}
	if err := sendRawDictionaryAttackParams(rawTPM, 1, 60, 60); err != nil {
		drv.mu.Unlock()
		t.Fatalf("set DA params: %v", err)
	}
	_, skName, _, err := readPersistentKey(rawTPM, DefaultSKHandle, false)
	if err != nil {
		drv.mu.Unlock()
		t.Fatalf("read SK for lockout trigger: %v", err)
	}
	// Send bad auth to SK to trip DA lockout (maxTries=1).
	_, _ = tpm2.Sign{
		KeyHandle: tpm2.AuthHandle{
			Handle: tpm2.TPMHandle(DefaultSKHandle),
			Name:   skName,
			Auth:   tpm2.PasswordAuth([]byte("intentional-wrong-auth")),
		},
		Digest:     tpm2.TPM2BDigest{Buffer: make([]byte, 32)},
		InScheme:   tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}.Execute(rawTPM)
	drv.mu.Unlock()

	stLockout, err := client.GetStatus(ctx)
	if err != nil || stLockout.SessionState != notaryipc.SessionStateTPMLockout {
		t.Fatalf("expected tpm_lockout status, got st=%+v err=%v", stLockout, err)
	}
	if _, err := client.SignProofBundle(ctx, validSignProofParams()); err == nil {
		t.Fatalf("expected SignProofBundle to fail during TPM lockout")
	} else {
		var rpcErr *notaryipc.RPCError
		if !errors.As(err, &rpcErr) || rpcErr.Code != notaryipc.CodeAuthLockout || !rpcErr.FallbackAllowed {
			t.Fatalf("expected %s, got %v", notaryipc.CodeAuthLockout, err)
		}
	}

	// Reset DA lockout and confirm recovery.
	drv.mu.Lock()
	if err := sendRawDictionaryAttackLockReset(rawTPM); err != nil {
		drv.mu.Unlock()
		t.Fatalf("clear DA lockout: %v", err)
	}
	drv.mu.Unlock()

	stRecovered, err := client.GetStatus(ctx)
	if err != nil || stRecovered.SessionState != notaryipc.SessionStateHardwareReady {
		t.Fatalf("expected hardware_ready after lockout reset, got st=%+v err=%v", stRecovered, err)
	}

	// 8. Execute real TPM2_Clear and verify Clear-TPM detection + explicit --force-reprovision.
	drv.mu.Lock()
	_, err = tpm2.Clear{AuthHandle: tpm2.TPMRHLockout}.Execute(rawTPM)
	drv.mu.Unlock()
	if err != nil {
		t.Fatalf("TPM2_Clear failed: %v", err)
	}

	stCleared, err := client.GetStatus(ctx)
	if err != nil || stCleared.SessionState != notaryipc.SessionStateTPMCleared || stCleared.KeyProvisioned {
		t.Fatalf("expected tpm_cleared after TPM2_Clear, got st=%+v err=%v", stCleared, err)
	}
	if _, err := client.ExportIdentity(ctx, notaryipc.ExportIdentityParams{AutoProvision: notaryipc.BoolPtr(true)}); err == nil {
		t.Fatalf("expected ExportIdentity without force_reprovision to fail after Clear-TPM")
	} else {
		var rpcErr *notaryipc.RPCError
		if !errors.As(err, &rpcErr) || rpcErr.Code != notaryipc.CodeTPMCleared {
			t.Fatalf("expected %s, got %v", notaryipc.CodeTPMCleared, err)
		}
	}

	reprov, err := client.ExportIdentity(ctx, notaryipc.ExportIdentityParams{ForceReprovision: true})
	if err != nil {
		t.Fatalf("force_reprovision ExportIdentity failed: %v", err)
	}
	if reprov.DeviceID == rotated.DeviceID || reprov.KeyFingerprintSHA256 == rotated.KeyFingerprintSHA256 {
		t.Fatalf("expected new identity and key fingerprint after force reprovision")
	}
	if _, err := client.SignProofBundle(ctx, validSignProofParams()); err != nil {
		t.Fatalf("SignProofBundle after force reprovision failed: %v", err)
	}

	// 9. On Linux, verify SO_PEERCRED peer_uid, peer_gid, and peer_pid were recorded in JSON audit logs.
	if runtime.GOOS == "linux" {
		logText := auditLog.String()
		if !strings.Contains(logText, fmt.Sprintf(`"peer_uid":%d`, os.Getuid())) ||
			!strings.Contains(logText, fmt.Sprintf(`"peer_gid":%d`, os.Getgid())) ||
			!strings.Contains(logText, fmt.Sprintf(`"peer_pid":%d`, os.Getpid())) {
			t.Fatalf("expected SO_PEERCRED peer_uid/peer_gid/peer_pid in audit log, got:\n%s", logText)
		}
	}
}

func TestSWTPMUnlockFirstAutoProvisions(t *testing.T) {
	swtpmSock, _ := startSWTPMSocket(t)

	drv := NewTPMDriver(func() (transport.TPMCloser, error) {
		return openSWTPMTransport(swtpmSock)
	})
	defer func() { _ = drv.Close() }()

	statePath := filepath.Join(t.TempDir(), "state.json")
	svc := NewService(drv, NewStateStore(statePath), time.Now, nil)

	// Fresh TPM auto-provisions on UnlockSession before any ExportIdentity call.
	un, rerr := svc.UnlockSession(notaryipc.NewRequestID(), notaryipc.UnlockSessionParams{TTLSeconds: 14400})
	if rerr != nil {
		t.Fatalf("UnlockSession on fresh swtpm failed: %v", rerr)
	}
	if un.SessionState != notaryipc.SessionStateHardwareReady || un.AuthMethod != notaryipc.AuthMethodTPMHardware || !notaryipc.IsValidDeviceID(un.DeviceID) {
		t.Fatalf("unexpected UnlockSession result: %+v", un)
	}

	// Subsequent ExportIdentity returns the same auto-provisioned identity without reprovisioning.
	exp, rerr := svc.ExportIdentity(notaryipc.NewRequestID(), notaryipc.ExportIdentityParams{AutoProvision: notaryipc.BoolPtr(true)})
	if rerr != nil {
		t.Fatalf("ExportIdentity after UnlockSession failed: %v", rerr)
	}
	if exp.DeviceID != un.DeviceID || exp.ProvisionDurationMs != 0 {
		t.Fatalf("expected ExportIdentity to reuse UnlockSession identity with 0ms provision duration, got %+v", exp)
	}
}
