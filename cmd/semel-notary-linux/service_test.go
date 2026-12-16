package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luke-moss-dev/semel/pkg/notaryipc"
)

// fakeTPMBackend simulates a hardware TPM 2.0 chip in-process using real P-256 ECDSA
// keys so all cryptographic verification paths run deterministically on every OS.
type fakeTPMBackend struct {
	mu           sync.Mutex
	info         TPMInfo
	infoErr      error
	ekErr        error
	signErr      error
	quoteErr     error
	ekCertPEM    string
	ekCertFP     string
	keys         map[uint32]*ecdsa.PrivateKey
	provisionCnt int
	evicted      []uint32
	lastQD       [32]byte
	lastPCRs     []int
}

func newFakeTPMBackend() *fakeTPMBackend {
	return &fakeTPMBackend{
		info: TPMInfo{
			Manufacturer:    "IFX ",
			VendorString:    "SLB9670",
			FirmwareVersion: "7.85.0.0",
		},
		keys: make(map[uint32]*ecdsa.PrivateKey),
	}
}

func keyInfoFromPriv(handle uint32, priv *ecdsa.PrivateKey) (*KeyInfo, error) {
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})
	return &KeyInfo{
		Handle:       handle,
		PublicKeyPEM: string(pemBytes),
		Fingerprint:  notaryipc.SPKIFingerprint(spki),
	}, nil
}

func (f *fakeTPMBackend) GetInfo() (*TPMInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.infoErr != nil {
		return nil, f.infoErr
	}
	cp := f.info
	if err := CheckSimulatedPolicy(&cp); err != nil {
		return nil, err
	}
	return &cp, nil
}

func (f *fakeTPMBackend) ReadPublic(handle uint32, _ bool) (*KeyInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.infoErr != nil {
		return nil, f.infoErr
	}
	cp := f.info
	if err := CheckSimulatedPolicy(&cp); err != nil {
		return nil, err
	}
	priv, ok := f.keys[handle]
	if !ok {
		return nil, ErrHandleNotFound
	}
	return keyInfoFromPriv(handle, priv)
}

func (f *fakeTPMBackend) EvictHandles(handles ...uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, h := range handles {
		delete(f.keys, h)
		f.evicted = append(f.evicted, h)
	}
	return nil
}

func (f *fakeTPMBackend) Provision(skHandle, akHandle uint32, _ bool) (*ProvisionedKeys, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.infoErr != nil {
		return nil, f.infoErr
	}
	cp := f.info
	if err := CheckSimulatedPolicy(&cp); err != nil {
		return nil, err
	}
	if cp.InLockout {
		return nil, ErrTPMLockout
	}
	skPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	akPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	f.keys[skHandle] = skPriv
	f.keys[akHandle] = akPriv
	f.provisionCnt++

	skInfo, err := keyInfoFromPriv(skHandle, skPriv)
	if err != nil {
		return nil, err
	}
	akInfo, err := keyInfoFromPriv(akHandle, akPriv)
	if err != nil {
		return nil, err
	}
	certifyInfo := []byte("fake-tpms-attest-certify:" + skInfo.Fingerprint)
	certDigest := sha256.Sum256(certifyInfo)
	certSig, err := ecdsa.SignASN1(rand.Reader, akPriv, certDigest[:])
	if err != nil {
		return nil, err
	}

	return &ProvisionedKeys{
		SK:                *skInfo,
		AK:                *akInfo,
		CertifyInfo:       certifyInfo,
		CertifySigDER:     certSig,
		EKCertPEM:         f.ekCertPEM,
		EKCertFingerprint: f.ekCertFP,
		Info:              cp,
	}, nil
}

func (f *fakeTPMBackend) ReadEKCert() (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ekErr != nil {
		return "", "", f.ekErr
	}
	return f.ekCertPEM, f.ekCertFP, nil
}

func (f *fakeTPMBackend) SignDigest(skHandle uint32, digest [32]byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.infoErr != nil {
		return nil, f.infoErr
	}
	cp := f.info
	if err := CheckSimulatedPolicy(&cp); err != nil {
		return nil, err
	}
	if f.signErr != nil {
		return nil, f.signErr
	}
	if cp.InLockout {
		return nil, ErrTPMLockout
	}
	priv, ok := f.keys[skHandle]
	if !ok {
		return nil, ErrHandleNotFound
	}
	return ecdsa.SignASN1(rand.Reader, priv, digest[:])
}

func (f *fakeTPMBackend) Quote(akHandle uint32, qualifyingData [32]byte, pcrs []int) (*QuoteResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.infoErr != nil {
		return nil, f.infoErr
	}
	cp := f.info
	if err := CheckSimulatedPolicy(&cp); err != nil {
		return nil, err
	}
	if f.quoteErr != nil {
		return nil, f.quoteErr
	}
	if cp.InLockout {
		return nil, ErrTPMLockout
	}
	priv, ok := f.keys[akHandle]
	if !ok {
		return nil, ErrHandleNotFound
	}
	akInfo, err := keyInfoFromPriv(akHandle, priv)
	if err != nil {
		return nil, err
	}
	f.lastQD = qualifyingData
	f.lastPCRs = append([]int(nil), pcrs...)

	attest := append([]byte("fake-tpms-attest-quote:"), qualifyingData[:]...)
	digest := sha256.Sum256(attest)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		return nil, err
	}
	pcrVals := make(map[string]string, len(pcrs))
	for _, p := range pcrs {
		pcrVals[strconv.Itoa(p)] = strings.Repeat("0", 64)
	}
	return &QuoteResult{
		AttestBytes: attest,
		SigDER:      sig,
		PCRValues:   pcrVals,
		AKPublicPEM: akInfo.PublicKeyPEM,
	}, nil
}

func (f *fakeTPMBackend) Close() error { return nil }

func parseECDSAPublicKeyPEM(t *testing.T, pemStr string) *ecdsa.PublicKey {
	t.Helper()
	blk, _ := pem.Decode([]byte(pemStr))
	if blk == nil {
		t.Fatalf("invalid PEM block: %q", pemStr)
	}
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		t.Fatalf("ParsePKIXPublicKey: %v", err)
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("expected *ecdsa.PublicKey, got %T", pub)
	}
	return ecPub
}

func validSignProofParams() notaryipc.SignProofBundleParams {
	return notaryipc.SignProofBundleParams{
		StatementInput: notaryipc.StatementInput{
			TreeSHA:             strings.Repeat("a", 40),
			TreeHashAlgorithm:   "git-sha1",
			CISpecHash:          "sha256:" + strings.Repeat("b", 64),
			ContainerDigest:     "ghcr.io/acme/ci@sha256:" + strings.Repeat("c", 64),
			ContainerPlatform:   "linux/amd64",
			SecretTier:          "Tier-1A",
			AgentHarnessID:      "cli",
			RuntimeDriver:       "linux-docker",
			ExecutionStartedAt:  "2026-12-16T12:00:00Z",
			ExecutionFinishedAt: "2026-12-16T12:00:10Z",
			ExitCode:            0,
		},
	}
}

func TestServiceProvisionSignQuoteAndCertifyVerification(t *testing.T) {
	backend := newFakeTPMBackend()
	backend.ekCertPEM = "-----BEGIN CERTIFICATE-----\nFAKEEK\n-----END CERTIFICATE-----\n"
	backend.ekCertFP = "sha256:" + strings.Repeat("e", 64)

	statePath := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 16, 12, 0, 15, 0, time.UTC)
	svc := NewService(backend, NewStateStore(statePath), func() time.Time { return now }, nil)

	// 1. Fresh host starts unprovisioned.
	st, rerr := svc.GetStatus(notaryipc.NewRequestID())
	if rerr != nil {
		t.Fatalf("GetStatus failed: %v", rerr)
	}
	if st.Platform != "linux" || st.HardwareBackend != notaryipc.BackendLinuxTPM2 || st.SessionState != notaryipc.SessionStateUnprovisioned || st.KeyProvisioned {
		t.Fatalf("unexpected initial status: %+v", st)
	}

	// 2. First ExportIdentity auto-provisions SK + AK, verifies TPM2_Certify, and writes 0600 state.json.
	exp, rerr := svc.ExportIdentity(notaryipc.NewRequestID(), notaryipc.ExportIdentityParams{AutoProvision: notaryipc.BoolPtr(true)})
	if rerr != nil {
		t.Fatalf("ExportIdentity failed: %v", rerr)
	}
	if !notaryipc.IsValidDeviceID(exp.DeviceID) || exp.HardwareBackend != notaryipc.BackendLinuxTPM2 || exp.KeyAlgorithm != notaryipc.KeyAlgorithmES256 {
		t.Fatalf("unexpected ExportIdentity result: %+v", exp)
	}
	if exp.TPMAttestationKeyPEM == "" || exp.TPMSKCertifyInfoB64 == "" || exp.TPMSKCertifySigB64 == "" || exp.TPMEKCertPEM == "" {
		t.Fatalf("expected TPM AK, certify info/sig, and EK cert PEM to be populated: %+v", exp)
	}

	// Verify TPM2_Certify signature under exported AK public key.
	akPub := parseECDSAPublicKeyPEM(t, exp.TPMAttestationKeyPEM)
	certifyInfo, err := notaryipc.DecodeBase64Strict(exp.TPMSKCertifyInfoB64)
	if err != nil {
		t.Fatalf("decode certify info: %v", err)
	}
	certifySig, err := notaryipc.DecodeBase64Strict(exp.TPMSKCertifySigB64)
	if err != nil {
		t.Fatalf("decode certify sig: %v", err)
	}
	certDigest := sha256.Sum256(certifyInfo)
	if !ecdsa.VerifyASN1(akPub, certDigest[:], certifySig) {
		t.Fatalf("TPM2_Certify signature failed verification under AK public key")
	}

	// Verify state.json mode is 0600.
	info, err := os.Lstat(statePath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state.json mode = %v, err = %v", info, err)
	}

	// 3. GetStatus now reports hardware_ready.
	st, rerr = svc.GetStatus(notaryipc.NewRequestID())
	if rerr != nil || st.SessionState != notaryipc.SessionStateHardwareReady || !st.KeyProvisioned || st.AuthMethod != notaryipc.AuthMethodTPMHardware {
		t.Fatalf("expected hardware_ready status, got st=%+v err=%v", st, rerr)
	}

	// 4. UnlockSession reports hardware_ready with tpm_hardware and omitted macOS session fields.
	un, rerr := svc.UnlockSession(notaryipc.NewRequestID(), notaryipc.UnlockSessionParams{TTLSeconds: 14400})
	if rerr != nil || un.SessionState != notaryipc.SessionStateHardwareReady || un.AuthMethod != notaryipc.AuthMethodTPMHardware || un.SessionID != "" {
		t.Fatalf("unexpected UnlockSession result: %+v err=%v", un, rerr)
	}

	// 5. LockSession is an idempotent no-op.
	lk, rerr := svc.LockSession(notaryipc.NewRequestID())
	if rerr != nil || !lk.Locked || lk.RevokedSessionID != "" {
		t.Fatalf("unexpected LockSession result: %+v err=%v", lk, rerr)
	}

	// 6. SignProofBundle produces a Go crypto/ecdsa-verifiable linux_tpm2_v1 DSSE envelope (<= 50 KB).
	sp, rerr := svc.SignProofBundle(notaryipc.NewRequestID(), validSignProofParams())
	if rerr != nil {
		t.Fatalf("SignProofBundle failed: %v", rerr)
	}
	if !sp.SessionReused {
		t.Fatalf("expected SessionReused=true on already-provisioned TPM")
	}
	rawEnv, _ := json.Marshal(sp.DSSEEnvelope)
	if len(rawEnv) > notaryipc.MaxProofBundleBytes {
		t.Fatalf("DSSE envelope %d bytes exceeds 50 KB cap", len(rawEnv))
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
		stmt.Predicate.Hardware.TPM2Evidence == nil ||
		stmt.Predicate.Hardware.TPM2Evidence.TPMManufacturer != "IFX " ||
		stmt.Predicate.Hardware.TPM2Evidence.EKCertFingerprintSHA256 != backend.ekCertFP ||
		stmt.Predicate.Identity.HumanIdentity != "unenrolled:"+exp.DeviceID {
		t.Fatalf("unexpected statement predicate: %+v", stmt.Predicate)
	}
	skPub := parseECDSAPublicKeyPEM(t, exp.RootPublicKeyPEM)
	sigDER, err := notaryipc.DecodeBase64Strict(sp.DSSEEnvelope.Signatures[0].Sig)
	if err != nil {
		t.Fatalf("decode DSSE signature: %v", err)
	}
	pae := notaryipc.DSSEPAE(notaryipc.DSSEPayloadTypeInToto, stmtBytes)
	paeDigest := sha256.Sum256(pae)
	if !ecdsa.VerifyASN1(skPub, paeDigest[:], sigDER) {
		t.Fatalf("DSSE signature failed ECDSA verification against SK public key")
	}

	// 7. SignHardwareQuote computes exact 32-byte QualifyingData and signs under AK.
	nonce := bytes.Repeat([]byte{0x42}, 32)
	nonceB64 := notaryipc.EncodeBase64(nonce)
	specHash := "sha256:" + strings.Repeat("d", 64)
	q, rerr := svc.SignHardwareQuote(notaryipc.NewRequestID(), notaryipc.SignHardwareQuoteParams{
		NonceB64:     nonceB64,
		Purpose:      notaryipc.QuotePurposeTier1BLease,
		CISpecHash:   specHash,
		PCRSelection: []int{7, 0, 7},
	})
	if rerr != nil {
		t.Fatalf("SignHardwareQuote failed: %v", rerr)
	}
	wantQD := notaryipc.LinuxTPMQualifyingData(nonce, exp.DeviceID, notaryipc.QuotePurposeTier1BLease, specHash)
	if backend.lastQD != wantQD {
		t.Fatalf("QualifyingData mismatch: got %x, want %x", backend.lastQD, wantQD)
	}
	if q.HardwareBackend != notaryipc.BackendLinuxTPM2 || q.TPMPCRValues["0"] == "" || q.TPMPCRValues["7"] == "" {
		t.Fatalf("unexpected quote result: %+v", q)
	}
	quotePayload, err := notaryipc.DecodeBase64Strict(q.QuotePayloadB64)
	if err != nil {
		t.Fatalf("decode quote payload: %v", err)
	}
	quoteSig, err := notaryipc.DecodeBase64Strict(q.SignatureB64)
	if err != nil {
		t.Fatalf("decode quote sig: %v", err)
	}
	qDigest := sha256.Sum256(quotePayload)
	if !ecdsa.VerifyASN1(akPub, qDigest[:], quoteSig) {
		t.Fatalf("quote signature failed verification under AK public key")
	}
}

func TestServiceClearTPMRefusesSilentRotationUntilForceReprovision(t *testing.T) {
	backend := newFakeTPMBackend()
	statePath := filepath.Join(t.TempDir(), "state.json")
	svc := NewService(backend, NewStateStore(statePath), time.Now, nil)

	first, rerr := svc.ExportIdentity(notaryipc.NewRequestID(), notaryipc.ExportIdentityParams{AutoProvision: notaryipc.BoolPtr(true)})
	if rerr != nil {
		t.Fatalf("initial ExportIdentity failed: %v", rerr)
	}

	// Simulate Clear-TPM erasing persistent handles while state.json remains.
	backend.mu.Lock()
	delete(backend.keys, DefaultSKHandle)
	delete(backend.keys, DefaultAKHandle)
	backend.mu.Unlock()

	st, rerr := svc.GetStatus(notaryipc.NewRequestID())
	if rerr != nil || st.SessionState != notaryipc.SessionStateTPMCleared || st.DeviceID != first.DeviceID || st.KeyProvisioned {
		t.Fatalf("expected tpm_cleared status, got st=%+v err=%v", st, rerr)
	}

	// ExportIdentity without force_reprovision, UnlockSession, SignProofBundle, and SignHardwareQuote
	// must all fail with SEMEL_NOTARY_TPM_CLEARED and never silently reprovision.
	if _, err := svc.ExportIdentity(notaryipc.NewRequestID(), notaryipc.ExportIdentityParams{AutoProvision: notaryipc.BoolPtr(true)}); err == nil || err.Code != notaryipc.CodeTPMCleared {
		t.Fatalf("expected %s on ExportIdentity, got %+v", notaryipc.CodeTPMCleared, err)
	}
	if _, err := svc.UnlockSession(notaryipc.NewRequestID(), notaryipc.UnlockSessionParams{TTLSeconds: 14400}); err == nil || err.Code != notaryipc.CodeTPMCleared {
		t.Fatalf("expected %s on UnlockSession, got %+v", notaryipc.CodeTPMCleared, err)
	}
	if _, err := svc.SignProofBundle(notaryipc.NewRequestID(), validSignProofParams()); err == nil || err.Code != notaryipc.CodeTPMCleared {
		t.Fatalf("expected %s on SignProofBundle, got %+v", notaryipc.CodeTPMCleared, err)
	}
	if _, err := svc.SignHardwareQuote(notaryipc.NewRequestID(), notaryipc.SignHardwareQuoteParams{
		NonceB64: notaryipc.EncodeBase64(bytes.Repeat([]byte{0x01}, 16)),
		Purpose:  notaryipc.QuotePurposeDeviceEnrollment,
	}); err == nil || err.Code != notaryipc.CodeTPMCleared {
		t.Fatalf("expected %s on SignHardwareQuote, got %+v", notaryipc.CodeTPMCleared, err)
	}
	if backend.provisionCnt != 1 {
		t.Fatalf("expected zero silent reprovision attempts, got provisionCnt=%d", backend.provisionCnt)
	}

	// Explicit force_reprovision=true mints a replacement identity.
	replaced, rerr := svc.ExportIdentity(notaryipc.NewRequestID(), notaryipc.ExportIdentityParams{ForceReprovision: true})
	if rerr != nil {
		t.Fatalf("force reprovision failed: %v", rerr)
	}
	if replaced.DeviceID == first.DeviceID || replaced.KeyFingerprintSHA256 == first.KeyFingerprintSHA256 {
		t.Fatalf("expected new DeviceID and key fingerprint after force reprovision")
	}

	st, rerr = svc.GetStatus(notaryipc.NewRequestID())
	if rerr != nil || st.SessionState != notaryipc.SessionStateHardwareReady || st.DeviceID != replaced.DeviceID {
		t.Fatalf("expected hardware_ready after reprovision, got st=%+v err=%v", st, rerr)
	}
}

func TestServiceMissingTPMLockoutAndSimulatedRejection(t *testing.T) {
	t.Run("missing_tpm_returns_tpm_missing", func(t *testing.T) {
		backend := newFakeTPMBackend()
		backend.infoErr = ErrTPMMissing
		svc := NewService(backend, NewStateStore(filepath.Join(t.TempDir(), "state.json")), time.Now, nil)

		_, rerr := svc.GetStatus(notaryipc.NewRequestID())
		if rerr == nil || rerr.Code != notaryipc.CodeTPMMissing || !rerr.FallbackAllowed {
			t.Fatalf("expected %s with fallback_allowed=true, got %+v", notaryipc.CodeTPMMissing, rerr)
		}
		if !strings.Contains(rerr.Remediation, "/dev/tpmrm0") || !strings.Contains(rerr.Remediation, "tss") {
			t.Fatalf("expected /dev/tpmrm0 and tss remediation, got %q", rerr.Remediation)
		}
	})

	t.Run("lockout_reported_in_status_and_blocks_ops", func(t *testing.T) {
		backend := newFakeTPMBackend()
		backend.info.InLockout = true
		svc := NewService(backend, NewStateStore(filepath.Join(t.TempDir(), "state.json")), time.Now, nil)

		st, rerr := svc.GetStatus(notaryipc.NewRequestID())
		if rerr != nil || st.SessionState != notaryipc.SessionStateTPMLockout {
			t.Fatalf("expected tpm_lockout status, got st=%+v err=%v", st, rerr)
		}
		_, rerr = svc.UnlockSession(notaryipc.NewRequestID(), notaryipc.UnlockSessionParams{TTLSeconds: 14400})
		if rerr == nil || rerr.Code != notaryipc.CodeAuthLockout || !rerr.FallbackAllowed {
			t.Fatalf("expected %s, got %+v", notaryipc.CodeAuthLockout, rerr)
		}
	})

	t.Run("simulated_tpm_detection_and_production_rejection", func(t *testing.T) {
		cases := []struct {
			mfg, vendor string
			wantSim     bool
		}{
			{"SIMU", "", true},
			{"SWTP", "", true},
			{"SWPT", "", true},
			{"IBM ", "SW   TPM", true},
			{"IBM ", "libtpms-0.9", true},
			{"IFX ", "SLB9670", false},
			{"INTC", "Intel PTT", false},
			{"AMD ", "AMD fTPM", false},
		}
		for _, tc := range cases {
			if got := IsSimulatedTPM(tc.mfg, tc.vendor); got != tc.wantSim {
				t.Fatalf("IsSimulatedTPM(%q, %q) = %v, want %v", tc.mfg, tc.vendor, got, tc.wantSim)
			}
		}

		if allowSimulatedBackend() {
			t.Skip("built with semel_ci_swtpm; production rejection verified in default builds")
		}

		backend := newFakeTPMBackend()
		backend.info.Manufacturer = "IBM "
		backend.info.VendorString = "SW   TPM"
		svc := NewService(backend, NewStateStore(filepath.Join(t.TempDir(), "state.json")), time.Now, nil)

		for _, fn := range []func() *notaryipc.RPCError{
			func() *notaryipc.RPCError { _, e := svc.GetStatus(notaryipc.NewRequestID()); return e },
			func() *notaryipc.RPCError { _, e := svc.ExportIdentity(notaryipc.NewRequestID(), notaryipc.ExportIdentityParams{}); return e },
			func() *notaryipc.RPCError { _, e := svc.UnlockSession(notaryipc.NewRequestID(), notaryipc.UnlockSessionParams{TTLSeconds: 14400}); return e },
			func() *notaryipc.RPCError { _, e := svc.SignProofBundle(notaryipc.NewRequestID(), validSignProofParams()); return e },
			func() *notaryipc.RPCError {
				_, e := svc.SignHardwareQuote(notaryipc.NewRequestID(), notaryipc.SignHardwareQuoteParams{
					NonceB64: notaryipc.EncodeBase64(bytes.Repeat([]byte{0x02}, 16)),
					Purpose:  notaryipc.QuotePurposeDeviceEnrollment,
				})
				return e
			},
		} {
			rerr := fn()
			if rerr == nil || rerr.Code != notaryipc.CodeSimulatedKeyRejected || rerr.FallbackAllowed {
				t.Fatalf("expected non-fallback %s, got %+v", notaryipc.CodeSimulatedKeyRejected, rerr)
			}
		}
	})
}

func TestHandleFrameStrictValidationAndServerAuditLog(t *testing.T) {
	backend := newFakeTPMBackend()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	svc := NewService(backend, NewStateStore(filepath.Join(t.TempDir(), "state.json")), time.Now, logger)

	// Reject unknown JSON field in request envelope.
	badFrame := []byte(`{"protocol_version":1,"request_id":"req_019b1234-5678-7000-8000-000000000001","method":"GetStatus","params":{},"extra":1}`)
	reply, _, _, rerr := svc.HandleFrame(badFrame)
	if rerr == nil || rerr.Code != notaryipc.CodeInvalidRequest {
		t.Fatalf("expected %s for unknown field, got %+v", notaryipc.CodeInvalidRequest, rerr)
	}
	var env notaryipc.ResponseEnvelope
	if err := json.Unmarshal(reply, &env); err != nil || env.OK || env.Error == nil {
		t.Fatalf("expected error response envelope, got %s", string(reply))
	}

	// Reject non-zero exit code on SignProofBundle.
	badProof := validSignProofParams()
	badProof.StatementInput.ExitCode = 1
	reqFrame, merr := notaryipc.MarshalRequest(notaryipc.NewRequestID(), notaryipc.MethodSignProofBundle, badProof)
	if merr != nil {
		t.Fatalf("MarshalRequest: %v", merr)
	}
	_, _, _, rerr = svc.HandleFrame(reqFrame)
	if rerr == nil || rerr.Code != notaryipc.CodeInvalidRequest {
		t.Fatalf("expected %s for non-zero exit_code, got %+v", notaryipc.CodeInvalidRequest, rerr)
	}

	// End-to-end Server + NewUnixClient round-trip verifying 0660 socket mode and audit logs.
	dir, err := os.MkdirTemp("/tmp", "semel-srv-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "notary.sock")

	srv := NewServer(ServerConfig{
		SocketPath: sockPath,
		SocketMode: 0o660,
		Service:    svc,
		Logger:     logger,
	})
	if err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}

	sockInfo, err := os.Lstat(sockPath)
	if err != nil || sockInfo.Mode().Perm() != 0o660 {
		t.Fatalf("expected 0660 socket permissions, got info=%v err=%v", sockInfo, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx)
	}()

	client := notaryipc.NewUnixClient(sockPath)
	exp, err := client.ExportIdentity(context.Background(), notaryipc.ExportIdentityParams{AutoProvision: notaryipc.BoolPtr(true)})
	if err != nil {
		cancel()
		<-done
		t.Fatalf("UnixClient ExportIdentity failed: %v", err)
	}
	if !notaryipc.IsValidDeviceID(exp.DeviceID) {
		t.Fatalf("unexpected device_id %q", exp.DeviceID)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Server.Serve returned error: %v", err)
	}

	if !strings.Contains(logBuf.String(), `"method":"ExportIdentity"`) {
		t.Fatalf("expected structured audit log for ExportIdentity, got %q", logBuf.String())
	}
}

func TestServiceUnlockFirstIdempotentExportAndForceReprovisionRecovery(t *testing.T) {
	t.Run("unlock_first_auto_provisions_and_second_export_is_idempotent", func(t *testing.T) {
		backend := newFakeTPMBackend()
		statePath := filepath.Join(t.TempDir(), "state.json")
		svc := NewService(backend, NewStateStore(statePath), time.Now, nil)

		un, rerr := svc.UnlockSession(notaryipc.NewRequestID(), notaryipc.UnlockSessionParams{TTLSeconds: 14400})
		if rerr != nil || un.SessionState != notaryipc.SessionStateHardwareReady || !notaryipc.IsValidDeviceID(un.DeviceID) {
			t.Fatalf("expected UnlockSession auto-provision to succeed, got un=%+v err=%v", un, rerr)
		}
		if backend.provisionCnt != 1 {
			t.Fatalf("expected 1 provision call, got %d", backend.provisionCnt)
		}

		exp1, rerr := svc.ExportIdentity(notaryipc.NewRequestID(), notaryipc.ExportIdentityParams{AutoProvision: notaryipc.BoolPtr(true)})
		if rerr != nil || exp1.DeviceID != un.DeviceID || exp1.ProvisionDurationMs != 0 {
			t.Fatalf("expected idempotent ExportIdentity with ProvisionDurationMs==0, got %+v err=%v", exp1, rerr)
		}
		if backend.provisionCnt != 1 {
			t.Fatalf("expected no second provision on ExportIdentity, got %d", backend.provisionCnt)
		}
	})

	t.Run("force_reprovision_recovers_from_corrupt_state_and_propagates_ek_error", func(t *testing.T) {
		backend := newFakeTPMBackend()
		statePath := filepath.Join(t.TempDir(), "state.json")
		if err := os.WriteFile(statePath, []byte(`{"schema_version":1,"device_id":"corrupt"}`), 0o600); err != nil {
			t.Fatalf("write corrupt state: %v", err)
		}
		svc := NewService(backend, NewStateStore(statePath), time.Now, nil)

		// Without force_reprovision, corrupt state fails closed.
		if _, err := svc.ExportIdentity(notaryipc.NewRequestID(), notaryipc.ExportIdentityParams{}); err == nil || err.Code != notaryipc.CodeTPMMissing {
			t.Fatalf("expected %s on corrupt state, got %+v", notaryipc.CodeTPMMissing, err)
		}

		// With force_reprovision=true, recovery bypasses corrupt state and provisions cleanly.
		exp, rerr := svc.ExportIdentity(notaryipc.NewRequestID(), notaryipc.ExportIdentityParams{ForceReprovision: true})
		if rerr != nil || !notaryipc.IsValidDeviceID(exp.DeviceID) {
			t.Fatalf("expected force_reprovision to recover from corrupt state, got exp=%+v err=%v", exp, rerr)
		}

		// Subsequent ReadEKCert error propagates via mapBackendError rather than being swallowed.
		backend.ekErr = ErrTPMLockout
		if _, err := svc.ExportIdentity(notaryipc.NewRequestID(), notaryipc.ExportIdentityParams{}); err == nil || err.Code != notaryipc.CodeAuthLockout {
			t.Fatalf("expected %s when ReadEKCert fails with lockout, got %+v", notaryipc.CodeAuthLockout, err)
		}
		if _, err := svc.SignProofBundle(notaryipc.NewRequestID(), validSignProofParams()); err == nil || err.Code != notaryipc.CodeAuthLockout {
			t.Fatalf("expected %s on SignProofBundle when ReadEKCert fails, got %+v", notaryipc.CodeAuthLockout, err)
		}
	})

	t.Run("oversized_invalid_request_id_not_echoed_and_error_frame_bounded", func(t *testing.T) {
		backend := newFakeTPMBackend()
		svc := NewService(backend, NewStateStore(filepath.Join(t.TempDir(), "state.json")), time.Now, nil)

		hugeReqID := "req_" + strings.Repeat("z", 60000)
		frame := []byte(`{"protocol_version":1,"request_id":"` + hugeReqID + `","method":"GetStatus","params":{}}`)
		reply, _, reqID, rerr := svc.HandleFrame(frame)
		if rerr == nil || rerr.Code != notaryipc.CodeInvalidRequest {
			t.Fatalf("expected %s, got %+v", notaryipc.CodeInvalidRequest, rerr)
		}
		if reqID != "" || len(reply) > notaryipc.MaxMessageBytes {
			t.Fatalf("expected invalid request_id not echoed and bounded reply, got reqID=%q len=%d", reqID, len(reply))
		}
		if strings.Contains(string(reply), strings.Repeat("z", 100)) {
			t.Fatalf("oversized invalid request_id must never be echoed into error response")
		}
		var errEnv notaryipc.ResponseEnvelope
		if err := json.Unmarshal(reply, &errEnv); err != nil {
			t.Fatalf("unmarshal error reply: %v", err)
		}
		if !notaryipc.IsValidRequestID(errEnv.RequestID) || errEnv.Error == nil || !notaryipc.IsValidRequestID(errEnv.Error.RequestID) {
			t.Fatalf("expected valid generated req_<uuidv7> in malformed-frame reply, got %+v", errEnv)
		}
	})

	t.Run("strict_sign_proof_bundle_exit_code_and_unlock_zero_ttl_rejected", func(t *testing.T) {
		backend := newFakeTPMBackend()
		svc := NewService(backend, NewStateStore(filepath.Join(t.TempDir(), "state.json")), time.Now, nil)

		basePrefix := `{"tree_sha":"` + strings.Repeat("a", 40) + `","tree_hash_algorithm":"git-sha1","ci_spec_hash":"sha256:` + strings.Repeat("b", 64) + `","container_digest":"ghcr.io/acme/ci@sha256:` + strings.Repeat("c", 64) + `","container_platform":"linux/amd64","secret_tier":"Tier-1A","agent_harness_id":"cli","runtime_driver":"linux-docker","execution_started_at":"2026-12-16T12:00:00Z","execution_finished_at":"2026-12-16T12:00:10Z"`
		for _, badStmt := range []string{
			basePrefix + `}`,
			basePrefix + `,"exit_code":null}`,
			basePrefix + `,"EXIT_CODE":0}`,
			basePrefix + `,"exit_code":1,"exit_code":0}`,
		} {
			frame := []byte(`{"protocol_version":1,"request_id":"` + notaryipc.NewRequestID() + `","method":"SignProofBundle","params":{"statement_input":` + badStmt + `}}`)
			_, _, _, rerr := svc.HandleFrame(frame)
			if rerr == nil || rerr.Code != notaryipc.CodeInvalidRequest || rerr.FallbackAllowed {
				t.Fatalf("expected non-fallback %s for malformed statement_input %s, got %+v", notaryipc.CodeInvalidRequest, badStmt, rerr)
			}
		}

		// Explicit ttl_seconds: 0 must be rejected with SEMEL_NOTARY_INVALID_TTL (matching macOS).
		unlockFrame := []byte(`{"protocol_version":1,"request_id":"` + notaryipc.NewRequestID() + `","method":"UnlockSession","params":{"ttl_seconds":0}}`)
		_, _, _, rerr := svc.HandleFrame(unlockFrame)
		if rerr == nil || rerr.Code != notaryipc.CodeInvalidTTL || rerr.FallbackAllowed {
			t.Fatalf("expected non-fallback %s for explicit ttl_seconds=0, got %+v", notaryipc.CodeInvalidTTL, rerr)
		}

		// Simulated TPM detection must strip NUL padding and reject bare IBM manufacturer IDs.
		for _, tc := range []struct {
			mfg, vendor string
			want        bool
		}{
			{"IBM\x00", "", true},
			{"IBM\x00", "TPM 2.0", true},
			{"IBM ", "", true},
			{"SIMU", "", true},
			{"SWTP", "", true},
			{"SWPT", "", true},
			{"IFX\x00", "SLB9670", false},
			{"NTC\x00", "NPCT750", false},
		} {
			if got := IsSimulatedTPM(tc.mfg, tc.vendor); got != tc.want {
				t.Fatalf("IsSimulatedTPM(%q, %q) = %v, want %v", tc.mfg, tc.vendor, got, tc.want)
			}
		}
	})

	t.Run("explicit_empty_ci_spec_hash_rejected_on_device_enrollment", func(t *testing.T) {
		backend := newFakeTPMBackend()
		svc := NewService(backend, NewStateStore(filepath.Join(t.TempDir(), "state.json")), time.Now, nil)

		nonceB64 := notaryipc.EncodeBase64(bytes.Repeat([]byte{0x11}, 16))
		for _, badParams := range []string{
			`{"nonce_b64":"` + nonceB64 + `","purpose":"device_enrollment","ci_spec_hash":""}`,
			`{"nonce_b64":"` + nonceB64 + `","purpose":"device_enrollment","CI_SPEC_HASH":""}`,
			`{"nonce_b64":"` + nonceB64 + `","purpose":"device_enrollment","ci_spec_hash":null}`,
		} {
			reqID := notaryipc.NewRequestID()
			frame := []byte(`{"protocol_version":1,"request_id":"` + reqID + `","method":"SignHardwareQuote","params":` + badParams + `}`)
			_, _, _, rerr := svc.HandleFrame(frame)
			if rerr == nil || rerr.Code != notaryipc.CodeInvalidRequest || rerr.FallbackAllowed {
				t.Fatalf("expected non-fallback %s for %s, got %+v", notaryipc.CodeInvalidRequest, badParams, rerr)
			}
		}
	})
}
