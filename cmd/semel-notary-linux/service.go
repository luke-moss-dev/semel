package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/luke-moss-dev/semel/pkg/notaryipc"
)

// Service implements the 6 canonical NotaryRPC v1 methods backed by a Linux TPM 2.0
// device and an atomic on-disk NotaryState store.
type Service struct {
	mu         sync.Mutex
	backend    TPMBackend
	stateStore *StateStore
	clock      func() time.Time
	logger     *slog.Logger
}

// NewService constructs a Linux TPM notary RPC service.
func NewService(backend TPMBackend, stateStore *StateStore, clock func() time.Time, logger *slog.Logger) *Service {
	if clock == nil {
		clock = time.Now
	}
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	return &Service{
		backend:    backend,
		stateStore: stateStore,
		clock:      clock,
		logger:     logger,
	}
}

// HandleFrame decodes, validates, dispatches, and encodes a single NotaryRPC v1 request frame.
func (s *Service) HandleFrame(raw []byte) (reply []byte, method string, requestID string, rpcErr *notaryipc.RPCError) {
	if ferr := notaryipc.ValidateFrameSize(raw); ferr != nil {
		return marshalErrorResponse("", ferr), "", "", ferr
	}

	if _, err := validateExactJSONObject(
		raw,
		[]string{"protocol_version", "request_id", "method", "params"},
		[]string{"protocol_version", "request_id", "method", "params"},
	); err != nil {
		rerr := &notaryipc.RPCError{
			Code:            notaryipc.CodeInvalidRequest,
			Message:         fmt.Sprintf("decode request envelope: %v", err),
			FallbackAllowed: false,
		}
		return marshalErrorResponse("", rerr), "", "", rerr
	}

	var req notaryipc.RequestEnvelope
	if err := decodeStrictJSON(raw, &req); err != nil {
		rerr := &notaryipc.RPCError{
			Code:            notaryipc.CodeInvalidRequest,
			Message:         fmt.Sprintf("decode request envelope: %v", err),
			FallbackAllowed: false,
		}
		return marshalErrorResponse("", rerr), "", "", rerr
	}
	if !notaryipc.IsValidRequestID(req.RequestID) {
		rerr := invalidRequestErr("", "invalid request_id (expected hyphenated req_<uuidv7>)")
		return marshalErrorResponse("", rerr), req.Method, "", rerr
	}
	requestID = req.RequestID
	method = req.Method

	if verr := notaryipc.ValidateRequest(req); verr != nil {
		verr.RequestID = requestID
		return marshalErrorResponse(requestID, verr), method, requestID, verr
	}

	var res any
	switch req.Method {
	case notaryipc.MethodGetStatus:
		var p notaryipc.GetStatusParams
		if _, err := validateExactJSONObject(req.Params, nil, nil); err != nil {
			rpcErr = invalidRequestErr(requestID, fmt.Sprintf("decode GetStatus params: %v", err))
		} else if err := decodeStrictJSON(req.Params, &p); err != nil {
			rpcErr = invalidRequestErr(requestID, fmt.Sprintf("decode GetStatus params: %v", err))
		} else {
			res, rpcErr = s.GetStatus(requestID)
		}
	case notaryipc.MethodExportIdentity:
		var p notaryipc.ExportIdentityParams
		if _, err := validateExactJSONObject(req.Params, []string{"auto_provision", "force_reprovision"}, nil); err != nil {
			rpcErr = invalidRequestErr(requestID, fmt.Sprintf("decode ExportIdentity params: %v", err))
		} else if err := decodeStrictJSON(req.Params, &p); err != nil {
			rpcErr = invalidRequestErr(requestID, fmt.Sprintf("decode ExportIdentity params: %v", err))
		} else {
			res, rpcErr = s.ExportIdentity(requestID, p)
		}
	case notaryipc.MethodUnlockSession:
		var p notaryipc.UnlockSessionParams
		fields, err := validateExactJSONObject(req.Params, []string{"ttl_seconds"}, nil)
		if err != nil {
			rpcErr = invalidRequestErr(requestID, fmt.Sprintf("decode UnlockSession params: %v", err))
		} else if err := decodeStrictJSON(req.Params, &p); err != nil {
			rpcErr = invalidRequestErr(requestID, fmt.Sprintf("decode UnlockSession params: %v", err))
		} else if _, hasTTL := fields["ttl_seconds"]; hasTTL && p.TTLSeconds == 0 {
			rpcErr = &notaryipc.RPCError{
				Code:            notaryipc.CodeInvalidTTL,
				Message:         "requested ttl_seconds 0 is outside allowed range [3600, 28800]",
				Remediation:     "Pass `--ttl` between `1h` and `8h` (default `4h`).",
				FallbackAllowed: false,
				RequestID:       requestID,
			}
		} else {
			res, rpcErr = s.UnlockSession(requestID, p)
		}
	case notaryipc.MethodLockSession:
		var p notaryipc.LockSessionParams
		if _, err := validateExactJSONObject(req.Params, nil, nil); err != nil {
			rpcErr = invalidRequestErr(requestID, fmt.Sprintf("decode LockSession params: %v", err))
		} else if err := decodeStrictJSON(req.Params, &p); err != nil {
			rpcErr = invalidRequestErr(requestID, fmt.Sprintf("decode LockSession params: %v", err))
		} else {
			res, rpcErr = s.LockSession(requestID)
		}
	case notaryipc.MethodSignProofBundle:
		var p notaryipc.SignProofBundleParams
		fields, err := validateExactJSONObject(req.Params, []string{"statement_input"}, []string{"statement_input"})
		if err != nil {
			rpcErr = invalidRequestErr(requestID, fmt.Sprintf("decode SignProofBundle params: %v", err))
		} else if _, err := validateExactJSONObject(
			fields["statement_input"],
			statementInputRequiredFields,
			statementInputRequiredFields,
		); err != nil {
			rpcErr = invalidRequestErr(requestID, fmt.Sprintf("decode SignProofBundle statement_input: %v", err))
		} else if err := decodeStrictJSON(req.Params, &p); err != nil {
			rpcErr = invalidRequestErr(requestID, fmt.Sprintf("decode SignProofBundle params: %v", err))
		} else {
			res, rpcErr = s.SignProofBundle(requestID, p)
		}
	case notaryipc.MethodSignHardwareQuote:
		var p notaryipc.SignHardwareQuoteParams
		fields, err := validateExactJSONObject(
			req.Params,
			[]string{"nonce_b64", "purpose", "ci_spec_hash", "pcr_selection"},
			[]string{"nonce_b64", "purpose"},
		)
		if err != nil {
			rpcErr = invalidRequestErr(requestID, fmt.Sprintf("decode SignHardwareQuote params: %v", err))
		} else if err := decodeStrictJSON(req.Params, &p); err != nil {
			rpcErr = invalidRequestErr(requestID, fmt.Sprintf("decode SignHardwareQuote params: %v", err))
		} else if _, hasSpec := fields["ci_spec_hash"]; p.Purpose == notaryipc.QuotePurposeDeviceEnrollment && hasSpec {
			rpcErr = invalidRequestErr(requestID, "ci_spec_hash must be omitted when purpose is device_enrollment")
		} else {
			res, rpcErr = s.SignHardwareQuote(requestID, p)
		}
	default:
		rpcErr = invalidRequestErr(requestID, fmt.Sprintf("unknown method %q", req.Method))
	}

	if rpcErr != nil {
		if rpcErr.RequestID == "" {
			rpcErr.RequestID = requestID
		}
		return marshalErrorResponse(requestID, rpcErr), method, requestID, rpcErr
	}

	rawResult, err := json.Marshal(res)
	if err != nil {
		rerr := &notaryipc.RPCError{
			Code:            notaryipc.CodeInvalidRequest,
			Message:         fmt.Sprintf("encode %s result: %v", method, err),
			FallbackAllowed: false,
			RequestID:       requestID,
		}
		return marshalErrorResponse(requestID, rerr), method, requestID, rerr
	}

	env := notaryipc.ResponseEnvelope{
		ProtocolVersion: notaryipc.ProtocolVersion,
		RequestID:       requestID,
		OK:              true,
		Result:          rawResult,
	}
	encoded, err := json.Marshal(env)
	if err != nil {
		rerr := &notaryipc.RPCError{
			Code:            notaryipc.CodeInvalidRequest,
			Message:         fmt.Sprintf("encode %s response envelope: %v", method, err),
			FallbackAllowed: false,
			RequestID:       requestID,
		}
		return marshalErrorResponse(requestID, rerr), method, requestID, rerr
	}
	if ferr := notaryipc.ValidateFrameSize(encoded); ferr != nil {
		ferr.RequestID = requestID
		return marshalErrorResponse(requestID, ferr), method, requestID, ferr
	}
	return encoded, method, requestID, nil
}

type resolvedHardware struct {
	info     *TPMInfo
	state    *NotaryState
	skHandle uint32
	akHandle uint32
	skPub    *KeyInfo
	akPub    *KeyInfo
	cleared  bool
	clearMsg string
}

func (s *Service) inspectHardwareLocked(requestID string) (*resolvedHardware, *notaryipc.RPCError) {
	info, err := s.backend.GetInfo()
	if err != nil {
		return nil, mapBackendError(requestID, err)
	}

	st, err := s.stateStore.Load()
	if err != nil {
		return nil, stateCorruptError(requestID, err)
	}

	res := &resolvedHardware{
		info:     info,
		state:    st,
		skHandle: DefaultSKHandle,
		akHandle: DefaultAKHandle,
	}
	if st == nil {
		return res, nil
	}

	skHandle, err := ParseTPMHandle(st.SKHandle, DefaultSKHandle)
	if err != nil {
		return nil, stateCorruptError(requestID, err)
	}
	akHandle, err := ParseTPMHandle(st.AKHandle, DefaultAKHandle)
	if err != nil {
		return nil, stateCorruptError(requestID, err)
	}
	if skHandle == akHandle {
		return nil, stateCorruptError(requestID, fmt.Errorf("sk_handle and ak_handle must differ (0x%08x)", skHandle))
	}
	res.skHandle = skHandle
	res.akHandle = akHandle

	if info.InLockout {
		return res, nil
	}

	skPub, err := s.backend.ReadPublic(skHandle, false)
	if err != nil {
		if errors.Is(err, ErrHandleNotFound) {
			res.cleared = true
			res.clearMsg = fmt.Sprintf("persistent TPM signing key handle 0x%08x is missing after Clear-TPM or firmware reset; prior device identity %s is dead", skHandle, st.DeviceID)
			return res, nil
		}
		return nil, mapBackendError(requestID, err)
	}
	if skPub.Fingerprint != st.SKFingerprint {
		res.cleared = true
		res.clearMsg = fmt.Sprintf("TPM signing key at 0x%08x fingerprint mismatch (live %s != recorded %s); prior device identity %s is dead", skHandle, skPub.Fingerprint, st.SKFingerprint, st.DeviceID)
		return res, nil
	}

	akPub, err := s.backend.ReadPublic(akHandle, true)
	if err != nil {
		if errors.Is(err, ErrHandleNotFound) {
			res.cleared = true
			res.clearMsg = fmt.Sprintf("persistent TPM attestation key handle 0x%08x is missing after Clear-TPM or firmware reset; prior device identity %s is dead", akHandle, st.DeviceID)
			return res, nil
		}
		return nil, mapBackendError(requestID, err)
	}
	if akPub.Fingerprint != st.AKFingerprint {
		res.cleared = true
		res.clearMsg = fmt.Sprintf("TPM attestation key at 0x%08x fingerprint mismatch (live %s != recorded %s); prior device identity %s is dead", akHandle, akPub.Fingerprint, st.AKFingerprint, st.DeviceID)
		return res, nil
	}

	res.skPub = skPub
	res.akPub = akPub
	return res, nil
}

func (s *Service) provisionAndSaveLocked(requestID string, forceEvict bool) (*NotaryState, *ProvisionedKeys, int64, *notaryipc.RPCError) {
	start := s.clock()
	prov, err := s.backend.Provision(DefaultSKHandle, DefaultAKHandle, forceEvict)
	if err != nil {
		return nil, nil, 0, mapBackendError(requestID, err)
	}

	now := s.clock().UTC()
	st := NotaryState{
		SchemaVersion:         CurrentStateSchemaVersion,
		DeviceID:              notaryipc.NewDeviceID(),
		SKHandle:              DefaultSKHandleHex,
		AKHandle:              DefaultAKHandleHex,
		SKFingerprint:         prov.SK.Fingerprint,
		AKFingerprint:         prov.AK.Fingerprint,
		SKCertifyInfoB64:      notaryipc.EncodeBase64(prov.CertifyInfo),
		SKCertifySigB64:       notaryipc.EncodeBase64(prov.CertifySigDER),
		ProvisionedAt:         now.Format(time.RFC3339),
		EnrolledHumanIdentity: "",
	}
	if err := s.stateStore.Save(st); err != nil {
		// Evict newly provisioned persistent handles so they are not orphaned if state save fails.
		_ = s.backend.EvictHandles(DefaultAKHandle, DefaultSKHandle)
		return nil, nil, 0, &notaryipc.RPCError{
			Code:            notaryipc.CodeTPMMissing,
			Message:         fmt.Sprintf("persist Linux notary state after provisioning: %v", err),
			Remediation:     "Ensure /var/lib/semel-notary is writable by semel-notary (mode 0700) and retry.",
			FallbackAllowed: true,
			RequestID:       requestID,
		}
	}

	elapsedMs := s.clock().Sub(start).Milliseconds()
	if elapsedMs < 0 {
		elapsedMs = 0
	}
	return &st, prov, elapsedMs, nil
}

// GetStatus reports hardware TPM readiness, Clear-TPM, or dictionary-attack lockout state.
func (s *Service) GetStatus(requestID string) (*notaryipc.GetStatusResult, *notaryipc.RPCError) {
	s.mu.Lock()
	defer s.mu.Unlock()

	hw, rerr := s.inspectHardwareLocked(requestID)
	if rerr != nil {
		return nil, rerr
	}

	res := &notaryipc.GetStatusResult{
		Platform:        "linux",
		HardwareBackend: notaryipc.BackendLinuxTPM2,
		Simulated:       hw.info.Simulated,
	}

	if hw.info.InLockout {
		if hw.state != nil {
			res.DeviceID = hw.state.DeviceID
			res.KeyProvisioned = true
		}
		res.SessionState = notaryipc.SessionStateTPMLockout
		res.AuthMethod = notaryipc.AuthMethodNone
		return res, nil
	}

	if hw.state == nil {
		res.SessionState = notaryipc.SessionStateUnprovisioned
		res.KeyProvisioned = false
		res.AuthMethod = notaryipc.AuthMethodNone
		return res, nil
	}

	if hw.cleared {
		res.DeviceID = hw.state.DeviceID
		res.KeyProvisioned = false
		res.SessionState = notaryipc.SessionStateTPMCleared
		res.AuthMethod = notaryipc.AuthMethodNone
		return res, nil
	}

	res.DeviceID = hw.state.DeviceID
	res.KeyProvisioned = true
	res.SessionState = notaryipc.SessionStateHardwareReady
	res.AuthMethod = notaryipc.AuthMethodTPMHardware
	return res, nil
}

// ExportIdentity returns the TPM 2.0 public identity material, auto-provisioning on first
// use and requiring force_reprovision=true to replace keys invalidated by Clear-TPM.
func (s *Service) ExportIdentity(requestID string, params notaryipc.ExportIdentityParams) (*notaryipc.ExportIdentityResult, *notaryipc.RPCError) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Explicit force_reprovision bypasses state.json/handle inspection so operators can
	// recover cleanly even from corrupt state.json or incompatible stale handles.
	if params.ForceReprovision {
		info, err := s.backend.GetInfo()
		if err != nil {
			return nil, mapBackendError(requestID, err)
		}
		if info.InLockout {
			return nil, lockoutError(requestID)
		}
		st, prov, durMs, perr := s.provisionAndSaveLocked(requestID, true)
		if perr != nil {
			return nil, perr
		}
		return &notaryipc.ExportIdentityResult{
			DeviceID:             st.DeviceID,
			HardwareBackend:      notaryipc.BackendLinuxTPM2,
			KeyAlgorithm:         notaryipc.KeyAlgorithmES256,
			RootPublicKeyPEM:     prov.SK.PublicKeyPEM,
			KeyFingerprintSHA256: st.SKFingerprint,
			ProvisionedAt:        st.ProvisionedAt,
			TPMAttestationKeyPEM: prov.AK.PublicKeyPEM,
			TPMSKCertifyInfoB64:  st.SKCertifyInfoB64,
			TPMSKCertifySigB64:   st.SKCertifySigB64,
			TPMEKCertPEM:         prov.EKCertPEM,
			ProvisionDurationMs:  durMs,
		}, nil
	}

	hw, rerr := s.inspectHardwareLocked(requestID)
	if rerr != nil {
		return nil, rerr
	}
	if hw.info.InLockout {
		return nil, lockoutError(requestID)
	}
	if hw.cleared {
		return nil, clearedError(requestID, hw.clearMsg)
	}

	if hw.state == nil {
		if !params.AutoProvisionEnabled() {
			return nil, invalidRequestErr(requestID, "device identity is unprovisioned and auto_provision is false")
		}
		st, prov, durMs, perr := s.provisionAndSaveLocked(requestID, true)
		if perr != nil {
			return nil, perr
		}
		return &notaryipc.ExportIdentityResult{
			DeviceID:             st.DeviceID,
			HardwareBackend:      notaryipc.BackendLinuxTPM2,
			KeyAlgorithm:         notaryipc.KeyAlgorithmES256,
			RootPublicKeyPEM:     prov.SK.PublicKeyPEM,
			KeyFingerprintSHA256: st.SKFingerprint,
			ProvisionedAt:        st.ProvisionedAt,
			TPMAttestationKeyPEM: prov.AK.PublicKeyPEM,
			TPMSKCertifyInfoB64:  st.SKCertifyInfoB64,
			TPMSKCertifySigB64:   st.SKCertifySigB64,
			TPMEKCertPEM:         prov.EKCertPEM,
			ProvisionDurationMs:  durMs,
		}, nil
	}

	ekPEM, _, err := s.backend.ReadEKCert()
	if err != nil {
		return nil, mapBackendError(requestID, err)
	}
	return &notaryipc.ExportIdentityResult{
		DeviceID:             hw.state.DeviceID,
		HardwareBackend:      notaryipc.BackendLinuxTPM2,
		KeyAlgorithm:         notaryipc.KeyAlgorithmES256,
		RootPublicKeyPEM:     hw.skPub.PublicKeyPEM,
		KeyFingerprintSHA256: hw.state.SKFingerprint,
		ProvisionedAt:        hw.state.ProvisionedAt,
		TPMAttestationKeyPEM: hw.akPub.PublicKeyPEM,
		TPMSKCertifyInfoB64:  hw.state.SKCertifyInfoB64,
		TPMSKCertifySigB64:   hw.state.SKCertifySigB64,
		TPMEKCertPEM:         ekPEM,
		ProvisionDurationMs:  0,
	}, nil
}

// UnlockSession auto-provisions TPM keys on first use, validates TPM readiness,
// and returns session_state=hardware_ready with auth_method=tpm_hardware.
func (s *Service) UnlockSession(requestID string, params notaryipc.UnlockSessionParams) (*notaryipc.UnlockSessionResult, *notaryipc.RPCError) {
	if verr := notaryipc.ValidateUnlockParams(params, requestID); verr != nil {
		return nil, verr
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	start := s.clock()
	hw, rerr := s.inspectHardwareLocked(requestID)
	if rerr != nil {
		return nil, rerr
	}
	if hw.info.InLockout {
		return nil, lockoutError(requestID)
	}
	if hw.cleared {
		return nil, clearedError(requestID, hw.clearMsg)
	}

	deviceID := ""
	if hw.state == nil {
		st, _, _, perr := s.provisionAndSaveLocked(requestID, true)
		if perr != nil {
			return nil, perr
		}
		deviceID = st.DeviceID
	} else {
		deviceID = hw.state.DeviceID
	}

	elapsedMs := s.clock().Sub(start).Milliseconds()
	if elapsedMs < 0 {
		elapsedMs = 0
	}
	return &notaryipc.UnlockSessionResult{
		SessionState:     notaryipc.SessionStateHardwareReady,
		DeviceID:         deviceID,
		AuthMethod:       notaryipc.AuthMethodTPMHardware,
		UnlockDurationMs: elapsedMs,
	}, nil
}

// LockSession is an idempotent no-op on Linux TPM 2.0 (which has no ephemeral delegated session).
func (s *Service) LockSession(_ string) (*notaryipc.LockSessionResult, *notaryipc.RPCError) {
	return &notaryipc.LockSessionResult{
		Locked:           true,
		RevokedSessionID: "",
	}, nil
}

// SignProofBundle builds a standard DSSE v1.0 / in-toto v1 hardware execution proof
// bundle (linux_tpm2_v1) and signs its PAE digest using the persistent TPM SK.
func (s *Service) SignProofBundle(requestID string, params notaryipc.SignProofBundleParams) (*notaryipc.SignProofBundleResult, *notaryipc.RPCError) {
	if verr := notaryipc.ValidateSignProofBundleParams(params, requestID); verr != nil {
		return nil, verr
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	start := s.clock()
	hw, rerr := s.inspectHardwareLocked(requestID)
	if rerr != nil {
		return nil, rerr
	}
	if hw.info.InLockout {
		return nil, lockoutError(requestID)
	}
	if hw.cleared {
		return nil, clearedError(requestID, hw.clearMsg)
	}

	st := hw.state
	skHandle := hw.skHandle
	skPub := hw.skPub
	info := hw.info
	sessionReused := true
	ekFP := ""

	if st == nil {
		var prov *ProvisionedKeys
		var perr *notaryipc.RPCError
		st, prov, _, perr = s.provisionAndSaveLocked(requestID, true)
		if perr != nil {
			return nil, perr
		}
		skHandle = DefaultSKHandle
		skPub = &prov.SK
		info = &prov.Info
		ekFP = prov.EKCertFingerprint
		sessionReused = false
	} else {
		var err error
		_, ekFP, err = s.backend.ReadEKCert()
		if err != nil {
			return nil, mapBackendError(requestID, err)
		}
	}

	in := params.StatementInput
	digestKey := "gitTree"
	if in.TreeHashAlgorithm == "git-sha256" {
		digestKey = "gitTreeSha256"
	}

	humanID := st.EnrolledHumanIdentity
	if humanID == "" {
		humanID = "unenrolled:" + st.DeviceID
	}

	stmt := notaryipc.InTotoStatement{
		Type: notaryipc.InTotoStatementTypeV1,
		Subject: []notaryipc.Subject{
			{
				Name:   notaryipc.SubjectNameWorkspaceSnapshot,
				Digest: map[string]string{digestKey: in.TreeSHA},
			},
		},
		PredicateType: notaryipc.PredicateTypeHardwareExecutionV1,
		Predicate: notaryipc.HardwareExecutionPredicate{
			SchemaVersion: notaryipc.PredicateSchemaVersion1,
			CISpecHash:    in.CISpecHash,
			Container: notaryipc.ContainerMetadata{
				ImageDigest:      in.ContainerDigest,
				Platform:         in.ContainerPlatform,
				RuntimeDriver:    in.RuntimeDriver,
				SnapshotIsolated: true,
			},
			Execution: notaryipc.ExecutionMetadata{
				SecretTier: in.SecretTier,
				ExitCode:   0,
				StartedAt:  in.ExecutionStartedAt,
				FinishedAt: in.ExecutionFinishedAt,
				SealedAt:   s.clock().UTC().Format(time.RFC3339),
			},
			Identity: notaryipc.IdentityMetadata{
				DeviceID:       st.DeviceID,
				HumanIdentity:  humanID,
				AgentHarnessID: in.AgentHarnessID,
			},
			Hardware: notaryipc.HardwareEvidence{
				AttestationFormat:  notaryipc.AttestationFormatLinuxTPM2,
				RootKeyFingerprint: st.SKFingerprint,
				KeyAlgorithm:       notaryipc.KeyAlgorithmES256,
				TPM2Evidence: &notaryipc.LinuxTPM2Evidence{
					SigningPublicKeyPEM:     skPub.PublicKeyPEM,
					TPMManufacturer:         info.Manufacturer,
					FirmwareVersion:         info.FirmwareVersion,
					EKCertFingerprintSHA256: ekFP,
				},
			},
		},
	}

	stmtBytes, err := json.Marshal(stmt)
	if err != nil {
		return nil, invalidRequestErr(requestID, fmt.Sprintf("marshal in-toto statement: %v", err))
	}
	pae := notaryipc.DSSEPAE(notaryipc.DSSEPayloadTypeInToto, stmtBytes)
	paeDigest := sha256.Sum256(pae)

	sigDER, err := s.backend.SignDigest(skHandle, paeDigest)
	if err != nil {
		return nil, mapBackendError(requestID, err)
	}

	dsseEnv := notaryipc.DSSEEnvelope{
		PayloadType: notaryipc.DSSEPayloadTypeInToto,
		Payload:     notaryipc.EncodeBase64(stmtBytes),
		Signatures: []notaryipc.DSSESignature{
			{
				KeyID: st.SKFingerprint,
				Sig:   notaryipc.EncodeBase64(sigDER),
			},
		},
	}
	dsseBytes, err := json.Marshal(dsseEnv)
	if err != nil {
		return nil, invalidRequestErr(requestID, fmt.Sprintf("marshal DSSE envelope: %v", err))
	}
	if len(dsseBytes) > notaryipc.MaxProofBundleBytes {
		return nil, invalidRequestErr(requestID, fmt.Sprintf("sealed DSSE proof bundle size %d exceeds %d-byte limit", len(dsseBytes), notaryipc.MaxProofBundleBytes))
	}

	elapsedMs := s.clock().Sub(start).Milliseconds()
	if elapsedMs < 0 {
		elapsedMs = 0
	}
	return &notaryipc.SignProofBundleResult{
		DSSEEnvelope:      dsseEnv,
		SigningDurationMs: elapsedMs,
		SessionReused:     sessionReused,
	}, nil
}

// SignHardwareQuote computes the canonical 32-byte QualifyingData digest and runs
// TPM2_Quote under the restricted persistent AK, returning raw TPMS_ATTEST, DER signature,
// and selected SHA-256 PCR values.
func (s *Service) SignHardwareQuote(requestID string, params notaryipc.SignHardwareQuoteParams) (*notaryipc.SignHardwareQuoteResult, *notaryipc.RPCError) {
	if verr := notaryipc.ValidateSignHardwareQuoteParams(params, requestID); verr != nil {
		return nil, verr
	}

	pcrs, err := normalizePCRSelection(params.PCRSelection)
	if err != nil {
		return nil, invalidRequestErr(requestID, err.Error())
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	hw, rerr := s.inspectHardwareLocked(requestID)
	if rerr != nil {
		return nil, rerr
	}
	if hw.info.InLockout {
		return nil, lockoutError(requestID)
	}
	if hw.cleared {
		return nil, clearedError(requestID, hw.clearMsg)
	}

	st := hw.state
	akHandle := hw.akHandle
	if st == nil {
		var perr *notaryipc.RPCError
		st, _, _, perr = s.provisionAndSaveLocked(requestID, true)
		if perr != nil {
			return nil, perr
		}
		akHandle = DefaultAKHandle
	}

	nonceBytes, err := notaryipc.DecodeBase64Strict(params.NonceB64)
	if err != nil {
		return nil, invalidRequestErr(requestID, fmt.Sprintf("decode nonce_b64: %v", err))
	}

	qd := notaryipc.LinuxTPMQualifyingData(nonceBytes, st.DeviceID, params.Purpose, params.CISpecHash)

	quoteRes, err := s.backend.Quote(akHandle, qd, pcrs)
	if err != nil {
		return nil, mapBackendError(requestID, err)
	}

	return &notaryipc.SignHardwareQuoteResult{
		QuoteVersion:       notaryipc.QuoteVersion1,
		HardwareBackend:    notaryipc.BackendLinuxTPM2,
		DeviceID:           st.DeviceID,
		NonceB64:           params.NonceB64,
		Purpose:            params.Purpose,
		CISpecHash:         params.CISpecHash,
		IssuedAt:           s.clock().UTC().Format(time.RFC3339),
		QuotePayloadB64:    notaryipc.EncodeBase64(quoteRes.AttestBytes),
		SignatureB64:       notaryipc.EncodeBase64(quoteRes.SigDER),
		KeyAlgorithm:       notaryipc.KeyAlgorithmES256,
		SignerPublicKeyPEM: quoteRes.AKPublicPEM,
		TPMPCRValues:       quoteRes.PCRValues,
	}, nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing data after JSON object")
	}
	return nil
}

var statementInputRequiredFields = []string{
	"tree_sha",
	"tree_hash_algorithm",
	"ci_spec_hash",
	"container_digest",
	"container_platform",
	"secret_tier",
	"agent_harness_id",
	"runtime_driver",
	"execution_started_at",
	"execution_finished_at",
	"exit_code",
}

func validateExactJSONObject(raw []byte, allowed, required []string) (map[string]json.RawMessage, error) {
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, k := range allowed {
		allowedSet[k] = struct{}{}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("expected JSON object")
	}
	fields := make(map[string]json.RawMessage, len(allowed))
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, ok := ktok.(string)
		if !ok {
			return nil, errors.New("expected string JSON key")
		}
		if _, dup := fields[k]; dup {
			return nil, fmt.Errorf("duplicate field %q", k)
		}
		if _, ok := allowedSet[k]; !ok {
			return nil, fmt.Errorf("unexpected or mis-cased field %q", k)
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, err
		}
		if bytes.Equal(bytes.TrimSpace(val), []byte("null")) {
			return nil, fmt.Errorf("field %q must not be null", k)
		}
		fields[k] = val
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected trailing data after JSON object")
	}
	for _, reqKey := range required {
		if _, ok := fields[reqKey]; !ok {
			return nil, fmt.Errorf("missing required field %q", reqKey)
		}
	}
	return fields, nil
}

func invalidRequestErr(requestID, msg string) *notaryipc.RPCError {
	return &notaryipc.RPCError{
		Code:            notaryipc.CodeInvalidRequest,
		Message:         msg,
		FallbackAllowed: false,
		RequestID:       requestID,
	}
}

func stateCorruptError(requestID string, err error) *notaryipc.RPCError {
	return &notaryipc.RPCError{
		Code:            notaryipc.CodeTPMMissing,
		Message:         fmt.Sprintf("load Linux notary state: %v", err),
		Remediation:     "Verify /var/lib/semel-notary/state.json permissions (0600 semel-notary:semel-notary) and JSON integrity, or run `semel identity export --force-reprovision` to mint a replacement Device Identity.",
		FallbackAllowed: true,
		RequestID:       requestID,
	}
}

func lockoutError(requestID string) *notaryipc.RPCError {
	return &notaryipc.RPCError{
		Code:            notaryipc.CodeAuthLockout,
		Message:         "Linux TPM 2.0 is in dictionary-attack lockout mode (TPM_RC_LOCKOUT)",
		Remediation:     "Wait for the TPM dictionary-attack lockout recovery interval or clear lockout with platform privileges (`tpm2_dictionarylockout --clear-lockout`), then retry.",
		FallbackAllowed: true,
		RequestID:       requestID,
		Retryable:       true,
	}
}

func clearedError(requestID, detail string) *notaryipc.RPCError {
	if detail == "" {
		detail = "stored TPM 2.0 key handle was invalidated by Clear-TPM or firmware reset; prior device identity is dead"
	}
	return &notaryipc.RPCError{
		Code:            notaryipc.CodeTPMCleared,
		Message:         detail,
		Remediation:     "Run `semel identity export --force-reprovision` to evict stale handles and provision a replacement TPM 2.0 Device Identity, then re-enroll the new public key.",
		FallbackAllowed: true,
		RequestID:       requestID,
	}
}

func mapBackendError(requestID string, err error) *notaryipc.RPCError {
	switch {
	case errors.Is(err, ErrSimulatedTPM):
		return &notaryipc.RPCError{
			Code:            notaryipc.CodeSimulatedKeyRejected,
			Message:         "simulated or software-backed TPM device rejected in production mode",
			Remediation:     "Run Semel on a Linux host equipped with a genuine hardware TPM 2.0 device (/dev/tpmrm0). Software-key fallback is never permitted.",
			FallbackAllowed: false,
			RequestID:       requestID,
		}
	case errors.Is(err, ErrTPMLockout):
		return lockoutError(requestID)
	case errors.Is(err, ErrTPMMissing):
		return &notaryipc.RPCError{
			Code:            notaryipc.CodeTPMMissing,
			Message:         fmt.Sprintf("hardware TPM 2.0 device unavailable: %v", err),
			Remediation:     "Enable TPM 2.0 in BIOS/UEFI, verify /dev/tpmrm0 exists, and ensure semel-notary.service runs with SupplementaryGroups=tss and DeviceAllow=/dev/tpmrm0 rwm. Software-key fallback is never permitted.",
			FallbackAllowed: true,
			RequestID:       requestID,
		}
	case errors.Is(err, ErrHandleNotFound):
		return clearedError(requestID, err.Error())
	default:
		return &notaryipc.RPCError{
			Code:            notaryipc.CodeTPMMissing,
			Message:         fmt.Sprintf("TPM 2.0 hardware operation failed: %v", err),
			Remediation:     "Check `journalctl -u semel-notary.service` and kernel TPM logs (`dmesg | grep -i tpm`), then retry.",
			FallbackAllowed: true,
			RequestID:       requestID,
		}
	}
}

func marshalErrorResponse(requestID string, rpcErr *notaryipc.RPCError) []byte {
	safeReqID := ""
	if notaryipc.IsValidRequestID(requestID) {
		safeReqID = requestID
	}
	cp := *rpcErr
	if notaryipc.IsValidRequestID(cp.RequestID) {
		safeReqID = cp.RequestID
	}
	if safeReqID == "" {
		safeReqID = notaryipc.NewRequestID()
	}
	cp.RequestID = safeReqID

	env := notaryipc.ResponseEnvelope{
		ProtocolVersion: notaryipc.ProtocolVersion,
		RequestID:       safeReqID,
		OK:              false,
		Error:           &cp,
	}
	raw, err := json.Marshal(env)
	if err == nil && len(raw) <= notaryipc.MaxMessageBytes {
		return raw
	}

	// Fallback to a bounded error frame so WriteFrame never fails due to an oversized message.
	fallback := notaryipc.ResponseEnvelope{
		ProtocolVersion: notaryipc.ProtocolVersion,
		RequestID:       safeReqID,
		OK:              false,
		Error: &notaryipc.RPCError{
			Code:            cp.Code,
			Message:         truncateUTF8(cp.Message, 1024),
			Remediation:     truncateUTF8(cp.Remediation, 1024),
			FallbackAllowed: cp.FallbackAllowed,
			RequestID:       safeReqID,
			Retryable:       cp.Retryable,
		},
	}
	if fallback.Error.Code == "" {
		fallback.Error.Code = notaryipc.CodeInvalidRequest
	}
	if fallback.Error.Message == "" {
		fallback.Error.Message = "notary error response exceeded maximum IPC frame size"
	}
	out, _ := json.Marshal(fallback)
	return out
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 3 {
		return s[:maxBytes]
	}
	cut := maxBytes - 3
	for cut > 0 && (s[cut]&0xc0) == 0x80 {
		cut--
	}
	return s[:cut] + "..."
}
