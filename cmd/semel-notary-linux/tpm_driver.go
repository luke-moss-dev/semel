package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/luke-moss-dev/semel/pkg/notaryipc"
)

const (
	// Standard TCG EK Credential Profile NV indices for ECC P-256 and RSA-2048 EK certificates.
	nvIndexEKCertECCP256 uint32 = 0x01C0000A
	nvIndexEKCertRSA2048 uint32 = 0x01C00002

	// TPM2_NV_Read chunk size safe across discrete and firmware TPM 2.0 implementations.
	nvReadChunkSize uint16 = 512

	// Bit 9 of TPMA_PERMANENT indicates TPM dictionary-attack lockout mode (inLockout).
	tpmaPermanentInLockout uint32 = 1 << 9

	// Maximum pagination rounds for TPM2_GetCapability property loops.
	maxCapabilityPages = 16
)

// TPMDriver executes real TPM 2.0 commands through go-tpm over a lazily opened transport.
type TPMDriver struct {
	mu     sync.Mutex
	opener func() (transport.TPMCloser, error)
	tpm    transport.TPMCloser

	// Per-connection cached immutable hardware identity and EK cert (cleared on reset/close).
	fixedInfoCached bool
	fixedInfo       TPMInfo
	ekCertCached    bool
	ekCertPEM       string
	ekCertFP        string
}

// NewTPMDriver constructs a TPMDriver using opener to obtain a TPM 2.0 transport.
func NewTPMDriver(opener func() (transport.TPMCloser, error)) *TPMDriver {
	return &TPMDriver{opener: opener}
}

// Close closes the underlying TPM transport if open and clears cached per-connection state.
func (d *TPMDriver) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.fixedInfoCached = false
	d.fixedInfo = TPMInfo{}
	d.ekCertCached = false
	d.ekCertPEM = ""
	d.ekCertFP = ""
	if d.tpm == nil {
		return nil
	}
	err := d.tpm.Close()
	d.tpm = nil
	return err
}

func (d *TPMDriver) ensureOpenLocked() (transport.TPMCloser, error) {
	if d.tpm != nil {
		return d.tpm, nil
	}
	if d.opener == nil {
		return nil, ErrTPMMissing
	}
	t, err := d.opener()
	if err != nil {
		return nil, err
	}
	d.tpm = t
	return d.tpm, nil
}

func (d *TPMDriver) resetTransportLocked() {
	d.fixedInfoCached = false
	d.fixedInfo = TPMInfo{}
	d.ekCertCached = false
	d.ekCertPEM = ""
	d.ekCertFP = ""
	if d.tpm != nil {
		_ = d.tpm.Close()
		d.tpm = nil
	}
}

func isTPMRCError(err error) bool {
	if err == nil {
		return false
	}
	var rc tpm2.TPMRC
	if errors.As(err, &rc) {
		return true
	}
	var fmt1 tpm2.TPMFmt1Error
	return errors.As(err, &fmt1)
}

func (d *TPMDriver) handleCommandErrorLocked(err error) error {
	if err == nil {
		return nil
	}
	if !isTPMRCError(err) && !errors.Is(err, ErrSimulatedTPM) && !errors.Is(err, ErrTPMLockout) && !errors.Is(err, ErrHandleNotFound) {
		d.resetTransportLocked()
	}
	return classifyTPMError(err)
}

func classifyTPMError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrTPMMissing) || errors.Is(err, ErrTPMLockout) ||
		errors.Is(err, ErrSimulatedTPM) || errors.Is(err, ErrHandleNotFound) {
		return err
	}
	if errors.Is(err, tpm2.TPMRCLockout) {
		return fmt.Errorf("%w: %v", ErrTPMLockout, err)
	}
	if errors.Is(err, tpm2.TPMRCHandle) || errors.Is(err, tpm2.TPMRCReferenceH0) {
		return fmt.Errorf("%w: %v", ErrHandleNotFound, err)
	}
	return err
}

// GetInfo reads fixed manufacturer/vendor/firmware properties and live DA lockout state
// from the TPM, enforcing the production simulated-TPM rejection policy.
func (d *TPMDriver) GetInfo() (*TPMInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.getInfoLocked(true)
}

// getInfoLocked verifies fixed TPM properties (cached per open connection) and
// optionally queries live TPM_PT_PERMANENT lockout state. Always enforces CheckSimulatedPolicy.
func (d *TPMDriver) getInfoLocked(refreshPermanent bool) (*TPMInfo, error) {
	t, err := d.ensureOpenLocked()
	if err != nil {
		return nil, err
	}

	if !d.fixedInfoCached {
		fixedProps := make(map[tpm2.TPMPT]uint32)
		if err := readTPMPropertiesRange(t, tpm2.TPMPTManufacturer, tpm2.TPMPTFirmwareVersion2, fixedProps); err != nil {
			d.resetTransportLocked()
			return nil, classifyTPMError(fmt.Errorf("read TPM fixed properties: %w", err))
		}
		mfgVal, ok := fixedProps[tpm2.TPMPTManufacturer]
		if !ok || mfgVal == 0 {
			d.resetTransportLocked()
			return nil, errors.New("TPM did not report a valid non-zero TPM_PT_MANUFACTURER")
		}

		mfg := strings.TrimRight(decodeASCIIUint32(mfgVal), "\x00")
		var vendorBuf strings.Builder
		for _, pt := range []tpm2.TPMPT{
			tpm2.TPMPTVendorString1,
			tpm2.TPMPTVendorString2,
			tpm2.TPMPTVendorString3,
			tpm2.TPMPTVendorString4,
		} {
			if v, ok := fixedProps[pt]; ok && v != 0 {
				vendorBuf.WriteString(strings.TrimRight(decodeASCIIUint32(v), "\x00"))
			}
		}

		fw1 := fixedProps[tpm2.TPMPTFirmwareVersion1]
		fw2 := fixedProps[tpm2.TPMPTFirmwareVersion2]
		fwVersion := fmt.Sprintf("%d.%d.%d.%d", fw1>>16, fw1&0xffff, fw2>>16, fw2&0xffff)

		d.fixedInfo = TPMInfo{
			Manufacturer:    mfg,
			VendorString:    vendorBuf.String(),
			FirmwareVersion: fwVersion,
		}
		d.fixedInfoCached = true
	}

	info := d.fixedInfo
	if err := CheckSimulatedPolicy(&info); err != nil {
		return nil, err
	}

	if refreshPermanent {
		permProps := make(map[tpm2.TPMPT]uint32)
		if err := readTPMPropertiesRange(t, tpm2.TPMPTPermanent, tpm2.TPMPTPermanent, permProps); err != nil {
			d.resetTransportLocked()
			return nil, classifyTPMError(fmt.Errorf("read TPM_PT_PERMANENT: %w", err))
		}
		permVal, ok := permProps[tpm2.TPMPTPermanent]
		if !ok {
			d.resetTransportLocked()
			return nil, errors.New("TPM did not return TPM_PT_PERMANENT capability")
		}
		info.InLockout = (permVal & tpmaPermanentInLockout) != 0
	}

	return &info, nil
}

// readTPMPropertiesRange paginates TPM2_GetCapability across rsp.MoreData in a bounded loop
// to collect all properties from start through endProp inclusive.
func readTPMPropertiesRange(t transport.TPM, start, endProp tpm2.TPMPT, out map[tpm2.TPMPT]uint32) error {
	nextProp := uint32(start)
	for range maxCapabilityPages {
		count := uint32(16)
		if endProp >= tpm2.TPMPT(nextProp) {
			span := uint32(endProp) - nextProp + 1
			if span < count {
				count = span
			}
		}
		rsp, err := tpm2.GetCapability{
			Capability:    tpm2.TPMCapTPMProperties,
			Property:      nextProp,
			PropertyCount: count,
		}.Execute(t)
		if err != nil {
			return err
		}
		tp, err := rsp.CapabilityData.Data.TPMProperties()
		if err != nil {
			return err
		}
		if len(tp.TPMProperty) == 0 {
			break
		}
		var maxSeen uint32
		for _, p := range tp.TPMProperty {
			out[p.Property] = p.Value
			if uint32(p.Property) > maxSeen {
				maxSeen = uint32(p.Property)
			}
		}
		if !rsp.MoreData || maxSeen >= uint32(endProp) || maxSeen < nextProp {
			break
		}
		nextProp = maxSeen + 1
	}
	return nil
}

func decodeASCIIUint32(v uint32) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return string(b[:])
}

// ReadPublic reads the public area of a persistent handle, validates its P-256 curve,
// SHA-256 NameAlg, and non-exportable ObjectAttributes (unrestricted SK vs restricted AK),
// and returns its SPKI PEM and fingerprint.
func (d *TPMDriver) ReadPublic(handle uint32, expectRestricted bool) (*KeyInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if _, err := d.getInfoLocked(false); err != nil {
		return nil, err
	}
	t, err := d.ensureOpenLocked()
	if err != nil {
		return nil, err
	}
	ki, _, _, err := readPersistentKey(t, handle, expectRestricted)
	if err != nil {
		return nil, d.handleCommandErrorLocked(err)
	}
	return ki, nil
}

func readPersistentKey(t transport.TPM, handle uint32, expectRestricted bool) (*KeyInfo, tpm2.TPM2BName, *ecdsa.PublicKey, error) {
	rsp, err := tpm2.ReadPublic{
		ObjectHandle: tpm2.TPMHandle(handle),
	}.Execute(t)
	if err != nil {
		return nil, tpm2.TPM2BName{}, nil, err
	}
	pub, err := rsp.OutPublic.Contents()
	if err != nil {
		return nil, tpm2.TPM2BName{}, nil, fmt.Errorf("parse TPM public area for handle 0x%08x: %w", handle, err)
	}
	if err := validatePersistentKeyPublic(handle, pub, expectRestricted); err != nil {
		return nil, tpm2.TPM2BName{}, nil, err
	}
	cryptoPub, err := tpm2.Pub(*pub)
	if err != nil {
		return nil, tpm2.TPM2BName{}, nil, fmt.Errorf("convert TPM public key for handle 0x%08x: %w", handle, err)
	}
	ecPub, ok := cryptoPub.(*ecdsa.PublicKey)
	if !ok {
		return nil, tpm2.TPM2BName{}, nil, fmt.Errorf("handle 0x%08x is not an ECDSA key (%T)", handle, cryptoPub)
	}
	if ecPub.Curve != elliptic.P256() {
		return nil, tpm2.TPM2BName{}, nil, fmt.Errorf("handle 0x%08x uses unsupported curve (expected NIST P-256)", handle)
	}
	spkiDER, err := x509.MarshalPKIXPublicKey(ecPub)
	if err != nil {
		return nil, tpm2.TPM2BName{}, nil, fmt.Errorf("marshal SPKI DER for handle 0x%08x: %w", handle, err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: spkiDER,
	})
	return &KeyInfo{
		Handle:       handle,
		PublicKeyPEM: string(pemBytes),
		Fingerprint:  notaryipc.SPKIFingerprint(spkiDER),
	}, rsp.Name, ecPub, nil
}

func validatePersistentKeyPublic(handle uint32, pub *tpm2.TPMTPublic, expectRestricted bool) error {
	if pub.Type != tpm2.TPMAlgECC {
		return fmt.Errorf("handle 0x%08x has unsupported key type 0x%04x (expected ECC)", handle, pub.Type)
	}
	if pub.NameAlg != tpm2.TPMAlgSHA256 {
		return fmt.Errorf("handle 0x%08x has unsupported NameAlg 0x%04x (expected SHA-256)", handle, pub.NameAlg)
	}
	attrs := pub.ObjectAttributes
	if !attrs.FixedTPM || !attrs.FixedParent || !attrs.SensitiveDataOrigin || !attrs.SignEncrypt {
		return fmt.Errorf("handle 0x%08x missing required non-exportable signing attributes (FixedTPM=%v FixedParent=%v SensitiveDataOrigin=%v SignEncrypt=%v)",
			handle, attrs.FixedTPM, attrs.FixedParent, attrs.SensitiveDataOrigin, attrs.SignEncrypt)
	}
	if attrs.Restricted != expectRestricted {
		return fmt.Errorf("handle 0x%08x has Restricted=%v, expected %v", handle, attrs.Restricted, expectRestricted)
	}
	eccDetail, err := pub.Parameters.ECCDetail()
	if err != nil {
		return fmt.Errorf("handle 0x%08x missing ECC parameters: %w", handle, err)
	}
	if eccDetail.CurveID != tpm2.TPMECCNistP256 {
		return fmt.Errorf("handle 0x%08x has CurveID 0x%04x (expected NIST P-256)", handle, eccDetail.CurveID)
	}
	return nil
}

// EvictHandles removes any existing persistent objects at the specified TPM handles.
func (d *TPMDriver) EvictHandles(handles ...uint32) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if _, err := d.getInfoLocked(false); err != nil {
		return err
	}
	var firstErr error
	for _, h := range handles {
		t, err := d.ensureOpenLocked()
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			break
		}
		if err := evictHandleIfPresent(t, h); err != nil {
			mapped := d.handleCommandErrorLocked(err)
			if firstErr == nil {
				firstErr = mapped
			}
		}
	}
	return firstErr
}

// Provision creates a transient ECC P-256 SRK under TPMRHOwner, derives and persists
// unrestricted SK (skHandle) and restricted AK (akHandle) with non-exportable attributes,
// runs and validates TPM2_Certify(SK, AK), and reads any optional EK certificate from NVRAM.
// Any failure before completion rolls back newly persisted handles so none are orphaned.
func (d *TPMDriver) Provision(skHandle, akHandle uint32, forceEvict bool) (*ProvisionedKeys, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	info, err := d.getInfoLocked(true)
	if err != nil {
		return nil, err
	}
	if info.InLockout {
		return nil, ErrTPMLockout
	}

	t, err := d.ensureOpenLocked()
	if err != nil {
		return nil, err
	}

	if forceEvict {
		if err := evictHandleIfPresent(t, skHandle); err != nil {
			return nil, d.handleCommandErrorLocked(fmt.Errorf("evict stale SK handle 0x%08x: %w", skHandle, err))
		}
		if err := evictHandleIfPresent(t, akHandle); err != nil {
			return nil, d.handleCommandErrorLocked(fmt.Errorf("evict stale AK handle 0x%08x: %w", akHandle, err))
		}
	}

	// Create transient ECC P-256 Storage Root Key under TPMRHOwner.
	srkRsp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(t)
	if err != nil {
		return nil, d.handleCommandErrorLocked(fmt.Errorf("create transient P-256 SRK: %w", err))
	}
	defer func() {
		if d.tpm != nil {
			_, _ = tpm2.FlushContext{FlushHandle: srkRsp.ObjectHandle}.Execute(d.tpm)
		}
	}()

	srkAuth := tpm2.AuthHandle{
		Handle: srkRsp.ObjectHandle,
		Name:   srkRsp.Name,
		Auth:   tpm2.PasswordAuth(nil),
	}

	committed := false
	skPersisted := false
	akPersisted := false
	defer func() {
		if committed {
			return
		}
		rb, err := d.ensureOpenLocked()
		if err != nil {
			return
		}
		if akPersisted {
			_ = evictHandleIfPresent(rb, akHandle)
		}
		if skPersisted {
			_ = evictHandleIfPresent(rb, skHandle)
		}
	}()

	// Derive and persist unrestricted ECDSA P-256 Proof Signing Key (SK).
	if err := createAndPersistKey(t, srkAuth, skTemplate(), skHandle); err != nil {
		return nil, d.handleCommandErrorLocked(fmt.Errorf("provision persistent SK 0x%08x: %w", skHandle, err))
	}
	skPersisted = true

	// Derive and persist restricted ECDSA P-256 Attestation Key (AK).
	if err := createAndPersistKey(t, srkAuth, akTemplate(), akHandle); err != nil {
		return nil, d.handleCommandErrorLocked(fmt.Errorf("provision persistent AK 0x%08x: %w", akHandle, err))
	}
	akPersisted = true

	skInfo, skName, _, err := readPersistentKey(t, skHandle, false)
	if err != nil {
		return nil, d.handleCommandErrorLocked(fmt.Errorf("read provisioned SK public key: %w", err))
	}
	akInfo, akName, akECPub, err := readPersistentKey(t, akHandle, true)
	if err != nil {
		return nil, d.handleCommandErrorLocked(fmt.Errorf("read provisioned AK public key: %w", err))
	}

	// Certify SK under restricted AK via TPM2_Certify.
	certRsp, err := tpm2.Certify{
		ObjectHandle: tpm2.AuthHandle{
			Handle: tpm2.TPMHandle(skHandle),
			Name:   skName,
			Auth:   tpm2.PasswordAuth(nil),
		},
		SignHandle: tpm2.AuthHandle{
			Handle: tpm2.TPMHandle(akHandle),
			Name:   akName,
			Auth:   tpm2.PasswordAuth(nil),
		},
		InScheme: tpm2.TPMTSigScheme{
			Scheme: tpm2.TPMAlgNull,
		},
	}.Execute(t)
	if err != nil {
		return nil, d.handleCommandErrorLocked(fmt.Errorf("TPM2_Certify SK under AK: %w", err))
	}

	certifyBytes := certRsp.CertifyInfo.Bytes()
	certifyAttest, err := tpm2.Unmarshal[tpm2.TPMSAttest](certifyBytes)
	if err != nil {
		return nil, fmt.Errorf("unmarshal TPM2_Certify TPMS_ATTEST: %w", err)
	}
	if certifyAttest.Magic != tpm2.TPMGeneratedValue {
		return nil, fmt.Errorf("TPM2_Certify TPMS_ATTEST magic 0x%08x != TPM_GENERATED_VALUE", uint32(certifyAttest.Magic))
	}
	if certifyAttest.Type != tpm2.TPMSTAttestCertify {
		return nil, fmt.Errorf("TPM2_Certify TPMS_ATTEST type 0x%04x != TPM_ST_ATTEST_CERTIFY", uint16(certifyAttest.Type))
	}
	certInfo, err := certifyAttest.Attested.Certify()
	if err != nil {
		return nil, fmt.Errorf("extract TPM2_Certify attested info: %w", err)
	}
	if !bytes.Equal(certInfo.Name.Buffer, skName.Buffer) {
		return nil, errors.New("TPM2_Certify certified Name does not match persistent SK Name")
	}

	certifySigDER, err := encodeTPMECDSASignatureDER(certRsp.Signature)
	if err != nil {
		return nil, fmt.Errorf("encode TPM2_Certify signature: %w", err)
	}

	// Self-verify the TPM2_Certify proof against AK before committing.
	certifyDigest := sha256.Sum256(certifyBytes)
	if !ecdsa.VerifyASN1(akECPub, certifyDigest[:], certifySigDER) {
		return nil, errors.New("self-verification of TPM2_Certify signature under AK failed")
	}

	ekPEM, ekFP, err := d.readEKCertLocked(t)
	if err != nil {
		return nil, d.handleCommandErrorLocked(err)
	}

	committed = true
	return &ProvisionedKeys{
		SK:                *skInfo,
		AK:                *akInfo,
		CertifyInfo:       certifyBytes,
		CertifySigDER:     certifySigDER,
		EKCertPEM:         ekPEM,
		EKCertFingerprint: ekFP,
		Info:              *info,
	}, nil
}

func skTemplate() tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			SignEncrypt:         true,
			Restricted:          false,
		},
		Parameters: tpm2.NewTPMUPublicParms(
			tpm2.TPMAlgECC,
			&tpm2.TPMSECCParms{
				Scheme: tpm2.TPMTECCScheme{
					Scheme: tpm2.TPMAlgECDSA,
					Details: tpm2.NewTPMUAsymScheme(
						tpm2.TPMAlgECDSA,
						&tpm2.TPMSSigSchemeECDSA{
							HashAlg: tpm2.TPMAlgSHA256,
						},
					),
				},
				CurveID: tpm2.TPMECCNistP256,
			},
		),
	}
}

func akTemplate() tpm2.TPMTPublic {
	tmpl := skTemplate()
	tmpl.ObjectAttributes.Restricted = true
	return tmpl
}

func createAndPersistKey(t transport.TPM, parent tpm2.AuthHandle, pub tpm2.TPMTPublic, persistentHandle uint32) error {
	createRsp, err := tpm2.Create{
		ParentHandle: parent,
		InPublic:     tpm2.New2B(pub),
	}.Execute(t)
	if err != nil {
		return err
	}
	loadRsp, err := tpm2.Load{
		ParentHandle: parent,
		InPrivate:    createRsp.OutPrivate,
		InPublic:     createRsp.OutPublic,
	}.Execute(t)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = tpm2.FlushContext{FlushHandle: loadRsp.ObjectHandle}.Execute(t)
	}()

	_, err = tpm2.EvictControl{
		Auth: tpm2.TPMRHOwner,
		ObjectHandle: &tpm2.NamedHandle{
			Handle: loadRsp.ObjectHandle,
			Name:   loadRsp.Name,
		},
		PersistentHandle: tpm2.TPMHandle(persistentHandle),
	}.Execute(t)
	return err
}

func evictHandleIfPresent(t transport.TPM, handle uint32) error {
	pubRsp, err := tpm2.ReadPublic{
		ObjectHandle: tpm2.TPMHandle(handle),
	}.Execute(t)
	if err != nil {
		if errors.Is(err, tpm2.TPMRCHandle) || errors.Is(err, tpm2.TPMRCReferenceH0) {
			return nil
		}
		return err
	}
	_, err = tpm2.EvictControl{
		Auth: tpm2.TPMRHOwner,
		ObjectHandle: &tpm2.NamedHandle{
			Handle: tpm2.TPMHandle(handle),
			Name:   pubRsp.Name,
		},
		PersistentHandle: tpm2.TPMHandle(handle),
	}.Execute(t)
	return err
}

// ReadEKCert reads an optional Endorsement Key X.509 certificate from TPM NVRAM,
// caching the immutable result for the lifetime of the open TPM transport connection.
func (d *TPMDriver) ReadEKCert() (string, string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if _, err := d.getInfoLocked(false); err != nil {
		return "", "", err
	}
	t, err := d.ensureOpenLocked()
	if err != nil {
		return "", "", err
	}
	pemStr, fp, err := d.readEKCertLocked(t)
	if err != nil {
		return "", "", d.handleCommandErrorLocked(err)
	}
	return pemStr, fp, nil
}

func (d *TPMDriver) readEKCertLocked(t transport.TPM) (string, string, error) {
	if d.ekCertCached {
		return d.ekCertPEM, d.ekCertFP, nil
	}
	pemStr, fp, err := readEKCertFromNVRAM(t)
	if err != nil {
		return "", "", err
	}
	d.ekCertCached = true
	d.ekCertPEM = pemStr
	d.ekCertFP = fp
	return pemStr, fp, nil
}

func readEKCertFromNVRAM(t transport.TPM) (string, string, error) {
	for _, idx := range []uint32{nvIndexEKCertECCP256, nvIndexEKCertRSA2048} {
		raw, present, err := readNVIndex(t, idx)
		if err != nil {
			return "", "", err
		}
		if !present || len(raw) == 0 {
			continue
		}
		cert, err := parseDERCertificateFromNV(raw)
		if err != nil {
			continue
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert.Raw,
		})
		sum := sha256.Sum256(cert.Raw)
		return string(pemBytes), "sha256:" + hex.EncodeToString(sum[:]), nil
	}
	return "", "", nil
}

func readNVIndex(t transport.TPM, index uint32) ([]byte, bool, error) {
	pubRsp, err := tpm2.NVReadPublic{
		NVIndex: tpm2.TPMHandle(index),
	}.Execute(t)
	if err != nil {
		if errors.Is(err, tpm2.TPMRCHandle) || errors.Is(err, tpm2.TPMRCReferenceH0) {
			return nil, false, nil
		}
		return nil, false, err
	}
	nvPub, err := pubRsp.NVPublic.Contents()
	if err != nil {
		return nil, false, nil
	}
	// Check readable attributes up front to avoid triggering DA counter increments with wrong auth.
	if !nvPub.Attributes.OwnerRead && !nvPub.Attributes.AuthRead {
		return nil, false, nil
	}
	total := int(nvPub.DataSize)
	if total == 0 || total > 16384 {
		return nil, false, nil
	}

	out := make([]byte, 0, total)
	for offset := 0; offset < total; {
		chunk := int(nvReadChunkSize)
		if remaining := total - offset; remaining < chunk {
			chunk = remaining
		}
		data, err := readNVChunk(t, index, pubRsp.NVName, nvPub.Attributes, uint16(offset), uint16(chunk))
		if err != nil {
			if errors.Is(err, tpm2.TPMRCNVUninitialized) || errors.Is(err, tpm2.TPMRCNVLocked) || errors.Is(err, tpm2.TPMRCNVAuthorization) {
				return nil, false, nil
			}
			return nil, false, err
		}
		if len(data) == 0 {
			break
		}
		out = append(out, data...)
		offset += len(data)
	}
	return out, true, nil
}

func readNVChunk(t transport.TPM, index uint32, nvName tpm2.TPM2BName, attrs tpm2.TPMANV, offset, size uint16) ([]byte, error) {
	nvHandle := tpm2.NamedHandle{
		Handle: tpm2.TPMHandle(index),
		Name:   nvName,
	}
	if attrs.OwnerRead {
		rsp, err := tpm2.NVRead{
			AuthHandle: tpm2.TPMRHOwner,
			NVIndex:    nvHandle,
			Size:       size,
			Offset:     offset,
		}.Execute(t)
		if err == nil {
			return rsp.Data.Buffer, nil
		}
		if !attrs.AuthRead || !isTPMRCError(err) || errors.Is(err, tpm2.TPMRCLockout) {
			return nil, err
		}
	}
	if attrs.AuthRead {
		rsp, err := tpm2.NVRead{
			AuthHandle: tpm2.AuthHandle{
				Handle: tpm2.TPMHandle(index),
				Name:   nvName,
				Auth:   tpm2.PasswordAuth(nil),
			},
			NVIndex: nvHandle,
			Size:    size,
			Offset:  offset,
		}.Execute(t)
		if err != nil {
			return nil, err
		}
		return rsp.Data.Buffer, nil
	}
	return nil, tpm2.TPMRCNVAuthorization
}

func parseDERCertificateFromNV(raw []byte) (*x509.Certificate, error) {
	if cert, err := x509.ParseCertificate(raw); err == nil {
		return cert, nil
	}
	// Some TPM manufacturers zero-pad the NV slot after the ASN.1 SEQUENCE; extract exact DER element.
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(raw, &seq); err == nil && len(seq.FullBytes) > 0 {
		return x509.ParseCertificate(seq.FullBytes)
	}
	return nil, errors.New("NV index contents are not a valid X.509 DER certificate")
}

// SignDigest signs a 32-byte SHA-256 digest with the unrestricted persistent SK
// and returns the ASN.1 DER encoded ECDSA signature.
func (d *TPMDriver) SignDigest(skHandle uint32, digest [32]byte) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if _, err := d.getInfoLocked(false); err != nil {
		return nil, err
	}
	t, err := d.ensureOpenLocked()
	if err != nil {
		return nil, err
	}

	_, skName, _, err := readPersistentKey(t, skHandle, false)
	if err != nil {
		return nil, d.handleCommandErrorLocked(err)
	}

	rsp, err := tpm2.Sign{
		KeyHandle: tpm2.AuthHandle{
			Handle: tpm2.TPMHandle(skHandle),
			Name:   skName,
			Auth:   tpm2.PasswordAuth(nil),
		},
		Digest: tpm2.TPM2BDigest{Buffer: digest[:]},
		InScheme: tpm2.TPMTSigScheme{
			Scheme: tpm2.TPMAlgNull,
		},
		Validation: tpm2.TPMTTKHashCheck{
			Tag:       tpm2.TPMSTHashCheck,
			Hierarchy: tpm2.TPMRHNull,
		},
	}.Execute(t)
	if err != nil {
		return nil, d.handleCommandErrorLocked(fmt.Errorf("TPM2_Sign with SK 0x%08x: %w", skHandle, err))
	}
	return encodeTPMECDSASignatureDER(rsp.Signature)
}

// Quote executes TPM2_Quote under the restricted persistent AK with the supplied
// 32-byte QualifyingData, reads the SHA-256 PCR digest for every selected PCR, and
// verifies the read PCR values hash to the signed TPMS_QUOTE_INFO.PCRDigest.
func (d *TPMDriver) Quote(akHandle uint32, qualifyingData [32]byte, pcrs []int) (*QuoteResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	selectedPCRs, err := normalizePCRSelection(pcrs)
	if err != nil {
		return nil, err
	}

	if _, err := d.getInfoLocked(false); err != nil {
		return nil, err
	}
	t, err := d.ensureOpenLocked()
	if err != nil {
		return nil, err
	}

	akInfo, akName, _, err := readPersistentKey(t, akHandle, true)
	if err != nil {
		return nil, d.handleCommandErrorLocked(err)
	}

	uintPCRs := make([]uint, len(selectedPCRs))
	for i, p := range selectedPCRs {
		uintPCRs[i] = uint(p)
	}

	pcrSel := tpm2.TPMLPCRSelection{
		PCRSelections: []tpm2.TPMSPCRSelection{
			{
				Hash:      tpm2.TPMAlgSHA256,
				PCRSelect: tpm2.PCClientCompatible.PCRs(uintPCRs...),
			},
		},
	}

	// Retry once if a concurrent PCR extension occurred between TPM2_Quote and TPM2_PCR_Read.
	for attempt := range 2 {
		quoteRsp, err := tpm2.Quote{
			SignHandle: tpm2.AuthHandle{
				Handle: tpm2.TPMHandle(akHandle),
				Name:   akName,
				Auth:   tpm2.PasswordAuth(nil),
			},
			QualifyingData: tpm2.TPM2BData{Buffer: qualifyingData[:]},
			InScheme: tpm2.TPMTSigScheme{
				Scheme: tpm2.TPMAlgNull,
			},
			PCRSelect: pcrSel,
		}.Execute(t)
		if err != nil {
			return nil, d.handleCommandErrorLocked(fmt.Errorf("TPM2_Quote with AK 0x%08x: %w", akHandle, err))
		}

		sigDER, err := encodeTPMECDSASignatureDER(quoteRsp.Signature)
		if err != nil {
			return nil, fmt.Errorf("encode TPM2_Quote signature: %w", err)
		}

		attestBytes := quoteRsp.Quoted.Bytes()
		attest, err := tpm2.Unmarshal[tpm2.TPMSAttest](attestBytes)
		if err != nil {
			return nil, fmt.Errorf("unmarshal TPM2_Quote TPMS_ATTEST: %w", err)
		}
		if attest.Magic != tpm2.TPMGeneratedValue || attest.Type != tpm2.TPMSTAttestQuote {
			return nil, fmt.Errorf("unexpected TPM2_Quote attestation header (magic=0x%08x type=0x%04x)", uint32(attest.Magic), uint16(attest.Type))
		}
		quoteInfo, err := attest.Attested.Quote()
		if err != nil {
			return nil, fmt.Errorf("extract TPMS_QUOTE_INFO: %w", err)
		}

		pcrValues, rawPCRs, err := readPCRValuesSHA256(t, selectedPCRs)
		if err != nil {
			return nil, d.handleCommandErrorLocked(fmt.Errorf("TPM2_PCR_Read: %w", err))
		}

		h := sha256.New()
		for _, idx := range selectedPCRs {
			_, _ = h.Write(rawPCRs[idx])
		}
		if bytes.Equal(h.Sum(nil), quoteInfo.PCRDigest.Buffer) {
			return &QuoteResult{
				AttestBytes: attestBytes,
				SigDER:      sigDER,
				PCRValues:   pcrValues,
				AKPublicPEM: akInfo.PublicKeyPEM,
			}, nil
		}
		if attempt == 1 {
			return nil, errors.New("TPM2_PCR_Read values do not match signed TPM2_Quote PCRDigest")
		}
	}
	return nil, errors.New("TPM2_Quote PCR digest verification failed")
}

func normalizePCRSelection(pcrs []int) ([]int, error) {
	if len(pcrs) == 0 {
		return []int{0, 7}, nil
	}
	seen := make(map[int]struct{}, len(pcrs))
	out := make([]int, 0, len(pcrs))
	for _, p := range pcrs {
		if p < 0 || p > 23 {
			return nil, fmt.Errorf("PCR index %d is outside allowed range [0, 23]", p)
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

// readPCRValuesSHA256 paginates TPM2_PCR_Read in batches because TPM 2.0 chips cap
// each PCR_Read response at 8 digests.
func readPCRValuesSHA256(t transport.TPM, pcrs []int) (map[string]string, map[int][]byte, error) {
	hexResult := make(map[string]string, len(pcrs))
	rawResult := make(map[int][]byte, len(pcrs))
	remaining := append([]int(nil), pcrs...)

	for len(remaining) > 0 {
		batchLen := len(remaining)
		if batchLen > 8 {
			batchLen = 8
		}
		batch := remaining[:batchLen]
		uintBatch := make([]uint, len(batch))
		for i, p := range batch {
			uintBatch[i] = uint(p)
		}

		rsp, err := tpm2.PCRRead{
			PCRSelectionIn: tpm2.TPMLPCRSelection{
				PCRSelections: []tpm2.TPMSPCRSelection{
					{
						Hash:      tpm2.TPMAlgSHA256,
						PCRSelect: tpm2.PCClientCompatible.PCRs(uintBatch...),
					},
				},
			},
		}.Execute(t)
		if err != nil {
			return nil, nil, err
		}

		var returnedIndices []int
		for _, sel := range rsp.PCRSelectionOut.PCRSelections {
			if sel.Hash != tpm2.TPMAlgSHA256 {
				continue
			}
			for byteIdx, mask := range sel.PCRSelect {
				for bit := 0; bit < 8; bit++ {
					if (mask & (1 << bit)) != 0 {
						returnedIndices = append(returnedIndices, byteIdx*8+bit)
					}
				}
			}
		}
		if len(returnedIndices) == 0 || len(returnedIndices) != len(rsp.PCRValues.Digests) {
			return nil, nil, fmt.Errorf("unexpected TPM2_PCR_Read response: %d indices for %d digests", len(returnedIndices), len(rsp.PCRValues.Digests))
		}
		for i, idx := range returnedIndices {
			digestBytes := append([]byte(nil), rsp.PCRValues.Digests[i].Buffer...)
			rawResult[idx] = digestBytes
			hexResult[strconv.Itoa(idx)] = hex.EncodeToString(digestBytes)
		}

		readSet := make(map[int]struct{}, len(returnedIndices))
		for _, idx := range returnedIndices {
			readSet[idx] = struct{}{}
		}
		var next []int
		for _, p := range remaining {
			if _, ok := readSet[p]; !ok {
				next = append(next, p)
			}
		}
		if len(next) == len(remaining) {
			return nil, nil, errors.New("TPM2_PCR_Read made no progress reading requested SHA-256 PCRs")
		}
		remaining = next
	}
	return hexResult, rawResult, nil
}

type ecdsaDERSignature struct {
	R, S *big.Int
}

func encodeTPMECDSASignatureDER(sig tpm2.TPMTSignature) ([]byte, error) {
	eccSig, err := sig.Signature.ECDSA()
	if err != nil {
		return nil, fmt.Errorf("extract TPM ECDSA signature: %w", err)
	}
	if len(eccSig.SignatureR.Buffer) == 0 || len(eccSig.SignatureS.Buffer) == 0 {
		return nil, errors.New("TPM returned empty ECDSA signature components")
	}
	r := new(big.Int).SetBytes(eccSig.SignatureR.Buffer)
	s := new(big.Int).SetBytes(eccSig.SignatureS.Buffer)
	return asn1.Marshal(ecdsaDERSignature{R: r, S: s})
}
