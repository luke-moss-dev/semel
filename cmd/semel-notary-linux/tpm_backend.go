package main

import (
	"errors"
	"strings"
)

const (
	// DefaultTPMDevicePath is the Linux kernel TPM 2.0 resource manager device.
	DefaultTPMDevicePath = "/dev/tpmrm0"

	// DefaultSKHandle is the persistent TPM 2.0 handle for the unrestricted Proof Signing Key (SK).
	DefaultSKHandle uint32 = 0x81008101

	// DefaultAKHandle is the persistent TPM 2.0 handle for the restricted Attestation Key (AK).
	DefaultAKHandle uint32 = 0x81008102
)

// Sentinel errors returned by TPMBackend implementations for structured RPC mapping.
var (
	ErrTPMMissing     = errors.New("hardware TPM 2.0 device is absent or inaccessible")
	ErrTPMLockout     = errors.New("TPM 2.0 dictionary-attack lockout is active")
	ErrSimulatedTPM   = errors.New("simulated or software-backed TPM device rejected in production mode")
	ErrHandleNotFound = errors.New("persistent TPM key handle not found")
)

// TPMInfo describes hardware identity and lockout state read via TPM2_GetCapability.
type TPMInfo struct {
	Manufacturer    string
	VendorString    string
	FirmwareVersion string
	InLockout       bool
	Simulated       bool
}

// KeyInfo carries the public key PEM and SPKI fingerprint for a TPM persistent key.
type KeyInfo struct {
	Handle       uint32
	PublicKeyPEM string
	Fingerprint  string
}

// ProvisionedKeys holds the newly created persistent SK+AK pair, TPM2_Certify proof,
// optional EK certificate, and TPM hardware metadata.
type ProvisionedKeys struct {
	SK                KeyInfo
	AK                KeyInfo
	CertifyInfo       []byte
	CertifySigDER     []byte
	EKCertPEM         string
	EKCertFingerprint string
	Info              TPMInfo
}

// QuoteResult carries raw TPMS_ATTEST bytes, ASN.1 DER ECDSA signature, PCR values,
// and the restricted AK public key PEM from a TPM2_Quote operation.
type QuoteResult struct {
	AttestBytes []byte
	SigDER      []byte
	PCRValues   map[string]string
	AKPublicPEM string
}

// TPMBackend abstracts Linux TPM 2.0 hardware operations for production and testing.
type TPMBackend interface {
	GetInfo() (*TPMInfo, error)
	ReadPublic(handle uint32, expectRestricted bool) (*KeyInfo, error)
	Provision(skHandle, akHandle uint32, forceEvict bool) (*ProvisionedKeys, error)
	EvictHandles(handles ...uint32) error
	ReadEKCert() (pemStr string, fingerprint string, err error)
	SignDigest(skHandle uint32, digest [32]byte) ([]byte, error)
	Quote(akHandle uint32, qualifyingData [32]byte, pcrs []int) (*QuoteResult, error)
	Close() error
}

// IsSimulatedTPM reports whether TPM_PT_MANUFACTURER or TPM_PT_VENDOR_STRING_1..4
// identifies a software TPM emulator or simulated device.
func IsSimulatedTPM(manufacturer, vendorString string) bool {
	mfg := strings.ToUpper(strings.Trim(manufacturer, " \t\r\n\x00"))
	switch mfg {
	case "SIMU", "SWTP", "SWPT", "IBM":
		return true
	}

	vendorUpper := strings.ToUpper(vendorString)
	collapsed := strings.Join(strings.Fields(vendorUpper), " ")
	for _, marker := range []string{"SW   TPM", "SW TPM", "SWTPM", "LIBTPMS", "SIMU"} {
		if strings.Contains(vendorUpper, marker) || strings.Contains(collapsed, marker) {
			return true
		}
	}
	return false
}

// CheckSimulatedPolicy classifies info.Simulated and fails closed in production builds
// whenever a simulated or software-backed TPM is encountered.
func CheckSimulatedPolicy(info *TPMInfo) error {
	if info == nil {
		return nil
	}
	info.Simulated = IsSimulatedTPM(info.Manufacturer, info.VendorString)
	if info.Simulated && !allowSimulatedBackend() {
		return ErrSimulatedTPM
	}
	return nil
}
