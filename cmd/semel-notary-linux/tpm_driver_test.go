package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
)

func TestOpenHardwareTPMMissingDeviceReturnsErrTPMMissing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nonexistent-tpmrm0")
	_, err := openHardwareTPM(missing)
	if !errors.Is(err, ErrTPMMissing) {
		t.Fatalf("expected ErrTPMMissing for %s, got %v", missing, err)
	}
}

func TestParseDERCertificateFromNVHandlesZeroPaddingAndRejectsGarbage(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "Semel Test TPM EK"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	// Exact DER parses cleanly.
	cert, err := parseDERCertificateFromNV(der)
	if err != nil || cert.Subject.CommonName != "Semel Test TPM EK" {
		t.Fatalf("parseDERCertificateFromNV(exact) failed: cert=%v err=%v", cert, err)
	}

	// Zero-padded NV buffer (common on discrete TPMs) parses cleanly without trailing bytes.
	padded := append(append([]byte(nil), der...), make([]byte, 32)...)
	certPadded, err := parseDERCertificateFromNV(padded)
	if err != nil || len(certPadded.Raw) != len(der) || certPadded.Subject.CommonName != "Semel Test TPM EK" {
		t.Fatalf("parseDERCertificateFromNV(padded) failed: cert=%v err=%v", certPadded, err)
	}

	// Garbage bytes fail cleanly.
	if _, err := parseDERCertificateFromNV([]byte("not-a-der-cert")); err == nil {
		t.Fatalf("expected invalid NV bytes to fail parseDERCertificateFromNV")
	}
}

func TestValidatePersistentKeyPublicAndPCRBounds(t *testing.T) {
	sk := skTemplate()
	if err := validatePersistentKeyPublic(DefaultSKHandle, &sk, false); err != nil {
		t.Fatalf("expected valid SK template to pass: %v", err)
	}
	if err := validatePersistentKeyPublic(DefaultSKHandle, &sk, true); err == nil {
		t.Fatalf("expected SK template to fail when expectRestricted=true")
	}

	ak := akTemplate()
	if err := validatePersistentKeyPublic(DefaultAKHandle, &ak, true); err != nil {
		t.Fatalf("expected valid AK template to pass: %v", err)
	}
	if err := validatePersistentKeyPublic(DefaultAKHandle, &ak, false); err == nil {
		t.Fatalf("expected AK template to fail when expectRestricted=false")
	}

	// Exportable key (FixedTPM=false) rejected.
	exportable := skTemplate()
	exportable.ObjectAttributes.FixedTPM = false
	if err := validatePersistentKeyPublic(DefaultSKHandle, &exportable, false); err == nil {
		t.Fatalf("expected FixedTPM=false key to be rejected")
	}

	// Non-SHA256 NameAlg rejected.
	badHash := skTemplate()
	badHash.NameAlg = tpm2.TPMAlgSHA1
	if err := validatePersistentKeyPublic(DefaultSKHandle, &badHash, false); err == nil {
		t.Fatalf("expected SHA-1 NameAlg key to be rejected")
	}

	// Out-of-bounds PCR indices rejected before uint cast.
	for _, bad := range [][]int{{-1}, {24}, {0, -5}, {7, 100}} {
		if _, err := normalizePCRSelection(bad); err == nil {
			t.Fatalf("expected normalizePCRSelection(%v) to fail", bad)
		}
	}
}
