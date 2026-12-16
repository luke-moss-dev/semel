package adversarial

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/luke-moss-dev/semel/internal/clierr"
	"github.com/luke-moss-dev/semel/pkg/attest"
	"github.com/luke-moss-dev/semel/pkg/notaryipc"
	"github.com/luke-moss-dev/semel/pkg/sandbox"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	advDeviceID  = "dev_019b1234-5678-7000-8000-000000000010"
	advSessionID = "ses_019b1234-5678-7000-8000-000000000020"
	advTreeSHA   = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
	advSpecHash  = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	advImageDig  = "ghcr.io/acme/ci@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

type advECDSAVerifier struct {
	keyID string
	pub   *ecdsa.PublicKey
}

func (v advECDSAVerifier) Verify(_ context.Context, data, sig []byte) error {
	sum := sha256.Sum256(data)
	if !ecdsa.VerifyASN1(v.pub, sum[:], sig) {
		return errors.New("ecdsa signature invalid")
	}
	return nil
}

func (v advECDSAVerifier) KeyID() (string, error)   { return v.keyID, nil }
func (v advECDSAVerifier) Public() crypto.PublicKey { return v.pub }

func repoRootFromTests(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func assertProofSchemaAndInterop(t *testing.T, bundleBytes []byte, signingKey *ecdsa.PublicKey, keyID string) {
	t.Helper()
	schemaPath := filepath.Join(repoRootFromTests(t), "pkg", "attest", "testdata", "proof-bundle.v1.schema.json")
	rawSchema, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	var doc any
	if err := json.Unmarshal(rawSchema, &doc); err != nil {
		t.Fatalf("unmarshal schema: %v", err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	c.AssertContent()
	if err := c.AddResource("https://semel.dev/schemas/proof-bundle/v1.schema.json", doc); err != nil {
		t.Fatalf("AddResource: %v", err)
	}
	envSchema, err := c.Compile("https://semel.dev/schemas/proof-bundle/v1.schema.json")
	if err != nil {
		t.Fatalf("compile envelope schema: %v", err)
	}
	stmtSchema, err := c.Compile("https://semel.dev/schemas/proof-bundle/v1.schema.json#/$defs/InTotoStatement")
	if err != nil {
		t.Fatalf("compile statement schema: %v", err)
	}

	var envObj any
	if err := json.Unmarshal(bundleBytes, &envObj); err != nil {
		t.Fatalf("unmarshal bundle JSON: %v", err)
	}
	if err := envSchema.Validate(envObj); err != nil {
		t.Fatalf("Draft 2020-12 envelope schema validation failed: %v", err)
	}

	var env attest.DSSEEnvelope
	if err := json.Unmarshal(bundleBytes, &env); err != nil {
		t.Fatalf("unmarshal DSSEEnvelope: %v", err)
	}
	payloadBytes, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var stmtObj any
	if err := json.Unmarshal(payloadBytes, &stmtObj); err != nil {
		t.Fatalf("unmarshal statement JSON: %v", err)
	}
	if err := stmtSchema.Validate(stmtObj); err != nil {
		t.Fatalf("Draft 2020-12 InTotoStatement schema validation failed: %v", err)
	}

	var sslEnv dsse.Envelope
	if err := json.Unmarshal(bundleBytes, &sslEnv); err != nil {
		t.Fatalf("unmarshal dsse.Envelope: %v", err)
	}
	ev, err := dsse.NewEnvelopeVerifier(advECDSAVerifier{keyID: keyID, pub: signingKey})
	if err != nil {
		t.Fatalf("NewEnvelopeVerifier: %v", err)
	}
	if accepted, err := ev.Verify(context.Background(), &sslEnv); err != nil || len(accepted) != 1 {
		t.Fatalf("go-securesystemslib EnvelopeVerifier failed: accepted=%+v err=%v", accepted, err)
	}

	var protoStmt intoto.Statement
	if err := protojson.Unmarshal(payloadBytes, &protoStmt); err != nil {
		t.Fatalf("in-toto protojson.Unmarshal failed: %v", err)
	}
	if err := protoStmt.Validate(); err != nil {
		t.Fatalf("in-toto Statement.Validate failed: %v", err)
	}
}

func mustGenKey(t *testing.T) (*ecdsa.PrivateKey, string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})
	return priv, string(pemBytes), attest.SPKIFingerprint(spki)
}

func mustSign(t *testing.T, priv *ecdsa.PrivateKey, msg []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatalf("SignASN1: %v", err)
	}
	return sig
}

func buildMacOSBundle(t *testing.T, rootPriv, sessionPriv *ecdsa.PrivateKey, now time.Time, issuedAt, expiresAt time.Time, mutate func(*attest.InTotoStatement)) []byte {
	t.Helper()
	rootSPKI, _ := x509.MarshalPKIXPublicKey(&rootPriv.PublicKey)
	rootFP := attest.SPKIFingerprint(rootSPKI)
	sessSPKI, _ := x509.MarshalPKIXPublicKey(&sessionPriv.PublicKey)
	sessPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: sessSPKI}))

	delPayload := attest.AppleSEDelegationPayload{
		Domain:                 attest.DelegationDomainV1,
		DeviceID:               advDeviceID,
		SessionID:              advSessionID,
		SessionPublicKeySHA256: attest.SPKIFingerprint(sessSPKI),
		IssuedAt:               issuedAt.UTC().Format(time.RFC3339),
		ExpiresAt:              expiresAt.UTC().Format(time.RFC3339),
		AuthMethod:             attest.AuthMethodTouchID,
	}
	delBytes, _ := json.Marshal(delPayload)
	rootSig := mustSign(t, rootPriv, delBytes)

	stmt := attest.InTotoStatement{
		Type: attest.InTotoStatementTypeV1,
		Subject: []attest.Subject{
			{Name: attest.SubjectNameWorkspaceSnapshot, Digest: map[string]string{"gitTree": advTreeSHA}},
		},
		PredicateType: attest.PredicateTypeHardwareExecutionV1,
		Predicate: attest.HardwareExecutionPredicate{
			SchemaVersion: attest.PredicateSchemaVersion1,
			CISpecHash:    advSpecHash,
			Container: attest.ContainerMetadata{
				ImageDigest:      advImageDig,
				Platform:         "linux/arm64",
				RuntimeDriver:    "apple-container",
				SnapshotIsolated: true,
			},
			Execution: attest.ExecutionMetadata{
				SecretTier: "Tier-1A",
				ExitCode:   0,
				StartedAt:  now.Add(-15 * time.Second).UTC().Format(time.RFC3339),
				FinishedAt: now.Add(-2 * time.Second).UTC().Format(time.RFC3339),
				SealedAt:   now.UTC().Format(time.RFC3339),
			},
			Identity: attest.IdentityMetadata{
				DeviceID:       advDeviceID,
				HumanIdentity:  "unenrolled:" + advDeviceID,
				AgentHarnessID: "cli",
			},
			Hardware: attest.HardwareEvidence{
				AttestationFormat:  attest.AttestationFormatAppleSE,
				RootKeyFingerprint: rootFP,
				KeyAlgorithm:       attest.KeyAlgorithmES256,
				SessionDelegation: &attest.AppleSEDelegation{
					SessionID:            advSessionID,
					SessionPublicKeyPEM:  sessPEM,
					IssuedAt:             delPayload.IssuedAt,
					ExpiresAt:            delPayload.ExpiresAt,
					AuthMethod:           attest.AuthMethodTouchID,
					DelegationPayloadB64: base64.StdEncoding.EncodeToString(delBytes),
					RootSignatureB64:     base64.StdEncoding.EncodeToString(rootSig),
				},
			},
		},
	}
	if mutate != nil {
		mutate(&stmt)
	}
	stmtBytes, _ := json.Marshal(stmt)
	dsseSig := mustSign(t, sessionPriv, attest.DSSEPAE(attest.DSSEPayloadTypeInToto, stmtBytes))
	env := attest.DSSEEnvelope{
		PayloadType: attest.DSSEPayloadTypeInToto,
		Payload:     base64.StdEncoding.EncodeToString(stmtBytes),
		Signatures:  []attest.DSSESignature{{KeyID: rootFP, Sig: base64.StdEncoding.EncodeToString(dsseSig)}},
	}
	raw, _ := json.Marshal(env)
	return raw
}

func TestAdversarialDSSEForgeryAndDelegationAttacks(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	rootPriv, _, rootFP := mustGenKey(t)
	sessionPriv, _, _ := mustGenKey(t)
	attackerPriv, _, _ := mustGenKey(t)

	// Baseline valid bundle passes offline verifier, Draft 2020-12 schema, and go-securesystemslib.
	validRaw := buildMacOSBundle(t, rootPriv, sessionPriv, now, now.Add(-10*time.Minute), now.Add(4*time.Hour-10*time.Minute), nil)
	if _, err := attest.VerifyOffline(validRaw, &rootPriv.PublicKey, now); err != nil {
		t.Fatalf("baseline valid bundle failed: %v", err)
	}
	assertProofSchemaAndInterop(t, validRaw, &sessionPriv.PublicKey, rootFP)

	attacks := []struct {
		name  string
		build func() ([]byte, *ecdsa.PublicKey, time.Time)
	}{
		{
			name: "forged_dsse_signature_by_attacker",
			build: func() ([]byte, *ecdsa.PublicKey, time.Time) {
				var env attest.DSSEEnvelope
				_ = json.Unmarshal(validRaw, &env)
				payload, _ := base64.StdEncoding.DecodeString(env.Payload)
				env.Signatures[0].Sig = base64.StdEncoding.EncodeToString(mustSign(t, attackerPriv, attest.DSSEPAE(attest.DSSEPayloadTypeInToto, payload)))
				raw, _ := json.Marshal(env)
				return raw, &rootPriv.PublicKey, now
			},
		},
		{
			name: "forged_delegation_cert_by_attacker",
			build: func() ([]byte, *ecdsa.PublicKey, time.Time) {
				raw := buildMacOSBundle(t, rootPriv, sessionPriv, now, now.Add(-10*time.Minute), now.Add(4*time.Hour-10*time.Minute), func(s *attest.InTotoStatement) {
					delBytes, _ := base64.StdEncoding.DecodeString(s.Predicate.Hardware.SessionDelegation.DelegationPayloadB64)
					s.Predicate.Hardware.SessionDelegation.RootSignatureB64 = base64.StdEncoding.EncodeToString(mustSign(t, attackerPriv, delBytes))
				})
				return raw, &rootPriv.PublicKey, now
			},
		},
		{
			name: "expired_delegation_forged_outer_expires_at",
			build: func() ([]byte, *ecdsa.PublicKey, time.Time) {
				raw := buildMacOSBundle(t, rootPriv, sessionPriv, now, now.Add(-6*time.Hour), now.Add(-2*time.Hour), func(s *attest.InTotoStatement) {
					// Attacker stretches outer expires_at without re-signing inner delegation payload.
					s.Predicate.Hardware.SessionDelegation.ExpiresAt = now.Add(1 * time.Hour).UTC().Format(time.RFC3339)
				})
				return raw, &rootPriv.PublicKey, now
			},
		},
		{
			name: "delegation_ttl_over_8h",
			build: func() ([]byte, *ecdsa.PublicKey, time.Time) {
				raw := buildMacOSBundle(t, rootPriv, sessionPriv, now, now.Add(-10*time.Minute), now.Add(9*time.Hour), nil)
				return raw, &rootPriv.PublicKey, now
			},
		},
		{
			name: "delegation_ttl_under_1h",
			build: func() ([]byte, *ecdsa.PublicKey, time.Time) {
				raw := buildMacOSBundle(t, rootPriv, sessionPriv, now, now.Add(-10*time.Minute), now.Add(40*time.Minute), nil)
				return raw, &rootPriv.PublicKey, now
			},
		},
		{
			name: "stale_sealed_at_over_24h",
			build: func() ([]byte, *ecdsa.PublicKey, time.Time) {
				return validRaw, &rootPriv.PublicKey, now.Add(24*time.Hour + time.Minute)
			},
		},
		{
			name: "future_sealed_at_over_60s",
			build: func() ([]byte, *ecdsa.PublicKey, time.Time) {
				return validRaw, &rootPriv.PublicKey, now.Add(-2 * time.Minute)
			},
		},
		{
			name: "tampered_predicate_tree_sha",
			build: func() ([]byte, *ecdsa.PublicKey, time.Time) {
				var env attest.DSSEEnvelope
				_ = json.Unmarshal(validRaw, &env)
				payload, _ := base64.StdEncoding.DecodeString(env.Payload)
				tampered := strings.Replace(string(payload), advTreeSHA, strings.Repeat("0", 40), 1)
				env.Payload = base64.StdEncoding.EncodeToString([]byte(tampered))
				raw, _ := json.Marshal(env)
				return raw, &rootPriv.PublicKey, now
			},
		},
		{
			name: "snapshot_isolated_false",
			build: func() ([]byte, *ecdsa.PublicKey, time.Time) {
				raw := buildMacOSBundle(t, rootPriv, sessionPriv, now, now.Add(-10*time.Minute), now.Add(4*time.Hour-10*time.Minute), func(s *attest.InTotoStatement) {
					s.Predicate.Container.SnapshotIsolated = false
				})
				return raw, &rootPriv.PublicKey, now
			},
		},
		{
			name: "session_key_substitution",
			build: func() ([]byte, *ecdsa.PublicKey, time.Time) {
				// Valid root-signed delegation for sessionPriv, but attacker substitutes attackerPriv PEM and signs DSSE with attackerPriv.
				_, attackerPEM, _ := mustGenKey(t)
				raw := buildMacOSBundle(t, rootPriv, sessionPriv, now, now.Add(-10*time.Minute), now.Add(4*time.Hour-10*time.Minute), func(s *attest.InTotoStatement) {
					s.Predicate.Hardware.SessionDelegation.SessionPublicKeyPEM = attackerPEM
				})
				var env attest.DSSEEnvelope
				_ = json.Unmarshal(raw, &env)
				payload, _ := base64.StdEncoding.DecodeString(env.Payload)
				env.Signatures[0].Sig = base64.StdEncoding.EncodeToString(mustSign(t, attackerPriv, attest.DSSEPAE(attest.DSSEPayloadTypeInToto, payload)))
				out, _ := json.Marshal(env)
				return out, &rootPriv.PublicKey, now
			},
		},
		{
			name: "nonzero_exit_code",
			build: func() ([]byte, *ecdsa.PublicKey, time.Time) {
				raw := buildMacOSBundle(t, rootPriv, sessionPriv, now, now.Add(-10*time.Minute), now.Add(4*time.Hour-10*time.Minute), func(s *attest.InTotoStatement) {
					s.Predicate.Execution.ExitCode = 1
				})
				return raw, &rootPriv.PublicKey, now
			},
		},
	}

	for _, atk := range attacks {
		t.Run(atk.name, func(t *testing.T) {
			raw, pub, verifyNow := atk.build()
			if _, err := attest.VerifyOffline(raw, pub, verifyNow); err == nil {
				t.Fatalf("ADVERSARIAL BYPASS: %s was accepted by VerifyOffline", atk.name)
			}
		})
	}

	// Simulated TPM manufacturers (SIMU, SWTP, SWPT, IBM\x00) must be rejected in production mode.
	for _, mfg := range []string{"SIMU", "SWTP", "SWPT", "IBM\x00"} {
		t.Run("simulated_tpm_"+mfg, func(t *testing.T) {
			skPriv, skPEM, skFP := mustGenKey(t)
			stmt := attest.InTotoStatement{
				Type: attest.InTotoStatementTypeV1,
				Subject: []attest.Subject{
					{Name: attest.SubjectNameWorkspaceSnapshot, Digest: map[string]string{"gitTree": advTreeSHA}},
				},
				PredicateType: attest.PredicateTypeHardwareExecutionV1,
				Predicate: attest.HardwareExecutionPredicate{
					SchemaVersion: attest.PredicateSchemaVersion1,
					CISpecHash:    advSpecHash,
					Container: attest.ContainerMetadata{
						ImageDigest:      advImageDig,
						Platform:         "linux/amd64",
						RuntimeDriver:    "linux-docker",
						SnapshotIsolated: true,
					},
					Execution: attest.ExecutionMetadata{
						SecretTier: "Tier-1A",
						ExitCode:   0,
						StartedAt:  now.Add(-5 * time.Second).UTC().Format(time.RFC3339),
						FinishedAt: now.Add(-1 * time.Second).UTC().Format(time.RFC3339),
						SealedAt:   now.UTC().Format(time.RFC3339),
					},
					Identity: attest.IdentityMetadata{
						DeviceID:       advDeviceID,
						HumanIdentity:  "unenrolled:" + advDeviceID,
						AgentHarnessID: "cli",
					},
					Hardware: attest.HardwareEvidence{
						AttestationFormat:  attest.AttestationFormatLinuxTPM2,
						RootKeyFingerprint: skFP,
						KeyAlgorithm:       attest.KeyAlgorithmES256,
						TPM2Evidence: &attest.LinuxTPM2Evidence{
							SigningPublicKeyPEM: skPEM,
							TPMManufacturer:     mfg,
							FirmwareVersion:     "1.0.0.0",
						},
					},
				},
			}
			stmtBytes, _ := json.Marshal(stmt)
			sig := mustSign(t, skPriv, attest.DSSEPAE(attest.DSSEPayloadTypeInToto, stmtBytes))
			raw, _ := json.Marshal(attest.DSSEEnvelope{
				PayloadType: attest.DSSEPayloadTypeInToto,
				Payload:     base64.StdEncoding.EncodeToString(stmtBytes),
				Signatures:  []attest.DSSESignature{{KeyID: skFP, Sig: base64.StdEncoding.EncodeToString(sig)}},
			})
			if _, err := attest.VerifyOffline(raw, &skPriv.PublicKey, now); err == nil {
				t.Fatalf("ADVERSARIAL BYPASS: simulated TPM manufacturer %q accepted in production mode", mfg)
			}
		})
	}
}

func TestAdversarialSwiftNotaryRealVectors(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Swift SemelNotaryCore cross-language verification runs on macOS")
	}
	if _, err := exec.LookPath("swift"); err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("swift toolchain is required on macOS CI: %v", err)
		}
		t.Skipf("swift toolchain not installed: %v", err)
	}

	root := repoRootFromTests(t)
	pkgPath := filepath.Join(root, "macos", "SemelNotary")
	vecOut := filepath.Join(t.TempDir(), "swift-vectors.json")
	clangCache := filepath.Join(t.TempDir(), "clang-cache")
	swiftCache := filepath.Join(t.TempDir(), "swift-cache")

	cmd := exec.Command("swift", "test",
		"--package-path", pkgPath,
		"--disable-sandbox",
		"--filter", "testExportVectorsForCrossLanguageVerification",
	)
	cmd.Env = append(os.Environ(),
		"SEMEL_SWIFT_VECTOR_OUT="+vecOut,
		"CLANG_MODULE_CACHE_PATH="+clangCache,
		"SWIFT_MODULECACHE_PATH="+swiftCache,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("swift vector export test failed: %v\n%s", err, string(out))
	}

	rawVec, err := os.ReadFile(vecOut)
	if err != nil {
		t.Fatalf("read exported Swift vectors: %v", err)
	}
	var vec struct {
		DeviceID        string          `json:"device_id"`
		RootPublicKey   string          `json:"root_public_key_pem"`
		Now             string          `json:"now"`
		NonceB64        string          `json:"nonce_b64"`
		CISpecHash      string          `json:"ci_spec_hash"`
		ProofBundle     json.RawMessage `json:"proof_bundle"`
		EnrollmentQuote json.RawMessage `json:"enrollment_quote"`
		LeaseQuote      json.RawMessage `json:"lease_quote"`
	}
	if err := json.Unmarshal(rawVec, &vec); err != nil {
		t.Fatalf("unmarshal Swift vectors: %v", err)
	}

	rootPub, rootSPKI, err := attest.ParsePublicKeyPEM(vec.RootPublicKey)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM(Swift root): %v", err)
	}
	rootFP := attest.SPKIFingerprint(rootSPKI)
	now, err := time.Parse(time.RFC3339, vec.Now)
	if err != nil {
		t.Fatalf("parse Swift vector now: %v", err)
	}

	// Verify real Swift-sealed DSSE Proof Bundle in Go (VerifyOffline + Draft 2020-12 + go-securesystemslib + in-toto).
	verified, err := attest.VerifyOffline(vec.ProofBundle, rootPub, now)
	if err != nil {
		t.Fatalf("VerifyOffline failed on real Swift-sealed Proof Bundle: %v", err)
	}
	if verified.Statement.Predicate.Identity.HumanIdentity != "unenrolled:"+vec.DeviceID {
		t.Fatalf("unexpected human_identity in Swift bundle: %q", verified.Statement.Predicate.Identity.HumanIdentity)
	}
	assertProofSchemaAndInterop(t, vec.ProofBundle, verified.SigningPublicKey, rootFP)

	// Verify real Swift-signed hardware quotes (device_enrollment & tier1b_lease).
	nonceBytes, err := base64.StdEncoding.DecodeString(vec.NonceB64)
	if err != nil {
		t.Fatalf("decode Swift nonce_b64: %v", err)
	}
	if _, err := attest.VerifyHardwareQuote(vec.EnrollmentQuote, rootPub, attest.QuoteVerifyOptions{
		Now:              now,
		ExpectedNonce:    nonceBytes,
		ExpectedPurpose:  attest.QuotePurposeDeviceEnrollment,
		ExpectedDeviceID: vec.DeviceID,
	}); err != nil {
		t.Fatalf("VerifyHardwareQuote(Swift device_enrollment) failed: %v", err)
	}
	if _, err := attest.VerifyHardwareQuote(vec.LeaseQuote, rootPub, attest.QuoteVerifyOptions{
		Now:                now,
		ExpectedNonce:      nonceBytes,
		ExpectedPurpose:    attest.QuotePurposeTier1BLease,
		ExpectedCISpecHash: vec.CISpecHash,
		ExpectedDeviceID:   vec.DeviceID,
	}); err != nil {
		t.Fatalf("VerifyHardwareQuote(Swift tier1b_lease) failed: %v", err)
	}

	// Confirm tampering Swift vectors fails closed.
	wrongNonce := bytes.Repeat([]byte{0x99}, 32)
	if _, err := attest.VerifyHardwareQuote(vec.LeaseQuote, rootPub, attest.QuoteVerifyOptions{
		Now:           now,
		ExpectedNonce: wrongNonce,
	}); err == nil {
		t.Fatalf("ADVERSARIAL BYPASS: Swift lease quote accepted with mismatched nonce")
	}
	attackerPriv, _, _ := mustGenKey(t)
	if _, err := attest.VerifyOffline(vec.ProofBundle, &attackerPriv.PublicKey, now); err == nil {
		t.Fatalf("ADVERSARIAL BYPASS: Swift Proof Bundle accepted under wrong root key")
	}
}

func TestAdversarialWorkspaceTOCTOUSymlinksAndSubmodules(t *testing.T) {
	ctx := context.Background()
	snap := sandbox.NewGitSnapshotter()

	initRepo := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		run := func(args ...string) {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, string(out))
			}
		}
		run("init", "-q", "-b", "main")
		run("config", "user.name", "Semel Adv")
		run("config", "user.email", "adv@semel.dev")
		run("config", "commit.gpgsign", "false")
		return dir
	}

	t.Run("toctou_post_snapshot_host_edit_cannot_desync_tar_and_tree_sha", func(t *testing.T) {
		repo := initRepo(t)
		targetFile := filepath.Join(repo, "src", "auth.go")
		if err := os.MkdirAll(filepath.Dir(targetFile), 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		// Write several files so streaming takes multiple reads while an attacker races mutations.
		for i := 0; i < 20; i++ {
			p := filepath.Join(repo, "src", fmt.Sprintf("file_%02d.txt", i))
			_ = os.WriteFile(p, bytes.Repeat([]byte("A"), 16384), 0o644)
		}
		_ = os.WriteFile(targetFile, []byte("package auth\nconst Allow = false\n"), 0o644)

		gitAdd := exec.Command("git", "-C", repo, "add", "-A")
		if out, err := gitAdd.CombinedOutput(); err != nil {
			t.Fatalf("git add: %v\n%s", err, string(out))
		}
		gitCommit := exec.Command("git", "-C", repo, "commit", "-q", "-m", "init")
		if out, err := gitCommit.CombinedOutput(); err != nil {
			t.Fatalf("git commit: %v\n%s", err, string(out))
		}

		// Launch concurrent host mutator racing writes to src/auth.go while snapshot streams.
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
					_ = os.WriteFile(targetFile, []byte(fmt.Sprintf("package auth\nconst Allow = true // mut %d\n", i)), 0o644)
				}
			}
		}()

		stream, err := snap.Capture(ctx, repo, sandbox.SnapshotOptions{})
		if err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("Capture failed: %v", err)
		}
		tarBytes, readErr := io.ReadAll(stream.TarStream)
		_ = stream.TarStream.Close()
		digest, resErr := stream.Result()
		close(stop)
		wg.Wait()

		if readErr != nil || resErr != nil {
			t.Fatalf("snapshot stream failed under concurrent host edits: readErr=%v resErr=%v", readErr, resErr)
		}

		// Recompute exact Git SHA-1 tree hash from the extracted tar bytes and confirm 100% match with digest.TreeSHA.
		recomputed := computeGitSHA1TreeFromTar(t, tarBytes)
		if recomputed != digest.TreeSHA {
			t.Fatalf("TOCTOU DESYNC: tar archive tree SHA %q != reported SnapshotDigest.TreeSHA %q", recomputed, digest.TreeSHA)
		}
	})

	t.Run("escaping_relative_symlink_blocked_exit_2", func(t *testing.T) {
		repo := initRepo(t)
		_ = os.WriteFile(filepath.Join(repo, "ok.txt"), []byte("ok\n"), 0o644)
		_ = os.Symlink("../../etc/passwd", filepath.Join(repo, "leak"))
		_, err := snap.Capture(ctx, repo, sandbox.SnapshotOptions{})
		ce, ok := clierr.As(err)
		if !ok || ce.Code != clierr.CodeSandboxSymlinkEscape || ce.ExitCode != clierr.ExitPolicyOrFault {
			t.Fatalf("expected %s (exit 2), got %v", clierr.CodeSandboxSymlinkEscape, err)
		}
	})

	t.Run("absolute_symlink_blocked_exit_2", func(t *testing.T) {
		repo := initRepo(t)
		_ = os.WriteFile(filepath.Join(repo, "ok.txt"), []byte("ok\n"), 0o644)
		_ = os.Symlink("/etc/hosts", filepath.Join(repo, "abslink"))
		_, err := snap.Capture(ctx, repo, sandbox.SnapshotOptions{})
		ce, ok := clierr.As(err)
		if !ok || ce.Code != clierr.CodeSandboxSymlinkAbsolute || ce.ExitCode != clierr.ExitPolicyOrFault {
			t.Fatalf("expected %s (exit 2), got %v", clierr.CodeSandboxSymlinkAbsolute, err)
		}
	})

	t.Run("chained_symlink_escape_blocked_exit_2", func(t *testing.T) {
		repo := initRepo(t)
		_ = os.MkdirAll(filepath.Join(repo, "nested"), 0o755)
		_ = os.Symlink("../../outside-secret", filepath.Join(repo, "nested", "hop2"))
		_ = os.Symlink("nested/hop2", filepath.Join(repo, "hop1"))
		_, err := snap.Capture(ctx, repo, sandbox.SnapshotOptions{})
		ce, ok := clierr.As(err)
		if !ok || ce.Code != clierr.CodeSandboxSymlinkEscape || ce.ExitCode != clierr.ExitPolicyOrFault {
			t.Fatalf("expected %s (exit 2) for chained escape, got %v", clierr.CodeSandboxSymlinkEscape, err)
		}
	})

	t.Run("dirty_submodule_blocked_exit_2", func(t *testing.T) {
		base := t.TempDir()
		subSrc := filepath.Join(base, "subsrc")
		_ = os.MkdirAll(subSrc, 0o755)
		for _, args := range [][]string{
			{"init", "-q", "-b", "main"},
			{"config", "user.name", "Semel Adv"},
			{"config", "user.email", "adv@semel.dev"},
			{"config", "commit.gpgsign", "false"},
		} {
			if out, err := exec.Command("git", append([]string{"-C", subSrc}, args...)...).CombinedOutput(); err != nil {
				t.Fatalf("git subsrc %v: %v\n%s", args, err, string(out))
			}
		}
		_ = os.WriteFile(filepath.Join(subSrc, "lib.txt"), []byte("v1\n"), 0o644)
		_, _ = exec.Command("git", "-C", subSrc, "add", "-A").CombinedOutput()
		_, _ = exec.Command("git", "-C", subSrc, "commit", "-q", "-m", "sub init").CombinedOutput()

		repo := initRepo(t)
		if out, err := exec.Command("git", "-C", repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", subSrc, "vendor/dep").CombinedOutput(); err != nil {
			t.Fatalf("submodule add: %v\n%s", err, string(out))
		}
		_, _ = exec.Command("git", "-C", repo, "commit", "-q", "-m", "add sub").CombinedOutput()

		// Dirty the submodule with an uncommitted modification.
		_ = os.WriteFile(filepath.Join(repo, "vendor", "dep", "lib.txt"), []byte("dirty edit\n"), 0o644)

		_, err := snap.Capture(ctx, repo, sandbox.SnapshotOptions{})
		ce, ok := clierr.As(err)
		if !ok || ce.Code != clierr.CodeSandboxSubmoduleDirty || ce.ExitCode != clierr.ExitPolicyOrFault || !strings.Contains(ce.Message, "vendor/dep") {
			t.Fatalf("expected %s naming vendor/dep (exit 2), got %v", clierr.CodeSandboxSubmoduleDirty, err)
		}
	})
}

func TestAdversarialForbiddenSocketMounts(t *testing.T) {
	symDir := t.TempDir()
	dockerSockSym := filepath.Join(symDir, "innocent.sock")
	if err := os.Symlink("/var/run/docker.sock", dockerSockSym); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	notarySockSym := filepath.Join(symDir, "notary-link.sock")
	if err := os.Symlink("/run/semel/notary.sock", notarySockSym); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	vectors := []sandbox.MountSpec{
		{Source: "/var/run/docker.sock", Target: "/var/run/docker.sock"},
		{Source: "/run/docker.sock", Target: "/tmp/sock"},
		{Source: "/run/podman/podman.sock", Target: "/tmp/podman.sock"},
		{Source: "/run/user/1000/podman/podman.sock", Target: "/tmp/podman.sock"},
		{Source: "/run/semel/notary.sock", Target: "/tmp/notary.sock"},
		{Source: "/var/run/../run/docker.sock", Target: "/tmp/sock"},
		{Source: "/private/var/run/docker.sock", Target: "/tmp/sock"},
		{Source: "/var/run", Target: "/host-run"},
		{Source: "/run/semel", Target: "/host-semel"},
		{Source: dockerSockSym, Target: "/tmp/sym-docker.sock"},
		{Source: notarySockSym, Target: "/tmp/sym-notary.sock"},
	}

	for _, v := range vectors {
		err := sandbox.ValidateMounts([]sandbox.MountSpec{v})
		ce, ok := clierr.As(err)
		if !ok || ce.Code != clierr.CodeSandboxDockerSockForbidden || ce.ExitCode != clierr.ExitPolicyOrFault || ce.FallbackAllowed {
			t.Fatalf("ADVERSARIAL BYPASS: forbidden socket mount %+v got err=%v", v, err)
		}
	}
}

func TestAdversarialMacOSXPCPolicyAndQuoteACLs(t *testing.T) {
	// Mutual XPC requirement fails closed on missing or invalid Team ID.
	for _, badTeam := range []string{"", "SHORT", "toolong1234", "bad-chars!"} {
		if _, err := notaryipc.BuildNotaryPeerRequirement(badTeam); err == nil {
			t.Fatalf("ADVERSARIAL BYPASS: invalid Team ID %q accepted for XPC requirement", badTeam)
		}
	}
	req, err := notaryipc.BuildNotaryPeerRequirement("A1B2C3D4E5")
	if err != nil {
		t.Fatalf("valid Team ID rejected: %v", err)
	}
	if !strings.Contains(req, `identifier "dev.semel.notary"`) || !strings.Contains(req, `subject.OU] = "A1B2C3D4E5"`) {
		t.Fatalf("unexpected XPC requirement: %q", req)
	}

	// On macOS, run Swift PeerPolicyTests directly as part of the adversarial gate.
	if runtime.GOOS == "darwin" {
		if _, err := exec.LookPath("swift"); err != nil {
			if os.Getenv("CI") == "true" {
				t.Fatalf("swift toolchain is required on macOS CI for PeerPolicyTests: %v", err)
			}
		} else {
			pkgPath := filepath.Join(repoRootFromTests(t), "macos", "SemelNotary")
			cmd := exec.Command("swift", "test",
				"--package-path", pkgPath,
				"--disable-sandbox",
				"--filter", "PeerPolicyTests",
			)
			cmd.Env = append(os.Environ(),
				"CLANG_MODULE_CACHE_PATH="+filepath.Join(t.TempDir(), "clang-cache"),
				"SWIFT_MODULECACHE_PATH="+filepath.Join(t.TempDir(), "swift-cache"),
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("Swift PeerPolicyTests adversarial check failed: %v\n%s", err, string(out))
			}
		}
	}
}

func TestAdversarialNotaryIPCToAttestRoundTripParity(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// macOS DSSE envelope and quote constructed with pkg/notaryipc types verify via pkg/attest.
	rootPriv, _, rootFP := mustGenKey(t)
	sessionPriv, sessPEM, sessFP := mustGenKey(t)
	issuedAt := now.Add(-5 * time.Minute).Format(time.RFC3339)
	expiresAt := now.Add(4*time.Hour - 5*time.Minute).Format(time.RFC3339)

	delPayload := notaryipc.AppleSEDelegationPayload{
		Domain:                 notaryipc.DelegationDomainV1,
		DeviceID:               advDeviceID,
		SessionID:              advSessionID,
		SessionPublicKeySHA256: sessFP,
		IssuedAt:               issuedAt,
		ExpiresAt:              expiresAt,
		AuthMethod:             notaryipc.AuthMethodTouchID,
	}
	delBytes, _ := json.Marshal(delPayload)
	del := &notaryipc.AppleSEDelegation{
		SessionID:            advSessionID,
		SessionPublicKeyPEM:  sessPEM,
		IssuedAt:             issuedAt,
		ExpiresAt:            expiresAt,
		AuthMethod:           notaryipc.AuthMethodTouchID,
		DelegationPayloadB64: notaryipc.EncodeBase64(delBytes),
		RootSignatureB64:     notaryipc.EncodeBase64(mustSign(t, rootPriv, delBytes)),
	}

	ipcStmt := notaryipc.InTotoStatement{
		Type: notaryipc.InTotoStatementTypeV1,
		Subject: []notaryipc.Subject{
			{Name: notaryipc.SubjectNameWorkspaceSnapshot, Digest: map[string]string{"gitTree": advTreeSHA}},
		},
		PredicateType: notaryipc.PredicateTypeHardwareExecutionV1,
		Predicate: notaryipc.HardwareExecutionPredicate{
			SchemaVersion: notaryipc.PredicateSchemaVersion1,
			CISpecHash:    advSpecHash,
			Container: notaryipc.ContainerMetadata{
				ImageDigest:      advImageDig,
				Platform:         "linux/arm64",
				RuntimeDriver:    "apple-container",
				SnapshotIsolated: true,
			},
			Execution: notaryipc.ExecutionMetadata{
				SecretTier: "Tier-1A",
				ExitCode:   0,
				StartedAt:  now.Add(-10 * time.Second).Format(time.RFC3339),
				FinishedAt: now.Add(-1 * time.Second).Format(time.RFC3339),
				SealedAt:   now.Format(time.RFC3339),
			},
			Identity: notaryipc.IdentityMetadata{
				DeviceID:       advDeviceID,
				HumanIdentity:  "unenrolled:" + advDeviceID,
				AgentHarnessID: "cli",
			},
			Hardware: notaryipc.HardwareEvidence{
				AttestationFormat:  notaryipc.AttestationFormatAppleSE,
				RootKeyFingerprint: rootFP,
				KeyAlgorithm:       notaryipc.KeyAlgorithmES256,
				SessionDelegation:  del,
			},
		},
	}
	stmtBytes, _ := json.Marshal(ipcStmt)
	ipcEnv := notaryipc.DSSEEnvelope{
		PayloadType: notaryipc.DSSEPayloadTypeInToto,
		Payload:     notaryipc.EncodeBase64(stmtBytes),
		Signatures: []notaryipc.DSSESignature{
			{KeyID: rootFP, Sig: notaryipc.EncodeBase64(mustSign(t, sessionPriv, notaryipc.DSSEPAE(notaryipc.DSSEPayloadTypeInToto, stmtBytes)))},
		},
	}
	envRaw, _ := json.Marshal(ipcEnv)
	if _, err := attest.VerifyOffline(envRaw, &rootPriv.PublicKey, now); err != nil {
		t.Fatalf("notaryipc -> attest DSSEEnvelope round-trip failed: %v", err)
	}

	// macOS SignHardwareQuoteResult constructed with pkg/notaryipc types verifies via pkg/attest.
	nonce := bytes.Repeat([]byte{0x77}, 32)
	nonceB64 := notaryipc.EncodeBase64(nonce)
	innerQuote := notaryipc.MacOSSEQuotePayload{
		Domain:     notaryipc.MacOSQuoteDomainV1,
		DeviceID:   advDeviceID,
		NonceB64:   nonceB64,
		Purpose:    notaryipc.QuotePurposeTier1BLease,
		CISpecHash: advSpecHash,
		IssuedAt:   now.Format(time.RFC3339),
	}
	innerBytes, _ := json.Marshal(innerQuote)
	ipcQuote := notaryipc.SignHardwareQuoteResult{
		QuoteVersion:       notaryipc.QuoteVersion1,
		HardwareBackend:    notaryipc.BackendAppleSecureEnclave,
		DeviceID:           advDeviceID,
		NonceB64:           nonceB64,
		Purpose:            notaryipc.QuotePurposeTier1BLease,
		CISpecHash:         advSpecHash,
		IssuedAt:           now.Format(time.RFC3339),
		QuotePayloadB64:    notaryipc.EncodeBase64(innerBytes),
		SignatureB64:       notaryipc.EncodeBase64(mustSign(t, sessionPriv, innerBytes)),
		KeyAlgorithm:       notaryipc.KeyAlgorithmES256,
		SignerPublicKeyPEM: sessPEM,
		SessionDelegation:  del,
	}
	quoteRaw, _ := json.Marshal(ipcQuote)
	if _, err := attest.VerifyHardwareQuote(quoteRaw, &rootPriv.PublicKey, attest.QuoteVerifyOptions{
		Now:                now,
		ExpectedNonce:      nonce,
		ExpectedPurpose:    attest.QuotePurposeTier1BLease,
		ExpectedCISpecHash: advSpecHash,
		ExpectedDeviceID:   advDeviceID,
	}); err != nil {
		t.Fatalf("notaryipc -> attest SignHardwareQuoteResult round-trip failed: %v", err)
	}
}

func TestAdversarialProductionNoSWTPMSymbolsAndCLIHardBoundaries(t *testing.T) {
	root := repoRootFromTests(t)
	outDir := t.TempDir()

	// 1. Build production Linux binaries (no simulator tags) and audit zero swtpm symbols.
	for _, target := range []struct {
		name string
		pkg  string
	}{
		{name: "semel", pkg: "./cmd/semel"},
		{name: "semel-notary-linux", pkg: "./cmd/semel-notary-linux"},
	} {
		binPath := filepath.Join(outDir, target.name+"-linux")
		buildCmd := exec.Command("go", "build", "-o", binPath, target.pkg)
		buildCmd.Dir = root
		buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("build production Linux %s failed: %v\n%s", target.name, err, string(out))
		}
		nmOut, err := exec.Command("go", "tool", "nm", binPath).CombinedOutput()
		if err != nil {
			t.Fatalf("go tool nm %s failed: %v\n%s", target.name, err, string(nmOut))
		}
		for _, line := range strings.Split(string(nmOut), "\n") {
			if strings.Contains(strings.ToLower(line), "swtpm") {
				t.Fatalf("ADVERSARIAL VIOLATION: production binary %s contains simulator symbol: %s", target.name, line)
			}
		}
	}

	// 2. Build host `semel` binary and confirm live process exit-2 JSON stderr for docker.sock and unpinned image.
	hostBin := filepath.Join(outDir, "semel-host")
	buildHost := exec.Command("go", "build", "-o", hostBin, "./cmd/semel")
	buildHost.Dir = root
	if out, err := buildHost.CombinedOutput(); err != nil {
		t.Fatalf("build host semel failed: %v\n%s", err, string(out))
	}

	runCLI := func(args ...string) (int, string, string) {
		cmd := exec.Command(hostBin, args...)
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		err := cmd.Run()
		rc := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				rc = exitErr.ExitCode()
			} else {
				t.Fatalf("exec semel %v: %v", args, err)
			}
		}
		return rc, outBuf.String(), errBuf.String()
	}

	// Host docker.sock mount -> exit 2, fallback_allowed: false, SEMEL_SANDBOX_DOCKER_SOCK_FORBIDDEN.
	rc, _, stderr := runCLI("run", "--image", advImageDig, "--spec-hash", advSpecHash, "--mount", "/var/run/docker.sock:/var/run/docker.sock", "--", "true")
	var env clierr.Envelope
	if rc != 2 || json.Unmarshal(bytes.TrimSpace([]byte(stderr)), &env) != nil || env.Code != clierr.CodeSandboxDockerSockForbidden || env.FallbackAllowed {
		t.Fatalf("expected exit 2 non-fallback %s, got rc=%d stderr=%q", clierr.CodeSandboxDockerSockForbidden, rc, stderr)
	}

	// Unpinned image tag -> exit 2, SEMEL_SANDBOX_IMAGE_UNPINNED.
	rc, _, stderr = runCLI("run", "--image", "alpine:latest", "--spec-hash", advSpecHash, "--", "true")
	env = clierr.Envelope{}
	if rc != 2 || json.Unmarshal(bytes.TrimSpace([]byte(stderr)), &env) != nil || env.Code != clierr.CodeSandboxImageUnpinned {
		t.Fatalf("expected exit 2 %s, got rc=%d stderr=%q", clierr.CodeSandboxImageUnpinned, rc, stderr)
	}

	// Notary parameter validation rejects exit_code != 0 with SEMEL_NOTARY_INVALID_REQUEST (fallback_allowed: false).
	verr := notaryipc.ValidateSignProofBundleParams(notaryipc.SignProofBundleParams{
		StatementInput: notaryipc.StatementInput{
			TreeSHA:             advTreeSHA,
			TreeHashAlgorithm:   "git-sha1",
			CISpecHash:          advSpecHash,
			ContainerDigest:     advImageDig,
			ContainerPlatform:   "linux/arm64",
			SecretTier:          "Tier-1A",
			AgentHarnessID:      "cli",
			RuntimeDriver:       "apple-container",
			ExecutionStartedAt:  "2026-12-16T12:00:00Z",
			ExecutionFinishedAt: "2026-12-16T12:00:05Z",
			ExitCode:            1,
		},
	}, notaryipc.NewRequestID())
	if verr == nil || verr.Code != notaryipc.CodeInvalidRequest || verr.FallbackAllowed {
		t.Fatalf("expected non-fallback %s for exit_code=1, got %+v", notaryipc.CodeInvalidRequest, verr)
	}

	// 3. On Linux (where SEMEL_NOTARY_SOCKET is honored by the compiled binary), exercise the live
	//    `semel` binary end-to-end against escaping symlink, absolute symlink, and dirty submodule
	//    repositories using a ready mock notary socket and docker probe shim, asserting exit 2 + JSON stderr.
	if runtime.GOOS == "linux" {
		shimDir := t.TempDir()
		dockerShim := filepath.Join(shimDir, "docker")
		if err := os.WriteFile(dockerShim, []byte("#!/bin/sh\necho '27.0.0'\nexit 0\n"), 0o755); err != nil {
			t.Fatalf("write docker shim: %v", err)
		}

		sockDir, err := os.MkdirTemp("/tmp", "semel-adv-notary-")
		if err != nil {
			t.Fatalf("MkdirTemp sockDir: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		mockSock := filepath.Join(sockDir, "notary.sock")
		ln, err := net.Listen("unix", mockSock)
		if err != nil {
			t.Fatalf("listen mock notary unix socket: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer func() { _ = c.Close() }()
					frame, err := notaryipc.ReadFrame(c)
					if err != nil {
						return
					}
					var req notaryipc.RequestEnvelope
					if err := json.Unmarshal(frame, &req); err != nil {
						return
					}
					resBytes, _ := json.Marshal(notaryipc.GetStatusResult{
						Platform:        "linux",
						HardwareBackend: notaryipc.BackendLinuxTPM2,
						DeviceID:        advDeviceID,
						KeyProvisioned:  true,
						SessionState:    notaryipc.SessionStateHardwareReady,
						AuthMethod:      notaryipc.AuthMethodTPMHardware,
					})
					reply, _ := json.Marshal(notaryipc.ResponseEnvelope{
						ProtocolVersion: notaryipc.ProtocolVersion,
						RequestID:       req.RequestID,
						OK:              true,
						Result:          resBytes,
					})
					_ = notaryipc.WriteFrame(c, reply)
				}(conn)
			}
		}()

		runLiveWithEnv := func(repoDir string) (int, string) {
			cmd := exec.Command(hostBin, "run", "--repo", repoDir, "--image", advImageDig, "--spec-hash", advSpecHash, "--", "true")
			cmd.Env = append(os.Environ(),
				"PATH="+shimDir+":"+os.Getenv("PATH"),
				"SEMEL_RUNTIME=linux-docker",
				"SEMEL_NOTARY_SOCKET="+mockSock,
			)
			var errBuf bytes.Buffer
			cmd.Stderr = &errBuf
			err := cmd.Run()
			code := 0
			if err != nil {
				var ee *exec.ExitError
				if errors.As(err, &ee) {
					code = ee.ExitCode()
				} else {
					t.Fatalf("exec live semel: %v", err)
				}
			}
			return code, errBuf.String()
		}

		initAdvGitRepo := func() string {
			d := t.TempDir()
			for _, a := range [][]string{
				{"init", "-q", "-b", "main"},
				{"config", "user.name", "Semel Adv"},
				{"config", "user.email", "adv@semel.dev"},
				{"config", "commit.gpgsign", "false"},
			} {
				_, _ = exec.Command("git", append([]string{"-C", d}, a...)...).CombinedOutput()
			}
			_ = os.WriteFile(filepath.Join(d, "ok.txt"), []byte("ok\n"), 0o644)
			return d
		}

		// Escaping relative symlink -> live binary exit 2 + SEMEL_SANDBOX_SYMLINK_ESCAPE.
		escRepo := initAdvGitRepo()
		_ = os.Symlink("../../etc/passwd", filepath.Join(escRepo, "escape"))
		code, errOut := runLiveWithEnv(escRepo)
		var envEsc clierr.Envelope
		if code != 2 || json.Unmarshal(bytes.TrimSpace([]byte(errOut)), &envEsc) != nil || envEsc.Code != clierr.CodeSandboxSymlinkEscape {
			t.Fatalf("live semel escaping symlink: expected exit 2 %s, got rc=%d stderr=%q", clierr.CodeSandboxSymlinkEscape, code, errOut)
		}

		// Absolute symlink -> live binary exit 2 + SEMEL_SANDBOX_SYMLINK_ABSOLUTE.
		absRepo := initAdvGitRepo()
		_ = os.Symlink("/etc/hosts", filepath.Join(absRepo, "abs"))
		code, errOut = runLiveWithEnv(absRepo)
		var envAbs clierr.Envelope
		if code != 2 || json.Unmarshal(bytes.TrimSpace([]byte(errOut)), &envAbs) != nil || envAbs.Code != clierr.CodeSandboxSymlinkAbsolute {
			t.Fatalf("live semel absolute symlink: expected exit 2 %s, got rc=%d stderr=%q", clierr.CodeSandboxSymlinkAbsolute, code, errOut)
		}

		// Dirty submodule -> live binary exit 2 + SEMEL_SANDBOX_SUBMODULE_DIRTY.
		subSrc := initAdvGitRepo()
		_, _ = exec.Command("git", "-C", subSrc, "add", "-A").CombinedOutput()
		_, _ = exec.Command("git", "-C", subSrc, "commit", "-q", "-m", "sub").CombinedOutput()
		subRepo := initAdvGitRepo()
		_, _ = exec.Command("git", "-C", subRepo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", subSrc, "vendor/mod").CombinedOutput()
		_, _ = exec.Command("git", "-C", subRepo, "commit", "-q", "-m", "add sub").CombinedOutput()
		_ = os.WriteFile(filepath.Join(subRepo, "vendor", "mod", "ok.txt"), []byte("dirty\n"), 0o644)
		code, errOut = runLiveWithEnv(subRepo)
		var envSub clierr.Envelope
		if code != 2 || json.Unmarshal(bytes.TrimSpace([]byte(errOut)), &envSub) != nil || envSub.Code != clierr.CodeSandboxSubmoduleDirty {
			t.Fatalf("live semel dirty submodule: expected exit 2 %s, got rc=%d stderr=%q", clierr.CodeSandboxSubmoduleDirty, code, errOut)
		}
	}
}

// computeGitSHA1TreeFromTar computes the exact Git SHA-1 tree object hash from the
// regular files and symlinks stored inside an uncompressed POSIX tar archive.
func computeGitSHA1TreeFromTar(t *testing.T, tarBytes []byte) string {
	t.Helper()
	type node struct {
		dirs  map[string]*node
		files map[string]struct {
			mode   string
			digest []byte
		}
	}
	newNode := func() *node {
		return &node{
			dirs: make(map[string]*node),
			files: make(map[string]struct {
				mode   string
				digest []byte
			}),
		}
	}
	root := newNode()
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar.Next: %v", err)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		clean := path.Clean(strings.TrimPrefix(hdr.Name, "./"))
		parts := strings.Split(clean, "/")
		cur := root
		for _, dir := range parts[:len(parts)-1] {
			next, ok := cur.dirs[dir]
			if !ok {
				next = newNode()
				cur.dirs[dir] = next
			}
			cur = next
		}
		var data []byte
		var mode string
		if hdr.Typeflag == tar.TypeSymlink {
			data = []byte(hdr.Linkname)
			mode = "120000"
		} else {
			data, err = io.ReadAll(tr)
			if err != nil {
				t.Fatalf("read tar entry %q: %v", hdr.Name, err)
			}
			if hdr.Mode&0o111 != 0 {
				mode = "100755"
			} else {
				mode = "100644"
			}
		}
		h := sha1.New()
		_, _ = h.Write([]byte("blob " + strconv.Itoa(len(data)) + "\x00"))
		_, _ = h.Write(data)
		cur.files[parts[len(parts)-1]] = struct {
			mode   string
			digest []byte
		}{mode: mode, digest: h.Sum(nil)}
	}

	var hashTree func(*node) []byte
	hashTree = func(n *node) []byte {
		type entry struct {
			sortKey string
			name    string
			mode    string
			digest  []byte
		}
		var list []entry
		for name, f := range n.files {
			list = append(list, entry{sortKey: name, name: name, mode: f.mode, digest: f.digest})
		}
		for name, sub := range n.dirs {
			list = append(list, entry{sortKey: name + "/", name: name, mode: "40000", digest: hashTree(sub)})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].sortKey < list[j].sortKey })
		var body bytes.Buffer
		for _, e := range list {
			body.WriteString(e.mode)
			body.WriteByte(' ')
			body.WriteString(e.name)
			body.WriteByte(0)
			body.Write(e.digest)
		}
		h := sha1.New()
		_, _ = h.Write([]byte("tree " + strconv.Itoa(body.Len()) + "\x00"))
		_, _ = h.Write(body.Bytes())
		return h.Sum(nil)
	}
	return hex.EncodeToString(hashTree(root))
}
