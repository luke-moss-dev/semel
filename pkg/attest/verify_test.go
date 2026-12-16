package attest

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	testDeviceID  = "dev_019b1234-5678-7000-8000-000000000010"
	testSessionID = "ses_019b1234-5678-7000-8000-000000000020"
	testTreeSHA1  = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
	testSpecHash  = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testImageDig  = "ghcr.io/acme/ci@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func mustGenerateP256(t *testing.T) (*ecdsa.PrivateKey, string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})
	return priv, string(pemBytes), SPKIFingerprint(spki)
}

func mustSignECDSA(t *testing.T, priv *ecdsa.PrivateKey, msg []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatalf("SignASN1: %v", err)
	}
	return sig
}

func makeAppleSEDelegation(
	t *testing.T,
	rootPriv *ecdsa.PrivateKey,
	sessionPriv *ecdsa.PrivateKey,
	deviceID, sessionID, authMethod string,
	issuedAt, expiresAt time.Time,
) *AppleSEDelegation {
	t.Helper()
	sessSPKI, err := x509.MarshalPKIXPublicKey(&sessionPriv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	sessPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: sessSPKI}))
	inner := AppleSEDelegationPayload{
		Domain:                 DelegationDomainV1,
		DeviceID:               deviceID,
		SessionID:              sessionID,
		SessionPublicKeySHA256: SPKIFingerprint(sessSPKI),
		IssuedAt:               issuedAt.UTC().Format(time.RFC3339),
		ExpiresAt:              expiresAt.UTC().Format(time.RFC3339),
		AuthMethod:             authMethod,
	}
	innerBytes, err := json.Marshal(inner)
	if err != nil {
		t.Fatalf("marshal delegation payload: %v", err)
	}
	rootSig := mustSignECDSA(t, rootPriv, innerBytes)
	return &AppleSEDelegation{
		SessionID:            sessionID,
		SessionPublicKeyPEM:  sessPEM,
		IssuedAt:             inner.IssuedAt,
		ExpiresAt:            inner.ExpiresAt,
		AuthMethod:           authMethod,
		DelegationPayloadB64: base64.StdEncoding.EncodeToString(innerBytes),
		RootSignatureB64:     base64.StdEncoding.EncodeToString(rootSig),
	}
}

func makeMacOSBundle(t *testing.T, rootPriv, sessionPriv *ecdsa.PrivateKey, now time.Time, mutateStmt func(*InTotoStatement)) ([]byte, DSSEEnvelope) {
	t.Helper()
	rootSPKI, _ := x509.MarshalPKIXPublicKey(&rootPriv.PublicKey)
	rootFP := SPKIFingerprint(rootSPKI)
	del := makeAppleSEDelegation(t, rootPriv, sessionPriv, testDeviceID, testSessionID, AuthMethodTouchID, now.Add(-10*time.Minute), now.Add(4*time.Hour-10*time.Minute))

	stmt := InTotoStatement{
		Type: InTotoStatementTypeV1,
		Subject: []Subject{
			{
				Name:   SubjectNameWorkspaceSnapshot,
				Digest: map[string]string{"gitTree": testTreeSHA1},
			},
		},
		PredicateType: PredicateTypeHardwareExecutionV1,
		Predicate: HardwareExecutionPredicate{
			SchemaVersion: PredicateSchemaVersion1,
			CISpecHash:    testSpecHash,
			Container: ContainerMetadata{
				ImageDigest:      testImageDig,
				Platform:         "linux/arm64",
				RuntimeDriver:    "apple-container",
				SnapshotIsolated: true,
			},
			Execution: ExecutionMetadata{
				SecretTier: "Tier-1A",
				ExitCode:   0,
				StartedAt:  now.Add(-20 * time.Second).UTC().Format(time.RFC3339),
				FinishedAt: now.Add(-5 * time.Second).UTC().Format(time.RFC3339),
				SealedAt:   now.UTC().Format(time.RFC3339),
			},
			Identity: IdentityMetadata{
				DeviceID:       testDeviceID,
				HumanIdentity:  "unenrolled:" + testDeviceID,
				AgentHarnessID: "cli",
			},
			Hardware: HardwareEvidence{
				AttestationFormat:  AttestationFormatAppleSE,
				RootKeyFingerprint: rootFP,
				KeyAlgorithm:       KeyAlgorithmES256,
				SessionDelegation:  del,
			},
		},
	}
	if mutateStmt != nil {
		mutateStmt(&stmt)
	}
	stmtBytes, err := json.Marshal(stmt)
	if err != nil {
		t.Fatalf("marshal statement: %v", err)
	}
	pae := DSSEPAE(DSSEPayloadTypeInToto, stmtBytes)
	sig := mustSignECDSA(t, sessionPriv, pae)
	env := DSSEEnvelope{
		PayloadType: DSSEPayloadTypeInToto,
		Payload:     base64.StdEncoding.EncodeToString(stmtBytes),
		Signatures: []DSSESignature{
			{
				KeyID: rootFP,
				Sig:   base64.StdEncoding.EncodeToString(sig),
			},
		},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return raw, env
}

func makeLinuxTPMBundle(t *testing.T, skPriv *ecdsa.PrivateKey, manufacturer string, now time.Time, mutateStmt func(*InTotoStatement)) ([]byte, DSSEEnvelope) {
	t.Helper()
	skSPKI, _ := x509.MarshalPKIXPublicKey(&skPriv.PublicKey)
	skPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: skSPKI}))
	skFP := SPKIFingerprint(skSPKI)

	stmt := InTotoStatement{
		Type: InTotoStatementTypeV1,
		Subject: []Subject{
			{
				Name:   SubjectNameWorkspaceSnapshot,
				Digest: map[string]string{"gitTree": testTreeSHA1},
			},
		},
		PredicateType: PredicateTypeHardwareExecutionV1,
		Predicate: HardwareExecutionPredicate{
			SchemaVersion: PredicateSchemaVersion1,
			CISpecHash:    testSpecHash,
			Container: ContainerMetadata{
				ImageDigest:      testImageDig,
				Platform:         "linux/amd64",
				RuntimeDriver:    "linux-docker",
				SnapshotIsolated: true,
			},
			Execution: ExecutionMetadata{
				SecretTier: "Tier-1A",
				ExitCode:   0,
				StartedAt:  now.Add(-15 * time.Second).UTC().Format(time.RFC3339),
				FinishedAt: now.Add(-2 * time.Second).UTC().Format(time.RFC3339),
				SealedAt:   now.UTC().Format(time.RFC3339),
			},
			Identity: IdentityMetadata{
				DeviceID:       testDeviceID,
				HumanIdentity:  "unenrolled:" + testDeviceID,
				AgentHarnessID: "codex-cli",
			},
			Hardware: HardwareEvidence{
				AttestationFormat:  AttestationFormatLinuxTPM2,
				RootKeyFingerprint: skFP,
				KeyAlgorithm:       KeyAlgorithmES256,
				TPM2Evidence: &LinuxTPM2Evidence{
					SigningPublicKeyPEM:     skPEM,
					TPMManufacturer:         manufacturer,
					FirmwareVersion:         "7.85.0.0",
					EKCertFingerprintSHA256: "sha256:" + strings.Repeat("c", 64),
				},
			},
		},
	}
	if mutateStmt != nil {
		mutateStmt(&stmt)
	}
	stmtBytes, err := json.Marshal(stmt)
	if err != nil {
		t.Fatalf("marshal statement: %v", err)
	}
	pae := DSSEPAE(DSSEPayloadTypeInToto, stmtBytes)
	sig := mustSignECDSA(t, skPriv, pae)
	env := DSSEEnvelope{
		PayloadType: DSSEPayloadTypeInToto,
		Payload:     base64.StdEncoding.EncodeToString(stmtBytes),
		Signatures: []DSSESignature{
			{
				KeyID: skFP,
				Sig:   base64.StdEncoding.EncodeToString(sig),
			},
		},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return raw, env
}

// ecdsaDSSEVerifier adapts a NIST P-256 public key to go-securesystemslib's dsse.Verifier
// so independent DSSE PAE verification runs against our sealed Proof Bundles.
type ecdsaDSSEVerifier struct {
	keyID string
	pub   *ecdsa.PublicKey
}

func (v ecdsaDSSEVerifier) Verify(_ context.Context, data, sig []byte) error {
	sum := sha256.Sum256(data)
	if !ecdsa.VerifyASN1(v.pub, sum[:], sig) {
		return errors.New("ecdsa signature invalid")
	}
	return nil
}

func (v ecdsaDSSEVerifier) KeyID() (string, error) { return v.keyID, nil }

func (v ecdsaDSSEVerifier) Public() crypto.PublicKey { return v.pub }

func compileProofBundleSchema(t *testing.T) (*jsonschema.Schema, *jsonschema.Schema) {
	t.Helper()
	schemaPath := filepath.Join("testdata", "proof-bundle.v1.schema.json")
	raw, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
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
	return envSchema, stmtSchema
}

func assertSchemaAndInteropValid(t *testing.T, bundleBytes []byte, signingKey *ecdsa.PublicKey, keyID string) {
	t.Helper()
	envSchema, stmtSchema := compileProofBundleSchema(t)

	// 1. Draft 2020-12 JSON Schema validation of outer DSSE envelope.
	var envObj any
	if err := json.Unmarshal(bundleBytes, &envObj); err != nil {
		t.Fatalf("unmarshal bundle for schema check: %v", err)
	}
	if err := envSchema.Validate(envObj); err != nil {
		t.Fatalf("Draft 2020-12 outer DSSE schema validation failed: %v", err)
	}

	// 2. Draft 2020-12 JSON Schema validation of decoded in-toto Statement v1.
	var env DSSEEnvelope
	if err := json.Unmarshal(bundleBytes, &env); err != nil {
		t.Fatalf("unmarshal DSSEEnvelope: %v", err)
	}
	payloadBytes, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var stmtObj any
	if err := json.Unmarshal(payloadBytes, &stmtObj); err != nil {
		t.Fatalf("unmarshal statement for schema check: %v", err)
	}
	if err := stmtSchema.Validate(stmtObj); err != nil {
		t.Fatalf("Draft 2020-12 InTotoStatement schema validation failed: %v", err)
	}

	// 3. Independent go-securesystemslib dsse.EnvelopeVerifier check.
	var sslEnv dsse.Envelope
	if err := json.Unmarshal(bundleBytes, &sslEnv); err != nil {
		t.Fatalf("unmarshal go-securesystemslib dsse.Envelope: %v", err)
	}
	ev, err := dsse.NewEnvelopeVerifier(ecdsaDSSEVerifier{keyID: keyID, pub: signingKey})
	if err != nil {
		t.Fatalf("NewEnvelopeVerifier: %v", err)
	}
	accepted, err := ev.Verify(context.Background(), &sslEnv)
	if err != nil || len(accepted) != 1 || accepted[0].KeyID != keyID {
		t.Fatalf("go-securesystemslib dsse.EnvelopeVerifier failed: accepted=%+v err=%v", accepted, err)
	}

	// 4. Independent in-toto/attestation v1 Statement protobuf JSON interop check.
	var protoStmt intoto.Statement
	if err := protojson.Unmarshal(payloadBytes, &protoStmt); err != nil {
		t.Fatalf("in-toto/attestation v1 protojson.Unmarshal failed: %v", err)
	}
	if err := protoStmt.Validate(); err != nil {
		t.Fatalf("in-toto/attestation v1 Statement.Validate failed: %v", err)
	}
}

func TestVerifyOfflineMacOSAndLinuxHappyPathWithSchemaAndInterop(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	t.Run("macos_apple_se_delegation_v1", func(t *testing.T) {
		freshNow := time.Now().UTC().Truncate(time.Second)
		rootPriv, _, rootFP := mustGenerateP256(t)
		sessionPriv, _, _ := mustGenerateP256(t)
		raw, _ := makeMacOSBundle(t, rootPriv, sessionPriv, freshNow, nil)

		verified, err := VerifyOffline(raw, &rootPriv.PublicKey, freshNow)
		if err != nil {
			t.Fatalf("VerifyOffline(macOS) failed: %v", err)
		}
		if verified.TreeSHA != testTreeSHA1 || verified.TreeHashAlgorithm != "git-sha1" || verified.RootKeyFingerprint != rootFP {
			t.Fatalf("unexpected verified metadata: %+v", verified)
		}
		if verified.Statement.Predicate.Identity.HumanIdentity != "unenrolled:"+testDeviceID {
			t.Fatalf("unexpected human_identity: %q", verified.Statement.Predicate.Identity.HumanIdentity)
		}
		assertSchemaAndInteropValid(t, raw, &sessionPriv.PublicKey, rootFP)

		// Also check ValidateSealedBundle with all bindings populated.
		if _, err := ValidateSealedBundle(raw, ExpectedBundleBinding{
			TreeSHA:           testTreeSHA1,
			TreeHashAlgorithm: "git-sha1",
			CISpecHash:        testSpecHash,
			ContainerDigest:   testImageDig,
			Platform:          "linux/arm64",
			RuntimeDriver:     "apple-container",
			SecretTier:        "Tier-1A",
			DeviceID:          testDeviceID,
			AgentHarnessID:    "cli",
		}); err != nil {
			t.Fatalf("ValidateSealedBundle(macOS) failed: %v", err)
		}
	})

	t.Run("linux_tpm2_v1_sha256_tree", func(t *testing.T) {
		skPriv, _, skFP := mustGenerateP256(t)
		sha256Tree := strings.Repeat("d", 64)
		raw, _ := makeLinuxTPMBundle(t, skPriv, "IFX ", now, func(s *InTotoStatement) {
			s.Subject[0].Digest = map[string]string{"gitTreeSha256": sha256Tree}
		})

		verified, err := VerifyOffline(raw, &skPriv.PublicKey, now)
		if err != nil {
			t.Fatalf("VerifyOffline(Linux) failed: %v", err)
		}
		if verified.TreeSHA != sha256Tree || verified.TreeHashAlgorithm != "git-sha256" || verified.RootKeyFingerprint != skFP {
			t.Fatalf("unexpected verified Linux metadata: %+v", verified)
		}
		assertSchemaAndInteropValid(t, raw, &skPriv.PublicKey, skFP)
	})

	t.Run("exact_payload_bytes_sorted_keys_interop", func(t *testing.T) {
		// Verify that arbitrary JSON key ordering (such as Swift JSONEncoder .sortedKeys)
		// verifies against exact decoded payload bytes without re-marshaling.
		rootPriv, _, rootFP := mustGenerateP256(t)
		sessionPriv, _, _ := mustGenerateP256(t)
		raw, env := makeMacOSBundle(t, rootPriv, sessionPriv, now, nil)
		_ = raw

		decoded, _ := base64.StdEncoding.DecodeString(env.Payload)
		var generic map[string]any
		_ = json.Unmarshal(decoded, &generic)
		// Go's json.Marshal sorts map[string]any keys alphabetically, mirroring Swift .sortedKeys.
		reorderedBytes, _ := json.Marshal(generic)
		sig := mustSignECDSA(t, sessionPriv, DSSEPAE(DSSEPayloadTypeInToto, reorderedBytes))
		reorderedEnv := DSSEEnvelope{
			PayloadType: DSSEPayloadTypeInToto,
			Payload:     base64.StdEncoding.EncodeToString(reorderedBytes),
			Signatures:  []DSSESignature{{KeyID: rootFP, Sig: base64.StdEncoding.EncodeToString(sig)}},
		}
		reorderedRaw, _ := json.Marshal(reorderedEnv)
		if _, err := VerifyOffline(reorderedRaw, &rootPriv.PublicKey, now); err != nil {
			t.Fatalf("VerifyOffline failed on sorted-key payload: %v", err)
		}
		assertSchemaAndInteropValid(t, reorderedRaw, &sessionPriv.PublicKey, rootFP)
	})
}

func TestVerifyOfflineRejectionsAndAdversarialCases(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	rootPriv, _, rootFP := mustGenerateP256(t)
	sessionPriv, _, _ := mustGenerateP256(t)
	attackerPriv, _, _ := mustGenerateP256(t)

	t.Run("forged_dsse_signature", func(t *testing.T) {
		_, env := makeMacOSBundle(t, rootPriv, sessionPriv, now, nil)
		decoded, _ := base64.StdEncoding.DecodeString(env.Payload)
		env.Signatures[0].Sig = base64.StdEncoding.EncodeToString(mustSignECDSA(t, attackerPriv, DSSEPAE(DSSEPayloadTypeInToto, decoded)))
		raw, _ := json.Marshal(env)
		if _, err := VerifyOffline(raw, &rootPriv.PublicKey, now); err == nil {
			t.Fatalf("expected forged DSSE signature to fail")
		}
	})

	t.Run("wrong_root_public_key", func(t *testing.T) {
		raw, _ := makeMacOSBundle(t, rootPriv, sessionPriv, now, nil)
		if _, err := VerifyOffline(raw, &attackerPriv.PublicKey, now); err == nil {
			t.Fatalf("expected wrong root public key to fail")
		}
	})

	t.Run("tampered_predicate_after_signing", func(t *testing.T) {
		_, env := makeMacOSBundle(t, rootPriv, sessionPriv, now, nil)
		decoded, _ := base64.StdEncoding.DecodeString(env.Payload)
		tampered := strings.Replace(string(decoded), testTreeSHA1, strings.Repeat("9", 40), 1)
		env.Payload = base64.StdEncoding.EncodeToString([]byte(tampered))
		raw, _ := json.Marshal(env)
		if _, err := VerifyOffline(raw, &rootPriv.PublicKey, now); err == nil {
			t.Fatalf("expected tampered predicate to fail")
		}
	})

	t.Run("forged_delegation_root_signature", func(t *testing.T) {
		raw, _ := makeMacOSBundle(t, rootPriv, sessionPriv, now, func(s *InTotoStatement) {
			delBytes, _ := base64.StdEncoding.DecodeString(s.Predicate.Hardware.SessionDelegation.DelegationPayloadB64)
			s.Predicate.Hardware.SessionDelegation.RootSignatureB64 = base64.StdEncoding.EncodeToString(mustSignECDSA(t, attackerPriv, delBytes))
		})
		if _, err := VerifyOffline(raw, &rootPriv.PublicKey, now); err == nil {
			t.Fatalf("expected forged delegation signature to fail")
		}
	})

	t.Run("expired_delegation_sealed_after_expires_at", func(t *testing.T) {
		raw, _ := makeMacOSBundle(t, rootPriv, sessionPriv, now, func(s *InTotoStatement) {
			s.Predicate.Hardware.SessionDelegation = makeAppleSEDelegation(
				t, rootPriv, sessionPriv, testDeviceID, testSessionID, AuthMethodTouchID,
				now.Add(-5*time.Hour), now.Add(-1*time.Hour),
			)
		})
		if _, err := VerifyOffline(raw, &rootPriv.PublicKey, now); err == nil {
			t.Fatalf("expected expired delegation to fail")
		}
	})

	t.Run("delegation_ttl_out_of_bounds", func(t *testing.T) {
		for _, ttl := range []time.Duration{3599 * time.Second, 28801 * time.Second} {
			raw, _ := makeMacOSBundle(t, rootPriv, sessionPriv, now, func(s *InTotoStatement) {
				s.Predicate.Hardware.SessionDelegation = makeAppleSEDelegation(
					t, rootPriv, sessionPriv, testDeviceID, testSessionID, AuthMethodLoginPassword,
					now.Add(-10*time.Minute), now.Add(-10*time.Minute).Add(ttl),
				)
			})
			if _, err := VerifyOffline(raw, &rootPriv.PublicKey, now); err == nil {
				t.Fatalf("expected out-of-range delegation TTL %s to fail", ttl)
			}
		}
	})

	t.Run("outer_vs_inner_delegation_mismatch", func(t *testing.T) {
		raw, _ := makeMacOSBundle(t, rootPriv, sessionPriv, now, func(s *InTotoStatement) {
			// Outer auth_method differs from signed inner auth_method.
			s.Predicate.Hardware.SessionDelegation.AuthMethod = AuthMethodLoginPassword
		})
		if _, err := VerifyOffline(raw, &rootPriv.PublicKey, now); err == nil {
			t.Fatalf("expected outer-vs-inner delegation mismatch to fail")
		}
	})

	t.Run("stale_and_future_sealed_at", func(t *testing.T) {
		staleNow := now.Add(24*time.Hour + time.Second)
		raw, _ := makeMacOSBundle(t, rootPriv, sessionPriv, now, nil)
		if _, err := VerifyOffline(raw, &rootPriv.PublicKey, staleNow); err == nil {
			t.Fatalf("expected bundle older than 24h to fail")
		}
		// Exactly 24h old passes.
		if _, err := VerifyOffline(raw, &rootPriv.PublicKey, now.Add(24*time.Hour)); err != nil {
			t.Fatalf("expected bundle at exact 24h boundary to pass, got: %v", err)
		}

		// Future skew > 60s fails.
		if _, err := VerifyOffline(raw, &rootPriv.PublicKey, now.Add(-61*time.Second)); err == nil {
			t.Fatalf("expected bundle >60s in the future to fail")
		}
		// Exactly 60s future skew passes.
		if _, err := VerifyOffline(raw, &rootPriv.PublicKey, now.Add(-60*time.Second)); err != nil {
			t.Fatalf("expected bundle at exact 60s future skew boundary to pass, got: %v", err)
		}
	})

	t.Run("simulated_tpm_manufacturers_rejected_in_production", func(t *testing.T) {
		skPriv, _, _ := mustGenerateP256(t)
		for _, mfg := range []string{"SIMU", "SWTP", "SWPT", "IBM", "IBM\x00", "simu", "SWTP "} {
			raw, _ := makeLinuxTPMBundle(t, skPriv, mfg, now, nil)
			if _, err := VerifyOffline(raw, &skPriv.PublicKey, now); err == nil {
				t.Fatalf("expected VerifyOffline to reject simulated TPM manufacturer %q", mfg)
			}
			// Explicit test-only option permits simulated TPM in CI verification tests.
			if _, err := VerifyOfflineWithOptions(raw, &skPriv.PublicKey, now, VerifyOptions{AllowSimulatedTPM: true}); err != nil {
				t.Fatalf("expected AllowSimulatedTPM=true to accept %q, got: %v", mfg, err)
			}
		}
		// NUL-only tpm_manufacturer is always rejected even with AllowSimulatedTPM=true.
		nulRaw, _ := makeLinuxTPMBundle(t, skPriv, "\x00\x00\x00\x00", now, nil)
		if _, err := VerifyOfflineWithOptions(nulRaw, &skPriv.PublicKey, now, VerifyOptions{AllowSimulatedTPM: true}); err == nil {
			t.Fatalf("expected NUL-only tpm_manufacturer to fail")
		}
	})

	t.Run("tee_enclave_v1_rejected_closed", func(t *testing.T) {
		skPriv, _, skFP := mustGenerateP256(t)
		raw, _ := makeLinuxTPMBundle(t, skPriv, "IFX ", now, func(s *InTotoStatement) {
			s.Predicate.Hardware = HardwareEvidence{
				AttestationFormat:  AttestationFormatTEE,
				RootKeyFingerprint: skFP,
				KeyAlgorithm:       KeyAlgorithmES256,
				TEEEvidence:        json.RawMessage(`{"provider":"nitro"}`),
			}
		})
		if _, err := VerifyOffline(raw, &skPriv.PublicKey, now); err == nil {
			t.Fatalf("expected tee_enclave_v1 to fail closed")
		}
	})

	t.Run("oversized_bundle_over_50kb_rejected", func(t *testing.T) {
		oversized := make([]byte, MaxProofBundleBytes+1)
		for i := range oversized {
			oversized[i] = ' '
		}
		if _, err := VerifyOffline(oversized, &rootPriv.PublicKey, now); err == nil {
			t.Fatalf("expected > 51200-byte bundle to fail")
		}
	})

	t.Run("unknown_field_and_non_canonical_base64_rejected", func(t *testing.T) {
		_, env := makeMacOSBundle(t, rootPriv, sessionPriv, now, nil)
		// Strip base64 padding.
		unpadded := env
		unpadded.Payload = strings.TrimRight(env.Payload, "=")
		if unpadded.Payload != env.Payload {
			rawUnpadded, _ := json.Marshal(unpadded)
			if _, err := VerifyOffline(rawUnpadded, &rootPriv.PublicKey, now); err == nil {
				t.Fatalf("expected unpadded base64 payload to fail")
			}
		}

		// Inject unknown top-level field.
		withExtra := `{"payloadType":"` + env.PayloadType + `","payload":"` + env.Payload + `","signatures":[{"keyid":"` + rootFP + `","sig":"` + env.Signatures[0].Sig + `"}],"extra":1}`
		if _, err := VerifyOffline([]byte(withExtra), &rootPriv.PublicKey, now); err == nil {
			t.Fatalf("expected unknown top-level field to fail")
		}
	})

	t.Run("non_zero_exit_code_and_missing_exit_code_rejected", func(t *testing.T) {
		rawNonZero, _ := makeMacOSBundle(t, rootPriv, sessionPriv, now, func(s *InTotoStatement) {
			s.Predicate.Execution.ExitCode = 1
		})
		if _, err := VerifyOffline(rawNonZero, &rootPriv.PublicKey, now); err == nil {
			t.Fatalf("expected exit_code != 0 to fail")
		}

		// Craft payload omitting exit_code field completely.
		_, env := makeMacOSBundle(t, rootPriv, sessionPriv, now, nil)
		decoded, _ := base64.StdEncoding.DecodeString(env.Payload)
		omitted := strings.Replace(string(decoded), `"exit_code":0,`, "", 1)
		omitted = strings.Replace(omitted, `,"exit_code":0`, "", 1)
		sig := mustSignECDSA(t, sessionPriv, DSSEPAE(DSSEPayloadTypeInToto, []byte(omitted)))
		env.Payload = base64.StdEncoding.EncodeToString([]byte(omitted))
		env.Signatures[0].Sig = base64.StdEncoding.EncodeToString(sig)
		rawOmitted, _ := json.Marshal(env)
		if _, err := VerifyOffline(rawOmitted, &rootPriv.PublicKey, now); err == nil {
			t.Fatalf("expected missing exit_code key to fail")
		}
	})

	t.Run("linux_tpm2_forged_sig_tampered_payload_and_key_mismatch", func(t *testing.T) {
		skPriv, _, _ := mustGenerateP256(t)
		_, otherPEM, _ := mustGenerateP256(t)

		// Forged DSSE signature on Linux TPM bundle.
		_, env := makeLinuxTPMBundle(t, skPriv, "IFX ", now, nil)
		decoded, _ := base64.StdEncoding.DecodeString(env.Payload)
		env.Signatures[0].Sig = base64.StdEncoding.EncodeToString(mustSignECDSA(t, attackerPriv, DSSEPAE(DSSEPayloadTypeInToto, decoded)))
		forgedRaw, _ := json.Marshal(env)
		if _, err := VerifyOffline(forgedRaw, &skPriv.PublicKey, now); err == nil {
			t.Fatalf("expected forged Linux TPM DSSE signature to fail")
		}

		// Tampered payload on Linux TPM bundle.
		_, env2 := makeLinuxTPMBundle(t, skPriv, "IFX ", now, nil)
		decoded2, _ := base64.StdEncoding.DecodeString(env2.Payload)
		tampered2 := strings.Replace(string(decoded2), testTreeSHA1, strings.Repeat("1", 40), 1)
		env2.Payload = base64.StdEncoding.EncodeToString([]byte(tampered2))
		tamperedRaw, _ := json.Marshal(env2)
		if _, err := VerifyOffline(tamperedRaw, &skPriv.PublicKey, now); err == nil {
			t.Fatalf("expected tampered Linux TPM payload to fail")
		}

		// Mismatched signing_public_key_pem inside tpm2_evidence.
		mismatchRaw, _ := makeLinuxTPMBundle(t, skPriv, "IFX ", now, func(s *InTotoStatement) {
			s.Predicate.Hardware.TPM2Evidence.SigningPublicKeyPEM = otherPEM
		})
		if _, err := VerifyOffline(mismatchRaw, &skPriv.PublicKey, now); err == nil {
			t.Fatalf("expected mismatched Linux signing_public_key_pem to fail")
		}
	})

	t.Run("two_signature_dsse_valid_forged_and_duplicate", func(t *testing.T) {
		_, env := makeMacOSBundle(t, rootPriv, sessionPriv, now, nil)
		decoded, _ := base64.StdEncoding.DecodeString(env.Payload)
		pae := DSSEPAE(DSSEPayloadTypeInToto, decoded)

		// Valid 2-signature envelope (two distinct valid ECDSA signatures under sessionPriv).
		sig2 := mustSignECDSA(t, sessionPriv, pae)
		validTwo := env
		validTwo.Signatures = []DSSESignature{
			env.Signatures[0],
			{KeyID: rootFP, Sig: base64.StdEncoding.EncodeToString(sig2)},
		}
		validTwoRaw, _ := json.Marshal(validTwo)
		if _, err := VerifyOffline(validTwoRaw, &rootPriv.PublicKey, now); err != nil {
			t.Fatalf("expected valid 2-signature DSSE envelope to pass, got: %v", err)
		}

		// Forged signatures[1] must fail.
		forgedTwo := env
		forgedTwo.Signatures = []DSSESignature{
			env.Signatures[0],
			{KeyID: rootFP, Sig: base64.StdEncoding.EncodeToString(mustSignECDSA(t, attackerPriv, pae))},
		}
		forgedTwoRaw, _ := json.Marshal(forgedTwo)
		if _, err := VerifyOffline(forgedTwoRaw, &rootPriv.PublicKey, now); err == nil {
			t.Fatalf("expected forged signatures[1] to fail")
		}

		// Duplicate signatures[1] == signatures[0] must fail.
		dupTwo := env
		dupTwo.Signatures = []DSSESignature{env.Signatures[0], env.Signatures[0]}
		dupTwoRaw, _ := json.Marshal(dupTwo)
		if _, err := VerifyOffline(dupTwoRaw, &rootPriv.PublicKey, now); err == nil {
			t.Fatalf("expected duplicate signatures[1] to fail")
		}
	})

	t.Run("json_null_and_case_variant_key_rejections", func(t *testing.T) {
		reSignPayload := func(stmtJSON string) []byte {
			sig := mustSignECDSA(t, sessionPriv, DSSEPAE(DSSEPayloadTypeInToto, []byte(stmtJSON)))
			raw, _ := json.Marshal(DSSEEnvelope{
				PayloadType: DSSEPayloadTypeInToto,
				Payload:     base64.StdEncoding.EncodeToString([]byte(stmtJSON)),
				Signatures:  []DSSESignature{{KeyID: rootFP, Sig: base64.StdEncoding.EncodeToString(sig)}},
			})
			return raw
		}

		_, baseEnv := makeMacOSBundle(t, rootPriv, sessionPriv, now, nil)
		baseStmtBytes, _ := base64.StdEncoding.DecodeString(baseEnv.Payload)
		baseStmt := string(baseStmtBytes)

		// "exit_code": null must fail.
		nullExit := strings.Replace(baseStmt, `"exit_code":0`, `"exit_code":null`, 1)
		if _, err := VerifyOffline(reSignPayload(nullExit), &rootPriv.PublicKey, now); err == nil {
			t.Fatalf("expected exit_code:null to fail")
		}

		// Case-variant "EXIT_CODE": 0 must fail.
		upperExit := strings.Replace(baseStmt, `"exit_code":0`, `"EXIT_CODE":0`, 1)
		if _, err := VerifyOffline(reSignPayload(upperExit), &rootPriv.PublicKey, now); err == nil {
			t.Fatalf("expected case-variant EXIT_CODE to fail")
		}

		// Case-variant "CI_SPEC_HASH" must fail.
		upperSpec := strings.Replace(baseStmt, `"ci_spec_hash"`, `"CI_SPEC_HASH"`, 1)
		if _, err := VerifyOffline(reSignPayload(upperSpec), &rootPriv.PublicKey, now); err == nil {
			t.Fatalf("expected case-variant CI_SPEC_HASH to fail")
		}

		// Cross-platform null key ("tpm2_evidence": null on macOS) must fail.
		nullCross := strings.Replace(baseStmt, `"attestation_format":"apple_se_delegation_v1"`, `"attestation_format":"apple_se_delegation_v1","tpm2_evidence":null`, 1)
		if _, err := VerifyOffline(reSignPayload(nullCross), &rootPriv.PublicKey, now); err == nil {
			t.Fatalf("expected tpm2_evidence:null on macOS bundle to fail")
		}
	})

	t.Run("nil_coordinate_public_key_does_not_panic", func(t *testing.T) {
		raw, _ := makeMacOSBundle(t, rootPriv, sessionPriv, now, nil)
		badKey := &ecdsa.PublicKey{Curve: elliptic.P256()}
		if _, err := VerifyOffline(raw, badKey, now); err == nil {
			t.Fatalf("expected uninitialized P-256 public key with nil X/Y to return error")
		}
	})
}

func TestValidateSealedBundleRejections(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	rootPriv, _, rootFP := mustGenerateP256(t)
	sessionPriv, _, _ := mustGenerateP256(t)
	skPriv, _, skFP := mustGenerateP256(t)
	attackerPriv, _, _ := mustGenerateP256(t)

	macRaw, macEnv := makeMacOSBundle(t, rootPriv, sessionPriv, now, nil)
	baseBinding := ExpectedBundleBinding{
		TreeSHA:           testTreeSHA1,
		TreeHashAlgorithm: "git-sha1",
		CISpecHash:        testSpecHash,
		ContainerDigest:   testImageDig,
		Platform:          "linux/arm64",
		RuntimeDriver:     "apple-container",
		SecretTier:        "Tier-1A",
		DeviceID:          testDeviceID,
		AgentHarnessID:    "cli",
	}
	if _, err := ValidateSealedBundle(macRaw, baseBinding); err != nil {
		t.Fatalf("baseline ValidateSealedBundle failed: %v", err)
	}

	bindingMutations := []struct {
		name   string
		mutate func(*ExpectedBundleBinding)
	}{
		{"tree_sha", func(b *ExpectedBundleBinding) { b.TreeSHA = strings.Repeat("0", 40) }},
		{"tree_hash_algorithm", func(b *ExpectedBundleBinding) { b.TreeHashAlgorithm = "git-sha256" }},
		{"ci_spec_hash", func(b *ExpectedBundleBinding) { b.CISpecHash = "sha256:" + strings.Repeat("1", 64) }},
		{"container_digest", func(b *ExpectedBundleBinding) { b.ContainerDigest = "alpine@sha256:" + strings.Repeat("2", 64) }},
		{"platform", func(b *ExpectedBundleBinding) { b.Platform = "linux/amd64" }},
		{"runtime_driver", func(b *ExpectedBundleBinding) { b.RuntimeDriver = "colima" }},
		{"secret_tier", func(b *ExpectedBundleBinding) { b.SecretTier = "Tier-1B" }},
		{"device_id", func(b *ExpectedBundleBinding) { b.DeviceID = "dev_019b1234-5678-7000-8000-000000000099" }},
		{"agent_harness_id", func(b *ExpectedBundleBinding) { b.AgentHarnessID = "codex-cli" }},
	}
	for _, tc := range bindingMutations {
		t.Run("mismatch_"+tc.name, func(t *testing.T) {
			b := baseBinding
			tc.mutate(&b)
			if _, err := ValidateSealedBundle(macRaw, b); err == nil {
				t.Fatalf("expected ValidateSealedBundle to reject mismatched %s", tc.name)
			}
		})
	}

	// Forged Apple SE outer DSSE signature.
	macDecoded, _ := base64.StdEncoding.DecodeString(macEnv.Payload)
	forgedMac := macEnv
	forgedMac.Signatures = []DSSESignature{{KeyID: rootFP, Sig: base64.StdEncoding.EncodeToString(mustSignECDSA(t, attackerPriv, DSSEPAE(DSSEPayloadTypeInToto, macDecoded)))}}
	forgedMacRaw, _ := json.Marshal(forgedMac)
	if _, err := ValidateSealedBundle(forgedMacRaw, baseBinding); err == nil {
		t.Fatalf("expected ValidateSealedBundle to reject forged Apple SE signature")
	}

	// Forged signatures[1] on Apple SE bundle.
	forgedMacSig2 := macEnv
	forgedMacSig2.Signatures = []DSSESignature{
		macEnv.Signatures[0],
		{KeyID: rootFP, Sig: base64.StdEncoding.EncodeToString(mustSignECDSA(t, attackerPriv, DSSEPAE(DSSEPayloadTypeInToto, macDecoded)))},
	}
	forgedMacSig2Raw, _ := json.Marshal(forgedMacSig2)
	if _, err := ValidateSealedBundle(forgedMacSig2Raw, baseBinding); err == nil {
		t.Fatalf("expected ValidateSealedBundle to reject forged signatures[1]")
	}

	// Forged Linux TPM signature, Linux key FP mismatch, simulated TPM, tee_enclave_v1, and stale sealed_at.
	_, linuxEnv := makeLinuxTPMBundle(t, skPriv, "IFX ", now, nil)
	linuxDecoded, _ := base64.StdEncoding.DecodeString(linuxEnv.Payload)
	forgedLinux := linuxEnv
	forgedLinux.Signatures = []DSSESignature{{KeyID: skFP, Sig: base64.StdEncoding.EncodeToString(mustSignECDSA(t, attackerPriv, DSSEPAE(DSSEPayloadTypeInToto, linuxDecoded)))}}
	forgedLinuxRaw, _ := json.Marshal(forgedLinux)
	if _, err := ValidateSealedBundle(forgedLinuxRaw, ExpectedBundleBinding{}); err == nil {
		t.Fatalf("expected ValidateSealedBundle to reject forged Linux TPM signature")
	}

	_, otherPEM, _ := mustGenerateP256(t)
	fpMismatchRaw, _ := makeLinuxTPMBundle(t, skPriv, "IFX ", now, func(s *InTotoStatement) {
		s.Predicate.Hardware.TPM2Evidence.SigningPublicKeyPEM = otherPEM
	})
	if _, err := ValidateSealedBundle(fpMismatchRaw, ExpectedBundleBinding{}); err == nil {
		t.Fatalf("expected ValidateSealedBundle to reject Linux signing key fingerprint mismatch")
	}

	for _, simMfg := range []string{"SIMU", "SWTP", "SWPT", "IBM\x00"} {
		simRaw, _ := makeLinuxTPMBundle(t, skPriv, simMfg, now, nil)
		if _, err := ValidateSealedBundle(simRaw, ExpectedBundleBinding{}); err == nil {
			t.Fatalf("expected ValidateSealedBundle to reject simulated TPM manufacturer %q", simMfg)
		}
	}

	teeRaw, _ := makeLinuxTPMBundle(t, skPriv, "IFX ", now, func(s *InTotoStatement) {
		s.Predicate.Hardware = HardwareEvidence{
			AttestationFormat:  AttestationFormatTEE,
			RootKeyFingerprint: skFP,
			KeyAlgorithm:       KeyAlgorithmES256,
			TEEEvidence:        json.RawMessage(`{"provider":"nitro"}`),
		}
	})
	if _, err := ValidateSealedBundle(teeRaw, ExpectedBundleBinding{}); err == nil {
		t.Fatalf("expected ValidateSealedBundle to reject tee_enclave_v1")
	}

	staleRaw, _ := makeMacOSBundle(t, rootPriv, sessionPriv, now.Add(-25*time.Hour), nil)
	if _, err := ValidateSealedBundle(staleRaw, ExpectedBundleBinding{}); err == nil {
		t.Fatalf("expected ValidateSealedBundle to reject stale sealed_at (>24h)")
	}
	futureRaw, _ := makeMacOSBundle(t, rootPriv, sessionPriv, now.Add(2*time.Minute), nil)
	if _, err := ValidateSealedBundle(futureRaw, ExpectedBundleBinding{}); err == nil {
		t.Fatalf("expected ValidateSealedBundle to reject future sealed_at (>60s)")
	}
}

func TestPkgAttestPureGoImportIsolation(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	fset := token.NewFileSet()
	forbidden := []string{
		"/cmd/",
		"/internal/",
		"/pkg/notaryipc",
		"github.com/google/go-tpm",
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if p == "C" {
				t.Fatalf("%s must not use cgo (import \"C\")", name)
			}
			for _, bad := range forbidden {
				if strings.Contains(p, bad) {
					t.Fatalf("%s has forbidden import %q (pkg/attest must remain pure Go and isolated)", name, p)
				}
			}
		}
	}
}
