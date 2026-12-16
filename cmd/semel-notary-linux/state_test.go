package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStateStoreSaveLoadAndPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "state.json")
	store := NewStateStore(path)

	// Missing state returns (nil, nil).
	st, err := store.Load()
	if err != nil || st != nil {
		t.Fatalf("expected (nil, nil) for missing state, got st=%+v err=%v", st, err)
	}

	want := NotaryState{
		SchemaVersion:         1,
		DeviceID:              "dev_019b1234-5678-7000-8000-000000000010",
		SKHandle:              DefaultSKHandleHex,
		AKHandle:              DefaultAKHandleHex,
		SKFingerprint:         "sha256:" + strings.Repeat("a", 64),
		AKFingerprint:         "sha256:" + strings.Repeat("b", 64),
		SKCertifyInfoB64:      "AQID",
		SKCertifySigB64:       "BAUG",
		ProvisionedAt:         "2026-12-16T12:00:00Z",
		EnrolledHumanIdentity: "",
	}
	if err := store.Save(want); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat failed: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("state file mode = %#o, want 0600", perm)
	}

	got, err := store.Load()
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if *got != want {
		t.Fatalf("loaded state mismatch:\ngot:  %+v\nwant: %+v", *got, want)
	}
}

func TestStateStoreRejectsSymlinkOnLoadAndSave(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.json")
	if err := os.WriteFile(target, []byte(`{"schema_version":1}`), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	linkPath := filepath.Join(dir, "state.json")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	store := NewStateStore(linkPath)
	if _, err := store.Load(); err == nil {
		t.Fatalf("expected Load to reject symlink via O_NOFOLLOW")
	}
	err := store.Save(NotaryState{
		SchemaVersion: 1,
		DeviceID:      "dev_019b1234-5678-7000-8000-000000000010",
		SKFingerprint: "sha256:" + strings.Repeat("a", 64),
		AKFingerprint: "sha256:" + strings.Repeat("b", 64),
	})
	if err == nil {
		t.Fatalf("expected Save to refuse overwriting symlink")
	}
}

func TestStateStoreCreatesVersionedBackupOnSchemaUpgrade(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	legacyJSON := `{"schema_version":99,"device_id":"dev_old","sk_fingerprint":"sha256:00","ak_fingerprint":"sha256:11"}`
	if err := os.WriteFile(path, []byte(legacyJSON), 0o600); err != nil {
		t.Fatalf("write legacy state: %v", err)
	}

	store := NewStateStore(path)
	if _, err := store.Load(); err == nil {
		t.Fatalf("expected unsupported schema_version 99 to fail Load")
	}

	next := NotaryState{
		SchemaVersion: CurrentStateSchemaVersion,
		DeviceID:      "dev_019b1234-5678-7000-8000-000000000020",
		SKFingerprint: "sha256:" + strings.Repeat("c", 64),
		AKFingerprint: "sha256:" + strings.Repeat("d", 64),
		ProvisionedAt: "2026-12-16T12:00:00Z",
	}
	if err := store.Save(next); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	bakPath := path + ".v99.bak"
	bakRaw, err := os.ReadFile(bakPath)
	if err != nil {
		t.Fatalf("expected rollback backup %s to exist: %v", bakPath, err)
	}
	if string(bakRaw) != legacyJSON {
		t.Fatalf("backup contents mismatch: got %q, want %q", string(bakRaw), legacyJSON)
	}
	if bakInfo, err := os.Lstat(bakPath); err != nil || bakInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 mode on backup file, got info=%v err=%v", bakInfo, err)
	}
}

func TestStateStoreValidationHandleBoundsAndSymlinkDir(t *testing.T) {
	// ParseTPMHandle rejects non-persistent handles and accepts 0x81000000..0x81FFFFFF.
	for _, bad := range []string{"0x80000000", "0x40000001", "0x82000000", "not-a-handle"} {
		if _, err := ParseTPMHandle(bad, DefaultSKHandle); err == nil {
			t.Fatalf("expected ParseTPMHandle(%q) to fail", bad)
		}
	}
	if h, err := ParseTPMHandle("0x81008101", DefaultSKHandle); err != nil || h != DefaultSKHandle {
		t.Fatalf("expected valid persistent handle, got 0x%x err=%v", h, err)
	}

	// StateStore.Load rejects sk_handle == ak_handle, invalid device_id, bad fingerprints, bad timestamps, bad base64.
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	store := NewStateStore(path)
	badStates := []string{
		`{"schema_version":1,"device_id":"dev_019b1234-5678-7000-8000-000000000010","sk_handle":"0x81008101","ak_handle":"0x81008101","sk_fingerprint":"sha256:` + strings.Repeat("a", 64) + `","ak_fingerprint":"sha256:` + strings.Repeat("b", 64) + `","sk_certify_info_b64":"AQID","sk_certify_sig_b64":"BAUG","provisioned_at":"2026-12-16T12:00:00Z"}`,
		`{"schema_version":1,"device_id":"not-a-device-id","sk_handle":"0x81008101","ak_handle":"0x81008102","sk_fingerprint":"sha256:` + strings.Repeat("a", 64) + `","ak_fingerprint":"sha256:` + strings.Repeat("b", 64) + `","sk_certify_info_b64":"AQID","sk_certify_sig_b64":"BAUG","provisioned_at":"2026-12-16T12:00:00Z"}`,
		`{"schema_version":1,"device_id":"dev_019b1234-5678-7000-8000-000000000010","sk_handle":"0x81008101","ak_handle":"0x81008102","sk_fingerprint":"sha256:short","ak_fingerprint":"sha256:` + strings.Repeat("b", 64) + `","sk_certify_info_b64":"AQID","sk_certify_sig_b64":"BAUG","provisioned_at":"2026-12-16T12:00:00Z"}`,
		`{"schema_version":1,"device_id":"dev_019b1234-5678-7000-8000-000000000010","sk_handle":"0x81008101","ak_handle":"0x81008102","sk_fingerprint":"sha256:` + strings.Repeat("a", 64) + `","ak_fingerprint":"sha256:` + strings.Repeat("b", 64) + `","sk_certify_info_b64":"not-base64!","sk_certify_sig_b64":"BAUG","provisioned_at":"2026-12-16T12:00:00Z"}`,
		`{"schema_version":1,"device_id":"dev_019b1234-5678-7000-8000-000000000010","sk_handle":"0x81008101","ak_handle":"0x81008102","sk_fingerprint":"sha256:` + strings.Repeat("a", 64) + `","ak_fingerprint":"sha256:` + strings.Repeat("b", 64) + `","sk_certify_info_b64":"AQID","sk_certify_sig_b64":"BAUG","provisioned_at":"not-a-timestamp"}`,
	}
	for i, raw := range badStates {
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatalf("write bad state %d: %v", i, err)
		}
		if _, err := store.Load(); err == nil {
			t.Fatalf("case %d: expected Load to reject invalid state %s", i, raw)
		}
	}

	// Reject symlinked state directory via os.Lstat in ensurePrivateDir.
	realDir := filepath.Join(t.TempDir(), "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	linkDir := filepath.Join(t.TempDir(), "linkdir")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	linkStore := NewStateStore(filepath.Join(linkDir, "state.json"))
	if err := linkStore.Save(NotaryState{
		SchemaVersion:    1,
		DeviceID:         "dev_019b1234-5678-7000-8000-000000000010",
		SKFingerprint:    "sha256:" + strings.Repeat("a", 64),
		AKFingerprint:    "sha256:" + strings.Repeat("b", 64),
		SKCertifyInfoB64: "AQID",
		SKCertifySigB64:  "BAUG",
		ProvisionedAt:    "2026-12-16T12:00:00Z",
	}); err == nil {
		t.Fatalf("expected Save to reject symlinked parent directory")
	}
}
