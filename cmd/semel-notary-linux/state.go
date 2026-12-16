package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/luke-moss-dev/semel/pkg/notaryipc"
)

const (
	// DefaultStatePath is the canonical Linux notary metadata path.
	DefaultStatePath = "/var/lib/semel-notary/state.json"

	// CurrentStateSchemaVersion is the active schema version persisted in state.json.
	CurrentStateSchemaVersion = 1

	// DefaultSKHandleHex is the persistent TPM 2.0 handle for the unrestricted Proof Signing Key (SK).
	DefaultSKHandleHex = "0x81008101"

	// DefaultAKHandleHex is the persistent TPM 2.0 handle for the restricted Attestation Key (AK).
	DefaultAKHandleHex = "0x81008102"

	minPersistentTPMHandle uint32 = 0x81000000
	maxPersistentTPMHandle uint32 = 0x81FFFFFF
)

var stateFingerprintPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// NotaryState stores non-secret Linux TPM 2.0 device identity metadata used to
// detect Clear-TPM handle invalidation without storing any private key material.
type NotaryState struct {
	SchemaVersion         int    `json:"schema_version"`
	DeviceID              string `json:"device_id"`
	SKHandle              string `json:"sk_handle"`
	AKHandle              string `json:"ak_handle"`
	SKFingerprint         string `json:"sk_fingerprint"`
	AKFingerprint         string `json:"ak_fingerprint"`
	SKCertifyInfoB64      string `json:"sk_certify_info_b64"`
	SKCertifySigB64       string `json:"sk_certify_sig_b64"`
	ProvisionedAt         string `json:"provisioned_at"`
	EnrolledHumanIdentity string `json:"enrolled_human_identity"`
}

// ParseTPMHandle parses a persistent TPM 2.0 handle string in the 0x81000000-0x81FFFFFF range.
func ParseTPMHandle(raw string, fallback uint32) (uint32, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback, nil
	}
	v, err := strconv.ParseUint(trimmed, 0, 32)
	if err != nil {
		return 0, fmt.Errorf("parse TPM handle %q: %w", raw, err)
	}
	h := uint32(v)
	if h < minPersistentTPMHandle || h > maxPersistentTPMHandle {
		return 0, fmt.Errorf("TPM handle 0x%08x is outside persistent handle range [0x%08x, 0x%08x]", h, minPersistentTPMHandle, maxPersistentTPMHandle)
	}
	return h, nil
}

// StateStore reads and atomically writes NotaryState using O_NOFOLLOW, mode 0600,
// file + directory fsync, and versioned .v<N>.bak rollback snapshots.
type StateStore struct {
	path string
}

// NewStateStore constructs a StateStore anchored at path (defaulting to DefaultStatePath).
func NewStateStore(path string) *StateStore {
	p := strings.TrimSpace(path)
	if p == "" {
		p = DefaultStatePath
	}
	return &StateStore{path: p}
}

// Path returns the configured state.json file path.
func (s *StateStore) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// Load reads and validates the persisted NotaryState without following symlinks.
// Returns (nil, nil) if the state file does not yet exist.
func (s *StateStore) Load() (*NotaryState, error) {
	if s == nil || s.path == "" {
		return nil, errors.New("state store path is empty")
	}

	raw, err := readFileNoFollow(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
			return nil, nil
		}
		return nil, fmt.Errorf("read notary state %s: %w", s.path, err)
	}

	var st NotaryState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("decode notary state %s: %w", s.path, err)
	}
	if err := validateNotaryState(&st, s.path); err != nil {
		return nil, err
	}
	return &st, nil
}

func validateNotaryState(st *NotaryState, path string) error {
	if st.SchemaVersion < 1 || st.SchemaVersion > CurrentStateSchemaVersion {
		return fmt.Errorf("unsupported notary state schema_version %d in %s", st.SchemaVersion, path)
	}
	if !notaryipc.IsValidDeviceID(st.DeviceID) {
		return fmt.Errorf("invalid device_id %q in %s", st.DeviceID, path)
	}
	skHandle, err := ParseTPMHandle(st.SKHandle, DefaultSKHandle)
	if err != nil {
		return fmt.Errorf("invalid sk_handle in %s: %w", path, err)
	}
	akHandle, err := ParseTPMHandle(st.AKHandle, DefaultAKHandle)
	if err != nil {
		return fmt.Errorf("invalid ak_handle in %s: %w", path, err)
	}
	if skHandle == akHandle {
		return fmt.Errorf("invalid notary state in %s: sk_handle and ak_handle must differ (0x%08x)", path, skHandle)
	}
	if !stateFingerprintPattern.MatchString(st.SKFingerprint) {
		return fmt.Errorf("invalid sk_fingerprint in %s", path)
	}
	if !stateFingerprintPattern.MatchString(st.AKFingerprint) {
		return fmt.Errorf("invalid ak_fingerprint in %s", path)
	}
	if _, err := time.Parse(time.RFC3339Nano, st.ProvisionedAt); err != nil {
		return fmt.Errorf("invalid provisioned_at timestamp in %s: %w", path, err)
	}
	if _, err := notaryipc.DecodeBase64Strict(st.SKCertifyInfoB64); err != nil {
		return fmt.Errorf("invalid sk_certify_info_b64 in %s: %w", path, err)
	}
	if _, err := notaryipc.DecodeBase64Strict(st.SKCertifySigB64); err != nil {
		return fmt.Errorf("invalid sk_certify_sig_b64 in %s: %w", path, err)
	}
	return nil
}

// Save atomically persists st to disk with mode 0600, O_NOFOLLOW protection,
// file and directory fsync, and a .v<N>.bak backup whenever upgrading from a
// previous schema version.
func (s *StateStore) Save(st NotaryState) error {
	if s == nil || s.path == "" {
		return errors.New("state store path is empty")
	}
	if st.SchemaVersion == 0 {
		st.SchemaVersion = CurrentStateSchemaVersion
	}
	if st.SKHandle == "" {
		st.SKHandle = DefaultSKHandleHex
	}
	if st.AKHandle == "" {
		st.AKHandle = DefaultAKHandleHex
	}

	dir := filepath.Dir(s.path)
	if err := ensurePrivateDir(dir); err != nil {
		return err
	}

	// Refuse to operate if the destination itself is a symlink.
	if info, err := os.Lstat(s.path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink at notary state path %s", s.path)
		}
		// Retain a versioned rollback backup before any schema-version change.
		if existingRaw, rerr := readFileNoFollow(s.path); rerr == nil {
			var header struct {
				SchemaVersion int `json:"schema_version"`
			}
			if json.Unmarshal(existingRaw, &header) == nil && header.SchemaVersion > 0 && header.SchemaVersion != st.SchemaVersion {
				bakPath := fmt.Sprintf("%s.v%d.bak", s.path, header.SchemaVersion)
				if err := writeFileAtomicNoFollow(bakPath, existingRaw); err != nil {
					return fmt.Errorf("write schema rollback backup %s: %w", bakPath, err)
				}
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat notary state %s: %w", s.path, err)
	}

	encoded, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal notary state: %w", err)
	}
	encoded = append(encoded, '\n')

	if err := writeFileAtomicNoFollow(s.path, encoded); err != nil {
		return fmt.Errorf("persist notary state %s: %w", s.path, err)
	}
	return nil
}

func ensurePrivateDir(dir string) error {
	info, statErr := os.Lstat(dir)
	existed := statErr == nil
	if existed {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to use symlinked notary state directory %s", dir)
		}
		if !info.IsDir() {
			return fmt.Errorf("notary state directory path %s is not a directory", dir)
		}
		return nil
	}
	if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("lstat notary state directory %s: %w", dir, statErr)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create notary state directory %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil && !errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("chmod notary state directory %s: %w", dir, err)
	}
	return nil
}

func readFileNoFollow(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	// Cap state file reads at 1 MiB to guard against abnormal or growing files.
	const maxStateBytes = 1 << 20
	if info.Size() > maxStateBytes {
		return nil, fmt.Errorf("state file %s exceeds %d-byte limit", path, maxStateBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxStateBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxStateBytes {
		return nil, fmt.Errorf("state file %s exceeds %d-byte limit", path, maxStateBytes)
	}
	return data, nil
}

func writeFileAtomicNoFollow(targetPath string, content []byte) error {
	dir := filepath.Dir(targetPath)
	base := filepath.Base(targetPath)

	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return fmt.Errorf("generate temp filename entropy: %w", err)
	}
	tmpPath := filepath.Join(dir, fmt.Sprintf(".%s.%s.tmp", base, hex.EncodeToString(suffix[:])))

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create temp state file %s: %w", tmpPath, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod temp state file %s: %w", tmpPath, err)
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp state file %s: %w", tmpPath, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("fsync temp state file %s: %w", tmpPath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp state file %s: %w", tmpPath, err)
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmpPath, targetPath, err)
	}
	cleanup = false

	// Fsync parent directory to make the atomic rename durable across crashes.
	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}
