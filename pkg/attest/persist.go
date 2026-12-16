package attest

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// DefaultProofPath returns the canonical default Proof Bundle path under repoRoot:
// <repoRoot>/.semel/proofs/<treeSHA>.dsse.json.
func DefaultProofPath(repoRoot, treeSHA string) (string, error) {
	if strings.TrimSpace(repoRoot) == "" {
		return "", errors.New("repository root path is empty")
	}
	if !treeSHA1Pattern.MatchString(treeSHA) && !treeSHA256Pattern.MatchString(treeSHA) {
		return "", fmt.Errorf("invalid tree_sha %q (expected 40 or 64 lowercase hex characters)", treeSHA)
	}
	return filepath.Join(filepath.Clean(repoRoot), ".semel", "proofs", treeSHA+".dsse.json"), nil
}

// ValidateProofOutputPath validates a user-supplied proof output file path upfront
// before container execution begins, rejecting empty paths, trailing directory slashes,
// existing directories, symlink leaves, and non-regular files.
func ValidateProofOutputPath(destPath string) error {
	trimmed := strings.TrimSpace(destPath)
	if trimmed == "" {
		return errors.New("proof bundle output path is empty")
	}
	if strings.HasSuffix(trimmed, string(os.PathSeparator)) || strings.HasSuffix(trimmed, "/") {
		return fmt.Errorf("proof bundle output path %q must be a file path, not a directory", destPath)
	}
	slashTrimmed := filepath.ToSlash(trimmed)
	if slashTrimmed == "." || slashTrimmed == ".." || strings.HasSuffix(slashTrimmed, "/.") || strings.HasSuffix(slashTrimmed, "/..") {
		return fmt.Errorf("proof bundle output path %q must be a file path, not a directory", destPath)
	}
	return checkDestinationLeaf(filepath.Clean(trimmed))
}

// WriteProofBundleAtomic persists bundleBytes to destPath atomically with mode 0644
// (write temp file in destination directory -> chmod 0644 -> fsync file -> atomic rename -> fsync dir).
// Refuses empty/oversized (> 50 KB) bundles, directories, and symlink leaf paths.
func WriteProofBundleAtomic(destPath string, bundleBytes []byte) (string, error) {
	return writeProofBundleAtomicChecked("", destPath, bundleBytes)
}

// WriteProofBundleAtomicUnderRoot persists bundleBytes to destPath under rootDir atomically
// with mode 0644 while also verifying that every path component from rootDir down to the
// final file leaf (such as .semel and .semel/proofs inside an untrusted repository) is free
// of symbolic links both before directory creation and before atomic rename.
func WriteProofBundleAtomicUnderRoot(rootDir, destPath string, bundleBytes []byte) (string, error) {
	if strings.TrimSpace(rootDir) == "" {
		return "", errors.New("repository root directory is empty")
	}
	return writeProofBundleAtomicChecked(filepath.Clean(rootDir), destPath, bundleBytes)
}

func writeProofBundleAtomicChecked(rootDir, destPath string, bundleBytes []byte) (string, error) {
	if err := ValidateProofOutputPath(destPath); err != nil {
		return "", err
	}
	if len(bundleBytes) == 0 {
		return "", errors.New("proof bundle payload is empty")
	}
	if len(bundleBytes) > MaxProofBundleBytes {
		return "", fmt.Errorf("proof bundle size %d exceeds maximum %d bytes", len(bundleBytes), MaxProofBundleBytes)
	}

	cleaned := filepath.Clean(strings.TrimSpace(destPath))
	if rootDir != "" {
		if err := checkNoSymlinkComponentsUnderRoot(rootDir, cleaned); err != nil {
			return "", err
		}
	}

	parentDir := filepath.Dir(cleaned)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return "", fmt.Errorf("create proof output directory %q: %w", parentDir, err)
	}

	// Re-check destination leaf and under-root components after parent directory creation.
	if err := checkDestinationLeaf(cleaned); err != nil {
		return "", err
	}
	if rootDir != "" {
		if err := checkNoSymlinkComponentsUnderRoot(rootDir, cleaned); err != nil {
			return "", err
		}
	}

	tmp, err := os.CreateTemp(parentDir, ".semel-proof-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create temporary proof bundle file in %q: %w", parentDir, err)
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(bundleBytes); err != nil {
		return "", fmt.Errorf("write temporary proof bundle: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		return "", fmt.Errorf("set proof bundle file permissions: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return "", fmt.Errorf("fsync temporary proof bundle: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close temporary proof bundle: %w", err)
	}

	// Re-check leaf and under-root components immediately before atomic rename.
	if err := checkDestinationLeaf(cleaned); err != nil {
		return "", err
	}
	if rootDir != "" {
		if err := checkNoSymlinkComponentsUnderRoot(rootDir, cleaned); err != nil {
			return "", err
		}
	}

	if err := os.Rename(tmpPath, cleaned); err != nil {
		return "", fmt.Errorf("rename temporary proof bundle to %q: %w", cleaned, err)
	}
	success = true

	if dir, err := os.Open(parentDir); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}

	return cleaned, nil
}

func checkNoSymlinkComponentsUnderRoot(rootDir, destPath string) error {
	rel, err := filepath.Rel(rootDir, destPath)
	if err != nil {
		return fmt.Errorf("compute relative proof path under %q: %w", rootDir, err)
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("proof bundle path %q escapes repository root %q", destPath, rootDir)
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	cur := rootDir
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				// Remaining path components do not exist yet.
				return nil
			}
			return fmt.Errorf("inspect proof path component %q: %w", cur, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to traverse or write through symbolic link %q", cur)
		}
		isLeaf := i == len(parts)-1
		if !isLeaf && !fi.IsDir() {
			return fmt.Errorf("proof path parent %q is not a directory", cur)
		}
		if isLeaf && (fi.IsDir() || !fi.Mode().IsRegular()) {
			return fmt.Errorf("refusing to write proof bundle to non-regular destination %q", cur)
		}
	}
	return nil
}

func checkDestinationLeaf(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("inspect proof bundle output path %q: %w", path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write proof bundle to symbolic link %q", path)
	}
	if fi.IsDir() {
		return fmt.Errorf("refusing to write proof bundle to directory %q", path)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing to write proof bundle to non-regular file %q", path)
	}
	return nil
}
