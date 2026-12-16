package attest

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultProofPath(t *testing.T) {
	p, err := DefaultProofPath("/tmp/myrepo", testTreeSHA1)
	if err != nil {
		t.Fatalf("DefaultProofPath(sha1): %v", err)
	}
	want := filepath.Join("/tmp/myrepo", ".semel", "proofs", testTreeSHA1+".dsse.json")
	if p != want {
		t.Fatalf("got %q, want %q", p, want)
	}

	sha256Tree := strings.Repeat("a", 64)
	p256, err := DefaultProofPath("/tmp/myrepo", sha256Tree)
	if err != nil {
		t.Fatalf("DefaultProofPath(sha256): %v", err)
	}
	if !strings.HasSuffix(p256, sha256Tree+".dsse.json") {
		t.Fatalf("unexpected sha256 proof path: %q", p256)
	}

	for _, bad := range []string{"", "../escape", "short", strings.Repeat("G", 40)} {
		if _, err := DefaultProofPath("/tmp/myrepo", bad); err == nil {
			t.Fatalf("expected DefaultProofPath to reject invalid treeSHA %q", bad)
		}
	}
}

func TestWriteProofBundleAtomicAndSafetyChecks(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, ".semel", "proofs", testTreeSHA1+".dsse.json")
	payload1 := []byte(`{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[]}`)
	payload2 := []byte(`{"payloadType":"application/vnd.in-toto+json","payload":"eyJhIjoxfQ==","signatures":[]}`)

	writtenPath, err := WriteProofBundleAtomic(dest, payload1)
	if err != nil {
		t.Fatalf("WriteProofBundleAtomic initial write failed: %v", err)
	}
	if writtenPath != dest {
		t.Fatalf("got path %q, want %q", writtenPath, dest)
	}
	fi, err := os.Lstat(dest)
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("expected mode 0644, got %04o", fi.Mode().Perm())
	}
	got1, _ := os.ReadFile(dest)
	if !bytes.Equal(got1, payload1) {
		t.Fatalf("file content mismatch")
	}

	// Idempotent atomic overwrite replaces content cleanly and leaves zero temp files.
	if _, err := WriteProofBundleAtomic(dest, payload2); err != nil {
		t.Fatalf("WriteProofBundleAtomic overwrite failed: %v", err)
	}
	got2, _ := os.ReadFile(dest)
	if !bytes.Equal(got2, payload2) {
		t.Fatalf("overwrite content mismatch")
	}
	entries, _ := os.ReadDir(filepath.Dir(dest))
	if len(entries) != 1 {
		t.Fatalf("expected exactly 1 file in proof dir (no leftover .tmp), got %d", len(entries))
	}

	// Reject existing directory as output target.
	dirTarget := filepath.Join(dir, "existing-dir")
	if err := os.MkdirAll(dirTarget, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if _, err := WriteProofBundleAtomic(dirTarget, payload1); err == nil {
		t.Fatalf("expected WriteProofBundleAtomic to reject directory destination")
	}

	// Reject existing symlink leaf without modifying target file.
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
		t.Fatalf("WriteFile victim: %v", err)
	}
	linkPath := filepath.Join(dir, "link.dsse.json")
	if err := os.Symlink(victim, linkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := WriteProofBundleAtomic(linkPath, payload1); err == nil {
		t.Fatalf("expected WriteProofBundleAtomic to reject symlink leaf destination")
	}
	victimContent, _ := os.ReadFile(victim)
	if string(victimContent) != "untouched" {
		t.Fatalf("symlink target was modified: %q", string(victimContent))
	}

	// Reject > 50 KB bundle and leave zero file on disk.
	oversizedDest := filepath.Join(dir, "oversized.dsse.json")
	if _, err := WriteProofBundleAtomic(oversizedDest, bytes.Repeat([]byte("a"), MaxProofBundleBytes+1)); err == nil {
		t.Fatalf("expected > 51200-byte bundle write to fail")
	}
	if _, err := os.Stat(oversizedDest); !os.IsNotExist(err) {
		t.Fatalf("expected zero file created for oversized bundle")
	}

	// Reject empty payload and empty path.
	if _, err := WriteProofBundleAtomic(filepath.Join(dir, "empty.dsse.json"), nil); err == nil {
		t.Fatalf("expected empty payload write to fail")
	}
	if _, err := WriteProofBundleAtomic("", payload1); err == nil {
		t.Fatalf("expected empty path write to fail")
	}

	// ValidateProofOutputPath rejects existing dir, symlink leaf, trailing slash, and empty path.
	if err := ValidateProofOutputPath(dirTarget); err == nil {
		t.Fatalf("expected ValidateProofOutputPath to reject existing directory")
	}
	if err := ValidateProofOutputPath(linkPath); err == nil {
		t.Fatalf("expected ValidateProofOutputPath to reject symlink leaf")
	}
	if err := ValidateProofOutputPath(dir + "/"); err == nil {
		t.Fatalf("expected ValidateProofOutputPath to reject trailing slash")
	}
	for _, dotPath := range []string{".", "..", dir + "/nonexistent/.", dir + "/nonexistent/.."} {
		if err := ValidateProofOutputPath(dotPath); err == nil {
			t.Fatalf("expected ValidateProofOutputPath to reject dot directory path %q", dotPath)
		}
	}
	if err := ValidateProofOutputPath(filepath.Join(dir, "fresh.dsse.json")); err != nil {
		t.Fatalf("expected ValidateProofOutputPath to accept fresh file path: %v", err)
	}

	// WriteProofBundleAtomicUnderRoot rejects symlinked .semel and .semel/proofs parent dirs.
	outsideDir := t.TempDir()
	repo1 := t.TempDir()
	if err := os.Symlink(outsideDir, filepath.Join(repo1, ".semel")); err != nil {
		t.Fatalf("symlink .semel: %v", err)
	}
	dest1, _ := DefaultProofPath(repo1, testTreeSHA1)
	if _, err := WriteProofBundleAtomicUnderRoot(repo1, dest1, payload1); err == nil {
		t.Fatalf("expected WriteProofBundleAtomicUnderRoot to reject symlinked .semel directory")
	}
	if entries, _ := os.ReadDir(outsideDir); len(entries) != 0 {
		t.Fatalf("symlinked .semel wrote files outside repo root: %v", entries)
	}

	repo2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo2, ".semel"), 0o755); err != nil {
		t.Fatalf("mkdir .semel: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(repo2, ".semel", "proofs")); err != nil {
		t.Fatalf("symlink .semel/proofs: %v", err)
	}
	dest2, _ := DefaultProofPath(repo2, testTreeSHA1)
	if _, err := WriteProofBundleAtomicUnderRoot(repo2, dest2, payload1); err == nil {
		t.Fatalf("expected WriteProofBundleAtomicUnderRoot to reject symlinked .semel/proofs directory")
	}
	if entries, _ := os.ReadDir(outsideDir); len(entries) != 0 {
		t.Fatalf("symlinked .semel/proofs wrote files outside repo root: %v", entries)
	}
}
