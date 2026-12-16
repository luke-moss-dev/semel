package parity

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestSnapshotParity(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	baseDir := t.TempDir()
	repoDir, err := BuildFixtureRepo(baseDir)
	if err != nil {
		t.Fatalf("BuildFixtureRepo failed: %v", err)
	}

	idxBefore, err := os.ReadFile(filepath.Join(repoDir, ".git", "index"))
	if err != nil {
		t.Fatalf("read .git/index before capture: %v", err)
	}

	rep1, err := MeasureParity(context.Background(), repoDir)
	if err != nil {
		t.Fatalf("MeasureParity(1) failed: %v", err)
	}
	if rep1.TreeSHA != rep1.ReferenceGitTreeSHA {
		t.Fatalf("snapshot tree SHA %q does not match git write-tree %q", rep1.TreeSHA, rep1.ReferenceGitTreeSHA)
	}

	// Confirm capturing the snapshot never mutates .git/index.
	idxAfter, err := os.ReadFile(filepath.Join(repoDir, ".git", "index"))
	if err != nil {
		t.Fatalf("read .git/index after capture: %v", err)
	}
	if !bytes.Equal(idxBefore, idxAfter) {
		t.Fatalf("snapshot capture mutated .git/index")
	}

	// Repeat capture in a second independent fixture directory and confirm byte-identical results.
	repoDir2, err := BuildFixtureRepo(t.TempDir())
	if err != nil {
		t.Fatalf("BuildFixtureRepo(2) failed: %v", err)
	}
	rep2, err := MeasureParity(context.Background(), repoDir2)
	if err != nil {
		t.Fatalf("MeasureParity(2) failed: %v", err)
	}
	if rep1.TreeSHA != rep2.TreeSHA {
		t.Fatalf("fixture tree SHA is non-deterministic: %q vs %q", rep1.TreeSHA, rep2.TreeSHA)
	}
	if rep1.TarSHA256 != rep2.TarSHA256 {
		t.Fatalf("fixture tar stream is non-deterministic: %q vs %q", rep1.TarSHA256, rep2.TarSHA256)
	}
	if rep1.FileCount != rep2.FileCount || rep1.TotalBytes != rep2.TotalBytes {
		t.Fatalf("fixture counts diverged: %+v vs %+v", rep1, rep2)
	}
}
