package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luke-moss-dev/semel/internal/clierr"
)

func gitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Semel Test",
		"GIT_AUTHOR_EMAIL=test@semel.dev",
		"GIT_COMMITTER_NAME=Semel Test",
		"GIT_COMMITTER_EMAIL=test@semel.dev",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func computeExpectedGitTreeSHA(t *testing.T, repoDir string) string {
	t.Helper()
	tmpIdx := filepath.Join(t.TempDir(), "temp-index")
	run := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_INDEX_FILE="+tmpIdx,
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v (temp index) failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	run("read-tree", "HEAD")
	run("add", "-A")
	return run("write-tree")
}

func drainTarEntries(t *testing.T, r io.Reader) (map[string]tar.Header, map[string][]byte, string) {
	t.Helper()
	raw, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read tar stream: %v", err)
	}
	sum := sha256.Sum256(raw)

	headers := make(map[string]tar.Header)
	contents := make(map[string][]byte)
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar next: %v", err)
		}
		headers[hdr.Name] = *hdr
		if hdr.Typeflag == tar.TypeReg {
			data, err := io.ReadAll(tr)
			if err != nil {
				t.Fatalf("tar read %s: %v", hdr.Name, err)
			}
			contents[hdr.Name] = data
		}
	}
	return headers, contents, hex.EncodeToString(sum[:])
}

func initTestRepo(t *testing.T, objectFormat string) string {
	t.Helper()
	dir := t.TempDir()
	args := []string{"init"}
	if objectFormat != "" {
		args = append(args, "--object-format="+objectFormat)
	}
	gitCmd(t, dir, args...)
	return dir
}

func TestSnapshotDirtyRepoMatchesGitWriteTreeAndPreservesIndex(t *testing.T) {
	for _, tc := range []struct {
		name         string
		objectFormat string
		wantAlg      string
	}{
		{name: "sha1", objectFormat: "sha1", wantAlg: HashAlgorithmGitSHA1},
		{name: "sha256", objectFormat: "sha256", wantAlg: HashAlgorithmGitSHA256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := initTestRepo(t, tc.objectFormat)

			// Seed initial commit with tracked files, executable script, symlink, and .gitignore.
			mustWriteFile(t, filepath.Join(repo, ".gitignore"), "node_modules/\n*.tmp\n", 0o644)
			mustWriteFile(t, filepath.Join(repo, "README.md"), "initial\n", 0o644)
			mustWriteFile(t, filepath.Join(repo, "deleted.txt"), "will be removed\n", 0o644)
			mustWriteFile(t, filepath.Join(repo, "scripts/run.sh"), "#!/bin/sh\necho hi\n", 0o755)
			// Exercise Git tree entry sort edge case: `foo-bar` file vs `foo/` subtree directory.
			mustWriteFile(t, filepath.Join(repo, "foo-bar"), "dash sorts before slash\n", 0o644)
			mustWriteFile(t, filepath.Join(repo, "foo/inside.txt"), "nested\n", 0o644)
			mustWriteFile(t, filepath.Join(repo, "docs/v2/guide.md"), "v2 docs\n", 0o644)
			if err := os.Symlink("v2", filepath.Join(repo, "docs/latest")); err != nil {
				t.Fatalf("symlink: %v", err)
			}

			gitCmd(t, repo, "add", "-A")
			gitCmd(t, repo, "commit", "-m", "initial")

			// Create dirty state: unstaged edit, untracked non-ignored file, deleted tracked file, ignored dir.
			mustWriteFile(t, filepath.Join(repo, "README.md"), "edited unstaged\n", 0o644)
			mustWriteFile(t, filepath.Join(repo, "untracked.txt"), "brand new\n", 0o644)
			if err := os.Remove(filepath.Join(repo, "deleted.txt")); err != nil {
				t.Fatalf("remove deleted.txt: %v", err)
			}
			mustWriteFile(t, filepath.Join(repo, "node_modules/pkg/index.js"), "ignored\n", 0o644)
			mustWriteFile(t, filepath.Join(repo, "scratch.tmp"), "ignored\n", 0o644)

			indexBefore, err := os.ReadFile(filepath.Join(repo, ".git/index"))
			if err != nil {
				t.Fatalf("read .git/index before: %v", err)
			}
			expectedTree := computeExpectedGitTreeSHA(t, repo)

			snapper := NewGitSnapshotter()
			stream1, err := snapper.Capture(context.Background(), repo, SnapshotOptions{})
			if err != nil {
				t.Fatalf("Capture 1 failed: %v", err)
			}
			hdrs, contents, tarHash1 := drainTarEntries(t, stream1.TarStream)
			_ = stream1.TarStream.Close()
			digest1, err := stream1.Result()
			if err != nil {
				t.Fatalf("Result 1 failed: %v", err)
			}

			// Verify second capture produces byte-for-byte identical tar and tree SHA.
			stream2, err := snapper.Capture(context.Background(), repo, SnapshotOptions{})
			if err != nil {
				t.Fatalf("Capture 2 failed: %v", err)
			}
			_, _, tarHash2 := drainTarEntries(t, stream2.TarStream)
			_ = stream2.TarStream.Close()
			digest2, err := stream2.Result()
			if err != nil {
				t.Fatalf("Result 2 failed: %v", err)
			}

			if tarHash1 != tarHash2 {
				t.Fatalf("expected deterministic tar stream hash, got %s vs %s", tarHash1, tarHash2)
			}
			if digest1.HashAlgorithm != tc.wantAlg {
				t.Fatalf("expected algorithm %s, got %s", tc.wantAlg, digest1.HashAlgorithm)
			}
			if digest1.TreeSHA != expectedTree || digest2.TreeSHA != expectedTree {
				t.Fatalf("tree SHA mismatch: got %s, want %s", digest1.TreeSHA, expectedTree)
			}

			// Verify .git/index is byte-identical.
			indexAfter, err := os.ReadFile(filepath.Join(repo, ".git/index"))
			if err != nil {
				t.Fatalf("read .git/index after: %v", err)
			}
			if !bytes.Equal(indexBefore, indexAfter) {
				t.Fatalf(".git/index was mutated during snapshot capture")
			}

			// Verify ignored and deleted paths are excluded, and edits/untracked/symlink/exec are preserved.
			if _, ok := hdrs["deleted.txt"]; ok {
				t.Fatalf("deleted tracked file should be absent from snapshot")
			}
			if _, ok := hdrs["node_modules/pkg/index.js"]; ok {
				t.Fatalf("ignored file should be absent from snapshot")
			}
			if string(contents["README.md"]) != "edited unstaged\n" {
				t.Fatalf("unexpected README.md content: %q", string(contents["README.md"]))
			}
			if string(contents["untracked.txt"]) != "brand new\n" {
				t.Fatalf("unexpected untracked.txt content: %q", string(contents["untracked.txt"]))
			}
			linkHdr, ok := hdrs["docs/latest"]
			if !ok || linkHdr.Typeflag != tar.TypeSymlink || linkHdr.Linkname != "v2" {
				t.Fatalf("expected preserved relative symlink docs/latest -> v2, got %+v", linkHdr)
			}
			if hdrs["scripts/run.sh"].Mode != 0o755 {
				t.Fatalf("expected executable mode 0755 on scripts/run.sh, got %o", hdrs["scripts/run.sh"].Mode)
			}
			if hdrs["README.md"].ModTime.Unix() != 0 || hdrs["README.md"].Uid != 0 || hdrs["README.md"].Gid != 0 {
				t.Fatalf("expected deterministic tar metadata (epoch/0/0), got %+v", hdrs["README.md"])
			}
		})
	}
}

func TestSnapshotRejectsHostileSymlinks(t *testing.T) {
	t.Run("escaping_relative_symlink", func(t *testing.T) {
		repo := initTestRepo(t, "sha1")
		mustWriteFile(t, filepath.Join(repo, "a.txt"), "ok\n", 0o644)
		if err := os.Symlink("../../etc/passwd", filepath.Join(repo, "escape_link")); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		_, err := NewGitSnapshotter().Capture(context.Background(), repo, SnapshotOptions{})
		ce, ok := clierr.As(err)
		if !ok || ce.Code != clierr.CodeSandboxSymlinkEscape || !strings.Contains(ce.Message, "escape_link") {
			t.Fatalf("expected %s naming escape_link, got %+v", clierr.CodeSandboxSymlinkEscape, err)
		}
	})

	t.Run("absolute_symlink", func(t *testing.T) {
		repo := initTestRepo(t, "sha1")
		if err := os.Symlink("/tmp/abs-secret", filepath.Join(repo, "abs_link")); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		_, err := NewGitSnapshotter().Capture(context.Background(), repo, SnapshotOptions{})
		ce, ok := clierr.As(err)
		if !ok || ce.Code != clierr.CodeSandboxSymlinkAbsolute || !strings.Contains(ce.Message, "abs_link") {
			t.Fatalf("expected %s naming abs_link, got %+v", clierr.CodeSandboxSymlinkAbsolute, err)
		}
	})

	t.Run("chained_symlink_escape", func(t *testing.T) {
		repo := initTestRepo(t, "sha1")
		mustWriteFile(t, filepath.Join(repo, "sub/file.txt"), "ok\n", 0o644)
		if err := os.Symlink("sub", filepath.Join(repo, "hop")); err != nil {
			t.Fatalf("symlink hop: %v", err)
		}
		if err := os.Symlink("hop/../../etc/passwd", filepath.Join(repo, "chain_escape")); err != nil {
			t.Fatalf("symlink chain_escape: %v", err)
		}
		_, err := NewGitSnapshotter().Capture(context.Background(), repo, SnapshotOptions{})
		ce, ok := clierr.As(err)
		if !ok || ce.Code != clierr.CodeSandboxSymlinkEscape {
			t.Fatalf("expected %s for chained symlink escape, got %+v", clierr.CodeSandboxSymlinkEscape, err)
		}
	})
}

func TestSnapshotSubmodulesCleanUninitializedAndDirty(t *testing.T) {
	// Build a standalone submodule upstream repository.
	subUpstream := initTestRepo(t, "sha1")
	mustWriteFile(t, filepath.Join(subUpstream, "proto.txt"), "message Hello {}\n", 0o644)
	gitCmd(t, subUpstream, "add", "-A")
	gitCmd(t, subUpstream, "commit", "-m", "sub initial")

	// Build parent repository and add submodule via file protocol.
	parent := initTestRepo(t, "sha1")
	mustWriteFile(t, filepath.Join(parent, "main.go"), "package main\n", 0o644)
	gitCmd(t, parent, "add", "-A")
	gitCmd(t, parent, "commit", "-m", "parent initial")
	gitCmd(t, parent, "-c", "protocol.file.allow=always", "submodule", "add", subUpstream, "vendor/proto")
	gitCmd(t, parent, "commit", "-m", "add submodule")

	// 1. Clean initialized submodule: matches git write-tree and copies submodule files into tar.
	expectedClean := computeExpectedGitTreeSHA(t, parent)
	stream, err := NewGitSnapshotter().Capture(context.Background(), parent, SnapshotOptions{})
	if err != nil {
		t.Fatalf("Capture clean submodule failed: %v", err)
	}
	_, contents, _ := drainTarEntries(t, stream.TarStream)
	_ = stream.TarStream.Close()
	digest, err := stream.Result()
	if err != nil {
		t.Fatalf("Result clean submodule failed: %v", err)
	}
	if digest.TreeSHA != expectedClean {
		t.Fatalf("clean submodule tree SHA mismatch: got %s, want %s", digest.TreeSHA, expectedClean)
	}
	if string(contents["vendor/proto/proto.txt"]) != "message Hello {}\n" {
		t.Fatalf("expected clean initialized submodule files copied into tar, got %q", string(contents["vendor/proto/proto.txt"]))
	}

	// 2. Dirty submodule: must abort with SEMEL_SANDBOX_SUBMODULE_DIRTY naming vendor/proto.
	mustWriteFile(t, filepath.Join(parent, "vendor/proto/proto.txt"), "dirty edit\n", 0o644)
	_, err = NewGitSnapshotter().Capture(context.Background(), parent, SnapshotOptions{})
	ce, ok := clierr.As(err)
	if !ok || ce.Code != clierr.CodeSandboxSubmoduleDirty || !strings.Contains(ce.Message, "vendor/proto") {
		t.Fatalf("expected %s naming vendor/proto, got %+v", clierr.CodeSandboxSubmoduleDirty, err)
	}

	// 3. Uninitialized submodule: clone parent without --recurse-submodules.
	uninitClone := filepath.Join(t.TempDir(), "clone")
	cmd := exec.Command("git", "clone", parent, uninitClone)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git clone failed: %v\n%s", err, string(out))
	}
	expectedUninit := computeExpectedGitTreeSHA(t, uninitClone)
	streamU, err := NewGitSnapshotter().Capture(context.Background(), uninitClone, SnapshotOptions{})
	if err != nil {
		t.Fatalf("Capture uninitialized submodule failed: %v", err)
	}
	hdrsU, contentsU, _ := drainTarEntries(t, streamU.TarStream)
	_ = streamU.TarStream.Close()
	digestU, err := streamU.Result()
	if err != nil {
		t.Fatalf("Result uninitialized submodule failed: %v", err)
	}
	if digestU.TreeSHA != expectedUninit {
		t.Fatalf("uninitialized submodule tree SHA mismatch: got %s, want %s", digestU.TreeSHA, expectedUninit)
	}
	if _, ok := hdrsU["vendor/proto/"]; !ok {
		t.Fatalf("expected empty directory entry vendor/proto/ for uninitialized submodule")
	}
	if _, ok := contentsU["vendor/proto/proto.txt"]; ok {
		t.Fatalf("uninitialized submodule should not contain files")
	}
}

func TestSnapshotSizeCeilingEnforced(t *testing.T) {
	repo := initTestRepo(t, "sha1")
	mustWriteFile(t, filepath.Join(repo, "big.bin"), strings.Repeat("x", 2048), 0o644)
	gitCmd(t, repo, "add", "-A")
	gitCmd(t, repo, "commit", "-m", "add big")

	stream, err := NewGitSnapshotter().Capture(context.Background(), repo, SnapshotOptions{MaxBytes: 1024})
	if err != nil {
		// If rejected eagerly, verify error code.
		ce, ok := clierr.As(err)
		if !ok || ce.Code != clierr.CodeSandboxSnapshotTooLarge {
			t.Fatalf("expected %s, got %+v", clierr.CodeSandboxSnapshotTooLarge, err)
		}
		return
	}
	_, _ = io.Copy(io.Discard, stream.TarStream)
	_ = stream.TarStream.Close()
	_, err = stream.Result()
	ce, ok := clierr.As(err)
	if !ok || ce.Code != clierr.CodeSandboxSnapshotTooLarge {
		t.Fatalf("expected %s from Result(), got %+v", clierr.CodeSandboxSnapshotTooLarge, err)
	}
}

func TestSnapshotTOCTOUIsolationAfterCapture(t *testing.T) {
	repo := initTestRepo(t, "sha1")
	samplePath := filepath.Join(repo, "sample.txt")
	mustWriteFile(t, samplePath, "before-edit\n", 0o644)
	gitCmd(t, repo, "add", "-A")
	gitCmd(t, repo, "commit", "-m", "seed")

	expectedBefore := computeExpectedGitTreeSHA(t, repo)

	stream, err := NewGitSnapshotter().Capture(context.Background(), repo, SnapshotOptions{})
	if err != nil {
		t.Fatalf("Capture failed: %v", err)
	}
	_, contents, _ := drainTarEntries(t, stream.TarStream)
	_ = stream.TarStream.Close()
	digest, err := stream.Result()
	if err != nil {
		t.Fatalf("Result failed: %v", err)
	}

	// Mutate host file after snapshot capture.
	mustWriteFile(t, samplePath, "mutated-during-run\n", 0o644)

	if string(contents["sample.txt"]) != "before-edit\n" {
		t.Fatalf("expected pre-edit bytes in snapshot, got %q", string(contents["sample.txt"]))
	}
	if digest.TreeSHA != expectedBefore {
		t.Fatalf("expected pre-edit tree SHA %s, got %s", expectedBefore, digest.TreeSHA)
	}
}

func TestSnapshotLargeFileOver4MiBMatchesGitWriteTree(t *testing.T) {
	repo := initTestRepo(t, "sha1")
	// 5 MiB + 17 bytes exercises the >4 MiB streaming path.
	payload := bytes.Repeat([]byte("semel-stream-block-0123456789abcdef\n"), (5*1024*1024)/36+1)
	largePath := filepath.Join(repo, "large.bin")
	if err := os.WriteFile(largePath, payload, 0o644); err != nil {
		t.Fatalf("write large file: %v", err)
	}
	gitCmd(t, repo, "add", "-A")
	gitCmd(t, repo, "commit", "-m", "large")

	expected := computeExpectedGitTreeSHA(t, repo)

	stream, err := NewGitSnapshotter().Capture(context.Background(), repo, SnapshotOptions{})
	if err != nil {
		t.Fatalf("Capture large file failed: %v", err)
	}
	_, contents, _ := drainTarEntries(t, stream.TarStream)
	_ = stream.TarStream.Close()
	digest, err := stream.Result()
	if err != nil {
		t.Fatalf("Result large file failed: %v", err)
	}
	if digest.TreeSHA != expected {
		t.Fatalf("large file tree SHA mismatch: got %s, want %s", digest.TreeSHA, expected)
	}
	if !bytes.Equal(contents["large.bin"], payload) {
		t.Fatalf("large file tar contents length mismatch: got %d, want %d", len(contents["large.bin"]), len(payload))
	}
}

func TestSnapshotCaptureFromSubdirectoryResolvesRepoTopLevel(t *testing.T) {
	repo := initTestRepo(t, "sha1")
	mustWriteFile(t, filepath.Join(repo, "root.txt"), "root\n", 0o644)
	mustWriteFile(t, filepath.Join(repo, "sub/nested/deep.txt"), "deep\n", 0o644)
	gitCmd(t, repo, "add", "-A")
	gitCmd(t, repo, "commit", "-m", "init")

	expected := computeExpectedGitTreeSHA(t, repo)

	subDir := filepath.Join(repo, "sub/nested")
	stream, err := NewGitSnapshotter().Capture(context.Background(), subDir, SnapshotOptions{})
	if err != nil {
		t.Fatalf("Capture from subdir failed: %v", err)
	}
	_, contents, _ := drainTarEntries(t, stream.TarStream)
	_ = stream.TarStream.Close()
	digest, err := stream.Result()
	if err != nil {
		t.Fatalf("Result from subdir failed: %v", err)
	}
	if digest.TreeSHA != expected {
		t.Fatalf("subdir capture tree SHA mismatch: got %s, want %s", digest.TreeSHA, expected)
	}
	if string(contents["root.txt"]) != "root\n" || string(contents["sub/nested/deep.txt"]) != "deep\n" {
		t.Fatalf("expected full repo contents from subdir capture, got keys=%d", len(contents))
	}
}

func TestSnapshotSpacedSubmodulePathAndUntrackedDirtyCheck(t *testing.T) {
	subUpstream := initTestRepo(t, "sha1")
	mustWriteFile(t, filepath.Join(subUpstream, "spec.txt"), "v1\n", 0o644)
	gitCmd(t, subUpstream, "add", "-A")
	gitCmd(t, subUpstream, "commit", "-m", "sub init")

	parent := initTestRepo(t, "sha1")
	mustWriteFile(t, filepath.Join(parent, "app.txt"), "ok\n", 0o644)
	gitCmd(t, parent, "add", "-A")
	gitCmd(t, parent, "commit", "-m", "parent init")
	gitCmd(t, parent, "-c", "protocol.file.allow=always", "submodule", "add", subUpstream, "vendor/my proto")
	gitCmd(t, parent, "commit", "-m", "add spaced submodule")

	expected := computeExpectedGitTreeSHA(t, parent)
	stream, err := NewGitSnapshotter().Capture(context.Background(), parent, SnapshotOptions{})
	if err != nil {
		t.Fatalf("Capture spaced submodule failed: %v", err)
	}
	_, contents, _ := drainTarEntries(t, stream.TarStream)
	_ = stream.TarStream.Close()
	digest, err := stream.Result()
	if err != nil {
		t.Fatalf("Result spaced submodule failed: %v", err)
	}
	if digest.TreeSHA != expected {
		t.Fatalf("spaced submodule tree SHA mismatch: got %s, want %s", digest.TreeSHA, expected)
	}
	if string(contents["vendor/my proto/spec.txt"]) != "v1\n" {
		t.Fatalf("expected spaced submodule file in tar, got %q", string(contents["vendor/my proto/spec.txt"]))
	}

	// Untracked file inside a new directory in submodule must be flagged dirty (--untracked-files=all).
	mustWriteFile(t, filepath.Join(parent, "vendor/my proto/extra/new.txt"), "untracked\n", 0o644)
	_, err = NewGitSnapshotter().Capture(context.Background(), parent, SnapshotOptions{})
	ce, ok := clierr.As(err)
	if !ok || ce.Code != clierr.CodeSandboxSubmoduleDirty || !strings.Contains(ce.Message, "vendor/my proto") {
		t.Fatalf("expected %s naming vendor/my proto, got %+v", clierr.CodeSandboxSubmoduleDirty, err)
	}
}

func TestSnapshotTrackedDirectoryReplacedByRegularFileENOTDIR(t *testing.T) {
	repo := initTestRepo(t, "sha1")
	mustWriteFile(t, filepath.Join(repo, "pkg/child.txt"), "old\n", 0o644)
	gitCmd(t, repo, "add", "-A")
	gitCmd(t, repo, "commit", "-m", "init")

	// Replace tracked directory `pkg/` with a regular file `pkg` without staging.
	if err := os.RemoveAll(filepath.Join(repo, "pkg")); err != nil {
		t.Fatalf("remove dir: %v", err)
	}
	mustWriteFile(t, filepath.Join(repo, "pkg"), "now a regular file\n", 0o644)

	expected := computeExpectedGitTreeSHA(t, repo)
	stream, err := NewGitSnapshotter().Capture(context.Background(), repo, SnapshotOptions{})
	if err != nil {
		t.Fatalf("Capture after dir->file replacement failed: %v", err)
	}
	hdrs, contents, _ := drainTarEntries(t, stream.TarStream)
	_ = stream.TarStream.Close()
	digest, err := stream.Result()
	if err != nil {
		t.Fatalf("Result after dir->file replacement failed: %v", err)
	}
	if digest.TreeSHA != expected {
		t.Fatalf("dir->file tree SHA mismatch: got %s, want %s", digest.TreeSHA, expected)
	}
	if _, ok := hdrs["pkg/child.txt"]; ok {
		t.Fatalf("deleted child under replaced dir should be absent")
	}
	if string(contents["pkg"]) != "now a regular file\n" {
		t.Fatalf("expected replacement regular file pkg in tar, got %q", string(contents["pkg"]))
	}
}

func TestSnapshotExcludesUntrackedDefaultProofsWithoutMutatingTreeSHA(t *testing.T) {
	repo := initTestRepo(t, "sha1")
	mustWriteFile(t, filepath.Join(repo, "app.go"), "package app\n", 0o644)
	gitCmd(t, repo, "add", "-A")
	gitCmd(t, repo, "commit", "-m", "init")

	capture := func() (SnapshotDigest, map[string][]byte) {
		stream, err := NewGitSnapshotter().Capture(context.Background(), repo, SnapshotOptions{})
		if err != nil {
			t.Fatalf("Capture failed: %v", err)
		}
		_, contents, _ := drainTarEntries(t, stream.TarStream)
		_ = stream.TarStream.Close()
		digest, err := stream.Result()
		if err != nil {
			t.Fatalf("Result failed: %v", err)
		}
		return digest, contents
	}

	d1, _ := capture()

	// Write a default local proof bundle under .semel/proofs/ with NO .gitignore entry.
	proofFile := filepath.Join(repo, ".semel", "proofs", d1.TreeSHA+".dsse.json")
	mustWriteFile(t, proofFile, `{"payloadType":"application/vnd.in-toto+json"}`, 0o644)

	d2, contents2 := capture()
	if d2.TreeSHA != d1.TreeSHA {
		t.Fatalf("untracked .semel/proofs file mutated snapshot tree SHA: %s != %s", d2.TreeSHA, d1.TreeSHA)
	}
	if _, leaked := contents2[".semel/proofs/"+d1.TreeSHA+".dsse.json"]; leaked {
		t.Fatalf("untracked .semel/proofs bundle leaked into snapshot tar")
	}

	// If a file under .semel/proofs/ IS explicitly tracked in Git, it must remain included.
	trackedProof := filepath.Join(repo, ".semel", "proofs", "committed.txt")
	mustWriteFile(t, trackedProof, "tracked\n", 0o644)
	gitCmd(t, repo, "add", ".semel/proofs/committed.txt")
	d3, contents3 := capture()
	if d3.TreeSHA == d1.TreeSHA {
		t.Fatalf("expected explicitly tracked .semel/proofs/committed.txt to update tree SHA")
	}
	if string(contents3[".semel/proofs/committed.txt"]) != "tracked\n" {
		t.Fatalf("expected tracked .semel/proofs/committed.txt in snapshot tar")
	}
}

func mustWriteFile(t *testing.T, p, content string, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
	}
	if err := os.WriteFile(p, []byte(content), perm); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
}
