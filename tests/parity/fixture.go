package parity

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/luke-moss-dev/semel/pkg/sandbox"
)

const (
	fixedCommitDate = "2026-12-16T00:00:00Z"
	fixedAuthorName = "Semel Parity"
	fixedAuthorMail = "parity@semel.dev"
)

// SnapshotParityReport summarizes deterministic Workspace Snapshot capture metrics
// for cross-platform APFS-vs-ext4 comparison.
type SnapshotParityReport struct {
	OS                  string `json:"os"`
	Arch                string `json:"arch"`
	TreeSHA             string `json:"tree_sha"`
	ReferenceGitTreeSHA string `json:"reference_git_tree_sha"`
	HashAlgorithm       string `json:"hash_algorithm"`
	TarSHA256           string `json:"tar_sha256"`
	TotalBytes          int64  `json:"total_bytes"`
	FileCount           int    `json:"file_count"`
}

// BuildFixtureRepo creates a deterministic Git repository under baseDir exercising
// tracked edits, non-ignored untracked files, .gitignore exclusions, unstaged deletions,
// relative in-repo symlinks, clean initialized and uninitialized Git submodules, mixed-case
// filenames, and 0755/0644 file modes so macOS APFS and Linux ext4 yield identical hashes.
func BuildFixtureRepo(baseDir string) (string, error) {
	subInitDir := filepath.Join(baseDir, "submod-proto")
	subUninitDir := filepath.Join(baseDir, "submod-uninit")
	repoDir := filepath.Join(baseDir, "repo")

	if err := initSubmoduleSource(subInitDir, map[string]fileSpec{
		"proto/schema.proto": {content: "syntax = \"proto3\";\nmessage Proof { string tree_sha = 1; }\n", mode: 0o644},
		"bin/check.sh":       {content: "#!/bin/sh\nexit 0\n", mode: 0o755},
	}, "init proto submodule"); err != nil {
		return "", fmt.Errorf("create initialized submodule source: %w", err)
	}

	if err := initSubmoduleSource(subUninitDir, map[string]fileSpec{
		"README.txt": {content: "uninitialized submodule source\n", mode: 0o644},
	}, "init uninitialized submodule"); err != nil {
		return "", fmt.Errorf("create uninitialized submodule source: %w", err)
	}

	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		return "", fmt.Errorf("mkdir repo: %w", err)
	}
	if err := runDetGit(repoDir, "init", "-q", "-b", "main"); err != nil {
		return "", err
	}
	if err := configureDetGit(repoDir); err != nil {
		return "", err
	}

	// Write initial tracked files (mixed case, 0644 and 0755 modes, .gitignore, file to delete later).
	initialFiles := map[string]fileSpec{
		".gitignore":               {content: "node_modules/\n*.tmp\nbuild/\n", mode: 0o644},
		"README.md":                {content: "# Semel Parity Fixture\nversion=1\n", mode: 0o644},
		"obsolete.txt":             {content: "this file will be deleted in working tree\n", mode: 0o644},
		"pkg/Core/MixedCase.go":    {content: "package core\n\nconst Name = \"Semel\"\n", mode: 0o644},
		"scripts/run-tests.sh":     {content: "#!/bin/sh\necho ok\n", mode: 0o755},
		"docs/v2/guide.md":         {content: "Guide v2 content\n", mode: 0o644},
		"deep/a/b/c/data.json":     {content: "{\"ok\":true}\n", mode: 0o644},
	}
	if err := writeFiles(repoDir, initialFiles); err != nil {
		return "", err
	}

	// Create relative in-repo symlink docs/latest -> v2.
	if err := os.Symlink("v2", filepath.Join(repoDir, "docs", "latest")); err != nil {
		return "", fmt.Errorf("create relative symlink: %w", err)
	}

	if err := runDetGit(repoDir, "add", "-A"); err != nil {
		return "", err
	}
	if err := runDetGit(repoDir, "commit", "-q", "-m", "initial parity fixture"); err != nil {
		return "", err
	}

	// Add clean submodules using deterministic relative URLs so .gitmodules is byte-identical across OSes.
	if err := runDetGit(repoDir, "-c", "protocol.file.allow=always", "submodule", "add", "-q", "../submod-proto", "vendor/proto"); err != nil {
		return "", err
	}
	if err := runDetGit(repoDir, "-c", "protocol.file.allow=always", "submodule", "add", "-q", "../submod-uninit", "vendor/uninit"); err != nil {
		return "", err
	}
	if err := runDetGit(repoDir, "commit", "-q", "-m", "add parity submodules"); err != nil {
		return "", err
	}

	// Deinitialize vendor/uninit so we exercise both clean initialized and clean uninitialized submodules.
	if err := runDetGit(repoDir, "submodule", "deinit", "-f", "-q", "vendor/uninit"); err != nil {
		return "", err
	}

	// Apply unstaged working-tree edits, untracked non-ignored files, unstaged deletion, and ignored files.
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("# Semel Parity Fixture\nversion=2 (unstaged edit)\n"), 0o644); err != nil {
		return "", err
	}
	if err := writeFiles(repoDir, map[string]fileSpec{
		"untracked/NewHelper.txt":  {content: "brand new untracked file\n", mode: 0o644},
		"untracked/tool.sh":        {content: "#!/bin/sh\necho tool\n", mode: 0o755},
		"node_modules/pkg/idx.js":  {content: "module.exports = 1;\n", mode: 0o644},
		"scratch.tmp":              {content: "ignored temp file\n", mode: 0o644},
		"build/artifact.bin":       {content: "ignored build output\n", mode: 0o644},
	}); err != nil {
		return "", err
	}
	if err := os.Remove(filepath.Join(repoDir, "obsolete.txt")); err != nil {
		return "", err
	}

	return repoDir, nil
}

// MeasureParity captures the Workspace Snapshot of repoDir, validates tar determinism,
// computes the independent Git reference tree SHA (via a temporary GIT_INDEX_FILE),
// and returns the parity report.
func MeasureParity(ctx context.Context, repoDir string) (*SnapshotParityReport, error) {
	snap, err := sandbox.NewGitSnapshotter().Capture(ctx, repoDir, sandbox.SnapshotOptions{})
	if err != nil {
		return nil, fmt.Errorf("snapshot capture: %w", err)
	}

	var tarBuf bytes.Buffer
	tarHasher := sha256.New()
	if _, err := io.Copy(io.MultiWriter(&tarBuf, tarHasher), snap.TarStream); err != nil {
		_ = snap.TarStream.Close()
		return nil, fmt.Errorf("drain tar stream: %w", err)
	}
	_ = snap.TarStream.Close()

	digest, err := snap.Result()
	if err != nil {
		return nil, fmt.Errorf("snapshot result: %w", err)
	}

	// Validate tar archive entries: deterministic headers, symlink preserved, ignored files absent.
	if err := validateTarContents(tarBuf.Bytes()); err != nil {
		return nil, err
	}

	refTreeSHA, err := ComputeReferenceGitTreeSHA(ctx, repoDir)
	if err != nil {
		return nil, err
	}

	return &SnapshotParityReport{
		OS:                  runtime.GOOS,
		Arch:                runtime.GOARCH,
		TreeSHA:             digest.TreeSHA,
		ReferenceGitTreeSHA: refTreeSHA,
		HashAlgorithm:       digest.HashAlgorithm,
		TarSHA256:           hex.EncodeToString(tarHasher.Sum(nil)),
		TotalBytes:          digest.TotalBytes,
		FileCount:           digest.FileCount,
	}, nil
}

// ComputeReferenceGitTreeSHA computes the exact Git tree SHA over tracked + non-ignored
// working-tree files using an isolated temporary GIT_INDEX_FILE without mutating .git/index.
func ComputeReferenceGitTreeSHA(ctx context.Context, repoDir string) (string, error) {
	tmpDir, err := os.MkdirTemp("", "semel-parity-idx-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	tmpIdx := filepath.Join(tmpDir, "index")
	origIdx := filepath.Join(repoDir, ".git", "index")
	if rawIdx, err := os.ReadFile(origIdx); err == nil {
		if err := os.WriteFile(tmpIdx, rawIdx, 0o600); err != nil {
			return "", err
		}
	}

	env := append(cleanGitEnv(), "GIT_INDEX_FILE="+tmpIdx)

	addCmd := exec.CommandContext(ctx, "git", "-C", repoDir, "add", "-A")
	addCmd.Env = env
	if out, err := addCmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("reference git add -A: %w\n%s", err, string(out))
	}

	treeCmd := exec.CommandContext(ctx, "git", "-C", repoDir, "write-tree")
	treeCmd.Env = env
	out, err := treeCmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("reference git write-tree: %w\n%s", err, string(out))
	}
	return strings.TrimSpace(string(out)), nil
}

type fileSpec struct {
	content string
	mode    os.FileMode
}

func initSubmoduleSource(dir string, files map[string]fileSpec, commitMsg string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := runDetGit(dir, "init", "-q", "-b", "main"); err != nil {
		return err
	}
	if err := configureDetGit(dir); err != nil {
		return err
	}
	if err := writeFiles(dir, files); err != nil {
		return err
	}
	if err := runDetGit(dir, "add", "-A"); err != nil {
		return err
	}
	return runDetGit(dir, "commit", "-q", "-m", commitMsg)
}

func configureDetGit(dir string) error {
	for _, cfg := range [][2]string{
		{"user.name", fixedAuthorName},
		{"user.email", fixedAuthorMail},
		{"core.autocrlf", "false"},
		{"core.filemode", "true"},
		{"commit.gpgsign", "false"},
	} {
		if err := runDetGit(dir, "config", cfg[0], cfg[1]); err != nil {
			return err
		}
	}
	return nil
}

func cleanGitEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GIT_") {
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
	)
}

func runDetGit(dir string, args ...string) error {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(cleanGitEnv(),
		"GIT_AUTHOR_NAME="+fixedAuthorName,
		"GIT_AUTHOR_EMAIL="+fixedAuthorMail,
		"GIT_AUTHOR_DATE="+fixedCommitDate,
		"GIT_COMMITTER_NAME="+fixedAuthorName,
		"GIT_COMMITTER_EMAIL="+fixedAuthorMail,
		"GIT_COMMITTER_DATE="+fixedCommitDate,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git %v in %s: %w\n%s", args, dir, err, string(out))
	}
	return nil
}

func writeFiles(root string, files map[string]fileSpec) error {
	for rel, spec := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(full, []byte(spec.content), spec.mode); err != nil {
			return err
		}
		if err := os.Chmod(full, spec.mode); err != nil {
			return err
		}
	}
	return nil
}

func validateTarContents(tarBytes []byte) error {
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	seen := make(map[string]*tar.Header)
	prevName := ""
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w", err)
		}
		if hdr.Uid != 0 || hdr.Gid != 0 || hdr.ModTime.Unix() != 0 {
			return fmt.Errorf("non-deterministic tar header for %q (uid=%d gid=%d mtime=%d)", hdr.Name, hdr.Uid, hdr.Gid, hdr.ModTime.Unix())
		}
		if prevName != "" && hdr.Name < prevName {
			return fmt.Errorf("tar entries out of lexicographical order: %q before %q", prevName, hdr.Name)
		}
		prevName = hdr.Name
		cp := *hdr
		seen[hdr.Name] = &cp
	}

	// Confirm expected entries exist with right types/modes.
	if h, ok := seen["docs/latest"]; !ok || h.Typeflag != tar.TypeSymlink || h.Linkname != "v2" {
		return fmt.Errorf("expected preserved relative symlink docs/latest -> v2, got %+v", h)
	}
	if h, ok := seen["scripts/run-tests.sh"]; !ok || h.Mode != 0o755 {
		return fmt.Errorf("expected executable mode 0755 on scripts/run-tests.sh, got %+v", h)
	}
	if h, ok := seen["pkg/Core/MixedCase.go"]; !ok || h.Mode != 0o644 {
		return fmt.Errorf("expected regular mode 0644 on pkg/Core/MixedCase.go, got %+v", h)
	}
	if _, ok := seen["untracked/NewHelper.txt"]; !ok {
		return fmt.Errorf("expected non-ignored untracked file untracked/NewHelper.txt in snapshot")
	}
	if _, ok := seen["vendor/proto/proto/schema.proto"]; !ok {
		return fmt.Errorf("expected clean initialized submodule file vendor/proto/proto/schema.proto in snapshot")
	}
	if h, ok := seen["vendor/uninit/"]; !ok || h.Typeflag != tar.TypeDir {
		return fmt.Errorf("expected empty directory vendor/uninit/ for uninitialized submodule")
	}

	// Confirm deleted and ignored files are absent.
	for _, absent := range []string{"obsolete.txt", "node_modules/pkg/idx.js", "scratch.tmp", "build/artifact.bin"} {
		if _, exists := seen[absent]; exists {
			return fmt.Errorf("deleted or ignored file %q must not appear in snapshot tar", absent)
		}
	}
	return nil
}
