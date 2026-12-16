package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/luke-moss-dev/semel/internal/clierr"
)

const inMemoryReadThreshold = 4 * 1024 * 1024 // 4 MiB

// GitSnapshotter implements Snapshotter using read-only git file discovery,
// single-pass POSIX tar streaming, and Git-compatible SHA-1/SHA-256 tree hashing.
type GitSnapshotter struct {
	GitBinary string
}

// NewGitSnapshotter returns a Snapshotter backed by the system git binary.
func NewGitSnapshotter() *GitSnapshotter {
	return &GitSnapshotter{GitBinary: "git"}
}

type entryKind int

const (
	kindDir entryKind = iota
	kindFile
	kindSymlink
)

type snapshotEntry struct {
	kind         entryKind
	tarPath      string // slash-separated relative path; directories end with "/"
	relPath      string // slash-separated relative path without trailing "/"
	hostPath     string // absolute host filesystem path
	inParentTree bool   // true for parent repo entries; false for copied submodule working files
}

type submoduleInfo struct {
	relPath     string // slash-separated path relative to repoRoot
	commitSHA   string // checked-out HEAD (initialized) or index gitlink SHA (uninitialized)
	initialized bool
	topLevel    bool // true if not nested under another submodule of repoRoot
}

// Capture discovers tracked and non-ignored workspace files without mutating .git/index,
// validates symlinks and submodules upfront, and streams a deterministic uncompressed POSIX tar
// while computing the exact Git-compatible tree SHA in one pass.
func (s *GitSnapshotter) Capture(ctx context.Context, repoRoot string, opts SnapshotOptions) (*SnapshotStream, error) {
	start := time.Now()
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultSnapshotMaxBytes
	}

	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			fmt.Sprintf("unable to resolve repository root %q", repoRoot),
			"Run semel from a valid local Git repository.",
		).WithCause(err)
	}
	resolvedRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			fmt.Sprintf("repository root %q does not exist or is unreadable", repoRoot),
			"Verify the working directory path exists and is readable.",
		).WithCause(err)
	}

	inWorkTree, err := s.runGit(ctx, resolvedRoot, "rev-parse", "--is-inside-work-tree")
	if err != nil || strings.TrimSpace(string(inWorkTree)) != "true" {
		return nil, clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			fmt.Sprintf("%q is not inside a Git working tree", repoRoot),
			"Run semel inside a Git repository.",
		).WithCause(err)
	}

	topOut, err := s.runGit(ctx, resolvedRoot, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			fmt.Sprintf("unable to resolve Git repository top-level for %q", repoRoot),
			"Run semel inside a valid Git repository.",
		).WithCause(err)
	}
	topLevel := strings.TrimSpace(string(topOut))
	if evalTop, evalErr := filepath.EvalSymlinks(topLevel); evalErr == nil {
		resolvedRoot = evalTop
	} else {
		resolvedRoot = filepath.Clean(topLevel)
	}

	hashAlg, err := s.detectHashAlgorithm(ctx, resolvedRoot)
	if err != nil {
		return nil, err
	}

	submodules, err := s.discoverSubmodules(ctx, resolvedRoot, hashAlg)
	if err != nil {
		return nil, err
	}

	topSubmodSet := make(map[string]submoduleInfo)
	for _, sm := range submodules {
		if sm.topLevel {
			topSubmodSet[sm.relPath] = sm
		}
	}

	entries, err := s.collectParentEntries(ctx, resolvedRoot, topSubmodSet)
	if err != nil {
		return nil, err
	}

	// Collect files for clean initialized submodules and empty directories for uninitialized submodules.
	submodEntries, err := s.collectSubmoduleEntries(ctx, resolvedRoot, submodules)
	if err != nil {
		return nil, err
	}
	entries = append(entries, submodEntries...)

	// Synthesize deterministic parent directory entries and sort all entries in UTF-8 byte order.
	entries = addParentDirsAndSort(entries)

	pr, pw := io.Pipe()
	stream, finish := NewSnapshotStream(pr)

	go func() {
		digest, streamErr := s.streamAndHash(ctx, resolvedRoot, hashAlg, maxBytes, entries, submodules, pw, start)
		if streamErr != nil {
			finish(SnapshotDigest{}, streamErr)
			_ = pw.CloseWithError(streamErr)
			return
		}
		finish(digest, nil)
		_ = pw.Close()
	}()

	return stream, nil
}

func (s *GitSnapshotter) gitBin() string {
	if s != nil && s.GitBinary != "" {
		return s.GitBinary
	}
	return "git"
}

func (s *GitSnapshotter) runGit(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, s.gitBin(), append([]string{"-C", dir}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %s", err, msg)
	}
	return stdout.Bytes(), nil
}

func (s *GitSnapshotter) detectHashAlgorithm(ctx context.Context, repoRoot string) (string, error) {
	out, err := s.runGit(ctx, repoRoot, "rev-parse", "--show-object-format")
	if err != nil {
		return "", clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			"unable to detect Git repository object hash format",
			"Ensure git is installed and the repository is valid.",
		).WithCause(err)
	}
	switch strings.TrimSpace(string(out)) {
	case "sha256":
		return HashAlgorithmGitSHA256, nil
	default:
		return HashAlgorithmGitSHA1, nil
	}
}

func expectedDigestBytes(hashAlg string) int {
	if hashAlg == HashAlgorithmGitSHA256 {
		return sha256.Size
	}
	return sha1.Size
}

func parseSubmoduleStatusLine(rawLine string) (prefix byte, sha string, relPath string, ok bool) {
	if len(rawLine) < 2 {
		return 0, "", "", false
	}
	prefix = rawLine[0]
	rest := rawLine[1:]
	shaPart, afterSHA, found := strings.Cut(rest, " ")
	if !found || shaPart == "" || afterSHA == "" {
		return 0, "", "", false
	}
	pathPart := afterSHA
	// Initialized submodules append " (<describe>)" after the path.
	if prefix != '-' && strings.HasSuffix(pathPart, ")") {
		if idx := strings.LastIndex(pathPart, " ("); idx > 0 {
			pathPart = pathPart[:idx]
		}
	}
	rel := path.Clean(filepath.ToSlash(pathPart))
	if rel == "." || rel == "" {
		return 0, "", "", false
	}
	return prefix, shaPart, rel, true
}

func (s *GitSnapshotter) discoverSubmodules(ctx context.Context, repoRoot, hashAlg string) ([]submoduleInfo, error) {
	byPath := make(map[string]submoduleInfo)

	// Read .gitmodules-registered submodules recursively.
	subOut, err := s.runGit(ctx, repoRoot, "submodule", "status", "--recursive")
	if err != nil {
		return nil, clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			"unable to inspect git submodules",
			"Ensure git submodule metadata is valid and readable.",
		).WithCause(err)
	}
	for _, rawLine := range strings.Split(string(subOut), "\n") {
		prefix, sha, relPath, ok := parseSubmoduleStatusLine(rawLine)
		if !ok {
			continue
		}
		if prefix == 'U' {
			return nil, clierr.New(
				clierr.CodeSandboxSubmoduleDirty,
				fmt.Sprintf("git submodule %q has unresolved merge conflicts", relPath),
				fmt.Sprintf("Resolve conflicts and commit changes in submodule %q before running semel.", relPath),
			)
		}
		byPath[relPath] = submoduleInfo{
			relPath:     relPath,
			commitSHA:   sha,
			initialized: prefix != '-',
		}
	}

	// Also inspect git index stage entries for 160000 gitlinks (covers gitlinks without .gitmodules
	// and gives exact NUL-delimited paths even when submodule paths contain parentheses or spaces).
	stageOut, err := s.runGit(ctx, repoRoot, "ls-files", "--stage", "-z")
	if err != nil {
		return nil, clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			"unable to read git index stage entries",
			"Ensure the Git repository index is valid and readable.",
		).WithCause(err)
	}
	for _, rec := range bytes.Split(stageOut, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tabIdx := bytes.IndexByte(rec, '\t')
		if tabIdx < 0 {
			continue
		}
		meta := strings.Fields(string(rec[:tabIdx]))
		if len(meta) < 2 || meta[0] != "160000" {
			continue
		}
		relPath := path.Clean(filepath.ToSlash(string(rec[tabIdx+1:])))
		if _, exists := byPath[relPath]; exists {
			continue
		}
		absSub := filepath.Join(repoRoot, filepath.FromSlash(relPath))
		initialized := false
		commitSHA := meta[1]
		if _, statErr := os.Lstat(filepath.Join(absSub, ".git")); statErr == nil {
			initialized = true
			if headOut, headErr := s.runGit(ctx, absSub, "rev-parse", "HEAD"); headErr == nil {
				commitSHA = strings.TrimSpace(string(headOut))
			}
		}
		byPath[relPath] = submoduleInfo{
			relPath:     relPath,
			commitSHA:   commitSHA,
			initialized: initialized,
		}
	}

	if len(byPath) == 0 {
		return nil, nil
	}

	paths := make([]string, 0, len(byPath))
	for p := range byPath {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	wantBytes := expectedDigestBytes(hashAlg)
	result := make([]submoduleInfo, 0, len(paths))
	for _, p := range paths {
		sm := byPath[p]
		absSub := filepath.Join(repoRoot, filepath.FromSlash(sm.relPath))

		// Omit submodules deleted from the working tree to match `git add -A`.
		if _, statErr := os.Lstat(absSub); statErr != nil {
			if os.IsNotExist(statErr) || errors.Is(statErr, syscall.ENOTDIR) {
				continue
			}
			return nil, clierr.New(
				clierr.CodeSandboxSnapshotFailed,
				fmt.Sprintf("unable to inspect git submodule %q", sm.relPath),
				fmt.Sprintf("Verify permissions on submodule %q.", sm.relPath),
			).WithCause(statErr)
		}

		sm.topLevel = true
		for _, other := range paths {
			if other != p && strings.HasPrefix(p, other+"/") {
				sm.topLevel = false
				break
			}
		}

		// Verify every initialized submodule has zero uncommitted modifications (including untracked files).
		if sm.initialized {
			if err := verifyNoSymlinkAncestors(repoRoot, sm.relPath); err != nil {
				return nil, err
			}
			porcelain, err := s.runGit(ctx, absSub, "status", "--porcelain=v1", "-z", "--untracked-files=all")
			if err != nil {
				return nil, clierr.New(
					clierr.CodeSandboxSnapshotFailed,
					fmt.Sprintf("unable to inspect git submodule %q", sm.relPath),
					fmt.Sprintf("Ensure submodule %q is properly initialized and readable.", sm.relPath),
				).WithCause(err)
			}
			if len(porcelain) > 0 {
				return nil, clierr.New(
					clierr.CodeSandboxSubmoduleDirty,
					fmt.Sprintf("git submodule %q contains uncommitted modifications", sm.relPath),
					fmt.Sprintf("Commit, stash, or discard uncommitted changes inside submodule %q and retry.", sm.relPath),
				)
			}
			headOut, err := s.runGit(ctx, absSub, "rev-parse", "HEAD")
			if err != nil {
				return nil, clierr.New(
					clierr.CodeSandboxSnapshotFailed,
					fmt.Sprintf("unable to read HEAD commit for git submodule %q", sm.relPath),
					fmt.Sprintf("Ensure submodule %q has a valid checked-out commit.", sm.relPath),
				).WithCause(err)
			}
			sm.commitSHA = strings.TrimSpace(string(headOut))
		}

		if sm.topLevel {
			rawCommit, decErr := hex.DecodeString(sm.commitSHA)
			if decErr != nil || len(rawCommit) != wantBytes {
				return nil, clierr.New(
					clierr.CodeSandboxSnapshotFailed,
					fmt.Sprintf("invalid commit SHA %q for submodule %q (expected %d hex bytes for %s)", sm.commitSHA, sm.relPath, wantBytes, hashAlg),
					"Verify the git submodule state and retry.",
				).WithCause(decErr)
			}
		}

		result = append(result, sm)
	}
	return result, nil
}

func (s *GitSnapshotter) collectParentEntries(ctx context.Context, repoRoot string, topSubmods map[string]submoduleInfo) ([]snapshotEntry, error) {
	paths, err := s.listGitFiles(ctx, repoRoot)
	if err != nil {
		return nil, err
	}

	var trackedProofFiles map[string]struct{}
	trackedProofLoaded := false

	entries := make([]snapshotEntry, 0, len(paths))
	for _, rel := range paths {
		if _, isSubmod := topSubmods[rel]; isSubmod {
			continue
		}
		if isInsideAnySubmodule(rel, topSubmods) {
			continue
		}
		// Skip untracked proof bundles under .semel/proofs/ so writing default local proofs
		// in repositories without .semel/ in .gitignore never mutates subsequent snapshot hashes,
		// while still preserving explicitly tracked files if ever committed.
		if strings.HasPrefix(rel, ".semel/proofs/") {
			if !trackedProofLoaded {
				trackedProofFiles, err = s.listTrackedPathsUnder(ctx, repoRoot, ".semel/proofs")
				if err != nil {
					return nil, err
				}
				trackedProofLoaded = true
			}
			if _, isTracked := trackedProofFiles[rel]; !isTracked {
				continue
			}
		}
		entry, ok, err := inspectWorkspacePath(repoRoot, repoRoot, rel, rel, true)
		if err != nil {
			return nil, err
		}
		if ok {
			entries = append(entries, entry)
		}
	}
	return entries, nil
}

func (s *GitSnapshotter) listTrackedPathsUnder(ctx context.Context, dir, prefix string) (map[string]struct{}, error) {
	out, err := s.runGit(ctx, dir, "ls-files", "-z", "--cached", "--", prefix)
	if err != nil {
		return nil, clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			fmt.Sprintf("unable to enumerate tracked paths under %s", prefix),
			"Verify git can inspect the repository index.",
		).WithCause(err)
	}
	res := make(map[string]struct{})
	for _, raw := range bytes.Split(out, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		rel := path.Clean(filepath.ToSlash(string(raw)))
		res[rel] = struct{}{}
	}
	return res, nil
}

func (s *GitSnapshotter) collectSubmoduleEntries(ctx context.Context, repoRoot string, submodules []submoduleInfo) ([]snapshotEntry, error) {
	if len(submodules) == 0 {
		return nil, nil
	}

	allSubmodSet := make(map[string]submoduleInfo, len(submodules))
	for _, sm := range submodules {
		allSubmodSet[sm.relPath] = sm
	}

	var entries []snapshotEntry
	for _, sm := range submodules {
		// Always emit the submodule directory itself (critical for empty uninitialized submodules).
		entries = append(entries, snapshotEntry{
			kind:         kindDir,
			tarPath:      sm.relPath + "/",
			relPath:      sm.relPath,
			hostPath:     filepath.Join(repoRoot, filepath.FromSlash(sm.relPath)),
			inParentTree: false,
		})
		if !sm.initialized {
			continue
		}

		absSub := filepath.Join(repoRoot, filepath.FromSlash(sm.relPath))
		subFiles, err := s.listGitFiles(ctx, absSub)
		if err != nil {
			return nil, err
		}
		for _, subRel := range subFiles {
			combinedRel := path.Join(sm.relPath, subRel)
			// Nested submodules (and paths inside them) are handled in their own loop iteration.
			if isOtherSubmoduleOrDescendant(combinedRel, sm.relPath, allSubmodSet) {
				continue
			}
			entry, ok, err := inspectWorkspacePath(repoRoot, absSub, combinedRel, subRel, false)
			if err != nil {
				return nil, err
			}
			if ok {
				entries = append(entries, entry)
			}
		}
	}
	return entries, nil
}

func isOtherSubmoduleOrDescendant(rel, currentSubmod string, allSubmods map[string]submoduleInfo) bool {
	for smPath := range allSubmods {
		if smPath == currentSubmod {
			continue
		}
		if rel == smPath || strings.HasPrefix(rel, smPath+"/") {
			return true
		}
	}
	return false
}

func (s *GitSnapshotter) listGitFiles(ctx context.Context, dir string) ([]string, error) {
	out, err := s.runGit(ctx, dir, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	if err != nil {
		return nil, clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			fmt.Sprintf("unable to enumerate repository files in %s", dir),
			"Verify git can inspect the repository working tree.",
		).WithCause(err)
	}
	seen := make(map[string]struct{})
	var paths []string
	for _, raw := range bytes.Split(out, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		rel := path.Clean(filepath.ToSlash(string(raw)))
		if rel == "." || rel == "" || strings.HasPrefix(rel, "../") || strings.HasPrefix(rel, "/") {
			continue
		}
		if _, dup := seen[rel]; dup {
			continue
		}
		seen[rel] = struct{}{}
		paths = append(paths, rel)
	}
	return paths, nil
}

func isInsideAnySubmodule(rel string, submods map[string]submoduleInfo) bool {
	for smPath := range submods {
		if strings.HasPrefix(rel, smPath+"/") {
			return true
		}
	}
	return false
}

func inspectWorkspacePath(repoRoot, baseRoot, repoRel, localRel string, inParentTree bool) (snapshotEntry, bool, error) {
	if err := verifyNoSymlinkAncestors(repoRoot, repoRel); err != nil {
		return snapshotEntry{}, false, err
	}

	hostPath := filepath.Join(baseRoot, filepath.FromSlash(localRel))
	fi, err := os.Lstat(hostPath)
	if err != nil {
		if os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR) {
			// Tracked file deleted (or parent directory replaced by a regular file); omit to match `git add -A`.
			return snapshotEntry{}, false, nil
		}
		return snapshotEntry{}, false, clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			fmt.Sprintf("unable to stat workspace path %q", repoRel),
			"Verify file permissions inside the repository.",
		).WithCause(err)
	}

	mode := fi.Mode()
	switch {
	case mode&os.ModeSymlink != 0:
		if _, err := validateSymlinkTarget(repoRoot, repoRel, hostPath); err != nil {
			return snapshotEntry{}, false, err
		}
		return snapshotEntry{
			kind:         kindSymlink,
			tarPath:      repoRel,
			relPath:      repoRel,
			hostPath:     hostPath,
			inParentTree: inParentTree,
		}, true, nil
	case mode.IsRegular():
		return snapshotEntry{
			kind:         kindFile,
			tarPath:      repoRel,
			relPath:      repoRel,
			hostPath:     hostPath,
			inParentTree: inParentTree,
		}, true, nil
	case mode.IsDir():
		return snapshotEntry{}, false, nil
	default:
		return snapshotEntry{}, false, clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			fmt.Sprintf("unsupported special file %q (mode %s) in workspace", repoRel, mode.String()),
			"Remove special files (FIFOs, sockets, device nodes) from tracked or non-ignored paths.",
		)
	}
}

// verifyNoSymlinkAncestors ensures no intermediate directory component between repoRoot
// and relPath is a symbolic link.
func verifyNoSymlinkAncestors(repoRoot, relPath string) error {
	parts := strings.Split(relPath, "/")
	if len(parts) <= 1 {
		return nil
	}
	curRel := ""
	for _, part := range parts[:len(parts)-1] {
		if curRel == "" {
			curRel = part
		} else {
			curRel = curRel + "/" + part
		}
		abs := filepath.Join(repoRoot, filepath.FromSlash(curRel))
		fi, err := os.Lstat(abs)
		if err != nil {
			if os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR) {
				return nil
			}
			return clierr.New(
				clierr.CodeSandboxSnapshotFailed,
				fmt.Sprintf("unable to inspect directory %q", curRel),
				"Verify repository directory permissions.",
			).WithCause(err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			// Report exact symlink violation if the ancestor symlink is absolute or escapes.
			if _, symErr := validateSymlinkTarget(repoRoot, curRel, abs); symErr != nil {
				return symErr
			}
			return clierr.New(
				clierr.CodeSandboxSymlinkEscape,
				fmt.Sprintf("path %q traverses symbolic link directory %q", relPath, curRel),
				fmt.Sprintf("Replace symbolic link directory %q with a real directory or commit the link cleanly.", curRel),
			)
		}
	}
	return nil
}

// validateSymlinkTarget enforces that symlinks are relative and stay lexically confined
// within repoRoot across both single links and multi-hop symlink chains.
func validateSymlinkTarget(repoRoot, relPath, hostPath string) (string, error) {
	target, err := os.Readlink(hostPath)
	if err != nil {
		return "", clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			fmt.Sprintf("unable to read symlink %q", relPath),
			"Verify symlink permissions inside the repository.",
		).WithCause(err)
	}

	if filepath.IsAbs(target) || strings.HasPrefix(target, "/") {
		return "", clierr.New(
			clierr.CodeSandboxSymlinkAbsolute,
			fmt.Sprintf("absolute symlink %q -> %q is prohibited", relPath, target),
			fmt.Sprintf("Replace %q with a relative symlink inside the repository root or remove it.", relPath),
		)
	}

	if err := checkContainedChain(repoRoot, relPath, target, 0); err != nil {
		return "", err
	}
	return target, nil
}

func checkContainedChain(repoRoot, origRelPath, target string, depth int) error {
	if depth > 40 {
		return clierr.New(
			clierr.CodeSandboxSymlinkEscape,
			fmt.Sprintf("symlink %q exceeds maximum resolution depth", origRelPath),
			fmt.Sprintf("Break the symlink loop involving %q.", origRelPath),
		)
	}

	// Normalize target path relative to origRelPath's parent directory.
	parentDir := path.Dir(origRelPath)
	var joined string
	if parentDir == "." {
		joined = target
	} else {
		joined = parentDir + "/" + target
	}

	// Walk step-by-step so intermediate symlink hops cannot smuggle an escape.
	segments := strings.Split(filepath.ToSlash(joined), "/")
	stack := make([]string, 0, len(segments))
	for idx, seg := range segments {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(stack) == 0 {
				return clierr.New(
					clierr.CodeSandboxSymlinkEscape,
					fmt.Sprintf("symlink %q resolves outside the repository root", origRelPath),
					fmt.Sprintf("Point %q to a relative path inside the repository root or remove it.", origRelPath),
				)
			}
			stack = stack[:len(stack)-1]
		default:
			stack = append(stack, seg)
			curRel := strings.Join(stack, "/")
			curHost := filepath.Join(repoRoot, filepath.FromSlash(curRel))
			fi, err := os.Lstat(curHost)
			if err != nil {
				if os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR) {
					// Dangling in-repo target; continue lexical checks on remaining segments.
					continue
				}
				return clierr.New(
					clierr.CodeSandboxSnapshotFailed,
					fmt.Sprintf("unable to inspect symlink chain component %q while validating %q", curRel, origRelPath),
					"Verify filesystem permissions inside the repository and retry.",
				).WithCause(err)
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				nextTarget, err := os.Readlink(curHost)
				if err != nil {
					return clierr.New(
						clierr.CodeSandboxSnapshotFailed,
						fmt.Sprintf("unable to read chained symlink %q while validating %q", curRel, origRelPath),
						"Verify symlink permissions inside the repository and retry.",
					).WithCause(err)
				}
				if filepath.IsAbs(nextTarget) || strings.HasPrefix(nextTarget, "/") {
					return clierr.New(
						clierr.CodeSandboxSymlinkAbsolute,
						fmt.Sprintf("symlink %q chains through absolute symlink %q -> %q", origRelPath, curRel, nextTarget),
						fmt.Sprintf("Replace %q with a relative symlink inside the repository root.", curRel),
					)
				}
				remaining := strings.Join(segments[idx+1:], "/")
				chained := nextTarget
				if remaining != "" {
					chained = nextTarget + "/" + remaining
				}
				return checkContainedChain(repoRoot, curRel, chained, depth+1)
			}
		}
	}
	return nil
}

func addParentDirsAndSort(entries []snapshotEntry) []snapshotEntry {
	dirSeen := make(map[string]struct{})
	out := make([]snapshotEntry, 0, len(entries)*2)

	for _, e := range entries {
		if e.kind == kindDir {
			if _, ok := dirSeen[e.tarPath]; ok {
				continue
			}
			dirSeen[e.tarPath] = struct{}{}
		}
		out = append(out, e)

		dir := path.Dir(e.relPath)
		for dir != "." && dir != "/" && dir != "" {
			dirTar := dir + "/"
			if _, ok := dirSeen[dirTar]; !ok {
				dirSeen[dirTar] = struct{}{}
				out = append(out, snapshotEntry{
					kind:    kindDir,
					tarPath: dirTar,
					relPath: dir,
				})
			}
			dir = path.Dir(dir)
		}
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].tarPath < out[j].tarPath
	})
	return out
}

func (s *GitSnapshotter) streamAndHash(
	ctx context.Context,
	repoRoot string,
	hashAlg string,
	maxBytes int64,
	entries []snapshotEntry,
	submodules []submoduleInfo,
	w io.Writer,
	start time.Time,
) (SnapshotDigest, error) {
	tw := tar.NewWriter(w)
	epoch := time.Unix(0, 0).UTC()
	tree := newGitTreeNode()

	var totalBytes int64
	var fileCount int

	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return SnapshotDigest{}, err
		}

		switch entry.kind {
		case kindDir:
			hdr := &tar.Header{
				Typeflag: tar.TypeDir,
				Name:     entry.tarPath,
				Mode:     0o755,
				ModTime:  epoch,
				Uid:      0,
				Gid:      0,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return SnapshotDigest{}, err
			}

		case kindSymlink:
			if err := verifyNoSymlinkAncestors(repoRoot, entry.relPath); err != nil {
				return SnapshotDigest{}, err
			}
			target, err := validateSymlinkTarget(repoRoot, entry.relPath, entry.hostPath)
			if err != nil {
				return SnapshotDigest{}, err
			}
			targetBytes := []byte(target)
			if totalBytes+int64(len(targetBytes)) > maxBytes {
				return SnapshotDigest{}, snapshotTooLargeErr(maxBytes)
			}

			hdr := &tar.Header{
				Typeflag: tar.TypeSymlink,
				Name:     entry.tarPath,
				Linkname: target,
				Mode:     0o777,
				ModTime:  epoch,
				Uid:      0,
				Gid:      0,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return SnapshotDigest{}, err
			}

			if entry.inParentTree {
				digest := hashGitBlob(hashAlg, targetBytes)
				tree.addEntry(entry.relPath, "120000", digest)
			}
			totalBytes += int64(len(targetBytes))
			fileCount++

		case kindFile:
			f, err := openRegularFileNoFollow(repoRoot, entry.relPath)
			if err != nil {
				return SnapshotDigest{}, err
			}

			nBytes, digest, gitMode, err := streamRegularFile(f, entry, hashAlg, maxBytes, maxBytes-totalBytes, epoch, tw)
			if err != nil {
				return SnapshotDigest{}, err
			}
			if entry.inParentTree {
				tree.addEntry(entry.relPath, gitMode, digest)
			}
			totalBytes += nBytes
			fileCount++
		}
	}

	// Record top-level submodule commit pointers (160000) into the parent Git tree.
	wantBytes := expectedDigestBytes(hashAlg)
	for _, sm := range submodules {
		if !sm.topLevel {
			continue
		}
		rawCommit, err := hex.DecodeString(sm.commitSHA)
		if err != nil || len(rawCommit) != wantBytes {
			return SnapshotDigest{}, clierr.New(
				clierr.CodeSandboxSnapshotFailed,
				fmt.Sprintf("invalid commit SHA %q for submodule %q", sm.commitSHA, sm.relPath),
				"Verify the git submodule state and retry.",
			).WithCause(err)
		}
		tree.addEntry(sm.relPath, "160000", rawCommit)
	}

	if err := tw.Close(); err != nil {
		return SnapshotDigest{}, err
	}

	rootDigest := tree.computeDigest(hashAlg)
	return SnapshotDigest{
		TreeSHA:           hex.EncodeToString(rootDigest),
		HashAlgorithm:     hashAlg,
		TotalBytes:        totalBytes,
		FileCount:         fileCount,
		CaptureDurationMs: time.Since(start).Milliseconds(),
	}, nil
}

// openRegularFileNoFollow walks every directory component from repoRoot to relPath using
// root-confined directory descriptors (`os.Root`), verifying each intermediate directory with
// O_DIRECTORY|O_NOFOLLOW + inode identity and opening the leaf with O_NOFOLLOW|O_NONBLOCK so
// neither symlink swaps nor swapped FIFOs can escape or hang snapshot capture.
func openRegularFileNoFollow(repoRoot, relPath string) (*os.File, error) {
	parts := strings.Split(relPath, "/")
	if len(parts) == 0 {
		return nil, clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			fmt.Sprintf("empty workspace path %q", relPath),
			"Retry snapshot capture from a valid Git repository.",
		)
	}

	cur, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			fmt.Sprintf("unable to open repository root %q", repoRoot),
			"Verify repository root permissions.",
		).WithCause(err)
	}
	defer func() {
		if cur != nil {
			_ = cur.Close()
		}
	}()

	for _, dir := range parts[:len(parts)-1] {
		df, err := cur.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
				return nil, clierr.New(
					clierr.CodeSandboxSymlinkEscape,
					fmt.Sprintf("directory component %q in %q was replaced by a symlink or non-directory during snapshot capture", dir, relPath),
					"Ensure no process swaps workspace directories for symlinks during snapshot capture and retry.",
				)
			}
			return nil, clierr.New(
				clierr.CodeSandboxSnapshotFailed,
				fmt.Sprintf("unable to traverse directory %q for %q", dir, relPath),
				"Verify repository directory permissions and retry.",
			).WithCause(err)
		}
		dfInfo, dfStatErr := df.Stat()
		next, openErr := cur.OpenRoot(dir)
		_ = df.Close()
		if dfStatErr != nil || openErr != nil {
			if next != nil {
				_ = next.Close()
			}
			return nil, clierr.New(
				clierr.CodeSandboxSnapshotFailed,
				fmt.Sprintf("unable to enter directory %q for %q", dir, relPath),
				"Verify repository directory permissions and retry.",
			).WithCause(openErr)
		}
		nextInfo, nextStatErr := next.Stat(".")
		if nextStatErr != nil || !os.SameFile(dfInfo, nextInfo) {
			_ = next.Close()
			return nil, clierr.New(
				clierr.CodeSandboxSymlinkEscape,
				fmt.Sprintf("directory component %q in %q changed concurrently during snapshot capture", dir, relPath),
				"Retry once workspace directory mutations have settled.",
			)
		}
		_ = cur.Close()
		cur = next
	}

	leaf := parts[len(parts)-1]
	f, err := cur.OpenFile(leaf, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, clierr.New(
				clierr.CodeSandboxSymlinkEscape,
				fmt.Sprintf("file %q was replaced by a symbolic link during snapshot capture", relPath),
				"Ensure no process swaps workspace files for symlinks during snapshot capture and retry.",
			)
		}
		return nil, clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			fmt.Sprintf("unable to open file %q without following symlinks", relPath),
			"Verify file permissions inside the repository and retry.",
		).WithCause(err)
	}
	return f, nil
}

func streamRegularFile(
	f *os.File,
	entry snapshotEntry,
	hashAlg string,
	maxBytes int64,
	remainingBudget int64,
	epoch time.Time,
	tw *tar.Writer,
) (int64, []byte, string, error) {
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return 0, nil, "", clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			fmt.Sprintf("unable to stat open file %q", entry.relPath),
			"Verify workspace file integrity and retry.",
		).WithCause(err)
	}
	if !fi.Mode().IsRegular() {
		return 0, nil, "", clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			fmt.Sprintf("workspace path %q changed from a regular file during snapshot capture", entry.relPath),
			"Retry once workspace writes have settled.",
		)
	}

	var tarMode int64 = 0o644
	gitMode := "100644"
	if fi.Mode()&0o100 != 0 {
		tarMode = 0o755
		gitMode = "100755"
	}

	fileSize := fi.Size()
	if fileSize < 0 || fileSize > remainingBudget {
		return 0, nil, "", snapshotTooLargeErr(maxBytes)
	}

	// Small and medium files are read once into memory so concurrent host edits cannot
	// cause size/hash drift between tar header, tar body, and Git blob digest.
	if fileSize <= inMemoryReadThreshold {
		capLimit := remainingBudget
		if capLimit > inMemoryReadThreshold {
			capLimit = inMemoryReadThreshold
		}
		data, err := io.ReadAll(io.LimitReader(f, capLimit+1))
		if err != nil {
			return 0, nil, "", clierr.New(
				clierr.CodeSandboxSnapshotFailed,
				fmt.Sprintf("failed reading workspace file %q", entry.relPath),
				"Verify the file is readable and retry.",
			).WithCause(err)
		}
		if int64(len(data)) > remainingBudget {
			return 0, nil, "", snapshotTooLargeErr(maxBytes)
		}
		if int64(len(data)) > inMemoryReadThreshold {
			return 0, nil, "", clierr.New(
				clierr.CodeSandboxSnapshotFailed,
				fmt.Sprintf("workspace file %q grew past in-memory buffer threshold during snapshot capture", entry.relPath),
				"Retry once writes to the file have settled.",
			)
		}

		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     entry.tarPath,
			Size:     int64(len(data)),
			Mode:     tarMode,
			ModTime:  epoch,
			Uid:      0,
			Gid:      0,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return 0, nil, "", err
		}
		if len(data) > 0 {
			if _, err := tw.Write(data); err != nil {
				return 0, nil, "", err
			}
		}

		var digest []byte
		if entry.inParentTree {
			digest = hashGitBlob(hashAlg, data)
		}
		return int64(len(data)), digest, gitMode, nil
	}

	// Stream large files directly in one pass without buffering the entire file in RAM.
	hdr := &tar.Header{
		Typeflag: tar.TypeReg,
		Name:     entry.tarPath,
		Size:     fileSize,
		Mode:     tarMode,
		ModTime:  epoch,
		Uid:      0,
		Gid:      0,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return 0, nil, "", err
	}

	var dst io.Writer = tw
	var hasher hash.Hash
	if entry.inParentTree {
		hasher = newGitHasher(hashAlg)
		fmt.Fprintf(hasher, "blob %d\x00", fileSize)
		dst = io.MultiWriter(tw, hasher)
	}

	written, err := io.CopyN(dst, f, fileSize)
	if err != nil {
		if errors.Is(err, io.ErrClosedPipe) {
			return 0, nil, "", err
		}
		return 0, nil, "", clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			fmt.Sprintf("workspace file %q changed size while streaming snapshot", entry.relPath),
			"Retry once writes to large workspace files have finished.",
		).WithCause(err)
	}
	if written != fileSize {
		return 0, nil, "", clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			fmt.Sprintf("workspace file %q truncated while streaming snapshot", entry.relPath),
			"Retry once writes to large workspace files have finished.",
		)
	}

	// Confirm the file did not grow past fileSize while streaming.
	var extra [1]byte
	extraN, extraErr := f.Read(extra[:])
	if extraN > 0 {
		return 0, nil, "", clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			fmt.Sprintf("workspace file %q grew while streaming snapshot", entry.relPath),
			"Retry once writes to large workspace files have finished.",
		)
	}
	if extraErr != nil && !errors.Is(extraErr, io.EOF) {
		return 0, nil, "", clierr.New(
			clierr.CodeSandboxSnapshotFailed,
			fmt.Sprintf("failed verifying end-of-file for %q", entry.relPath),
			"Retry once workspace writes have settled.",
		).WithCause(extraErr)
	}

	var digest []byte
	if hasher != nil {
		digest = hasher.Sum(nil)
	}
	return written, digest, gitMode, nil
}

func snapshotTooLargeErr(limit int64) *clierr.Error {
	return clierr.New(
		clierr.CodeSandboxSnapshotTooLarge,
		fmt.Sprintf("workspace snapshot exceeded maximum size limit (%d bytes)", limit),
		"Add large generated directories to .gitignore or raise SEMEL_SNAPSHOT_MAX_BYTES.",
	)
}

func newGitHasher(hashAlg string) hash.Hash {
	if hashAlg == HashAlgorithmGitSHA256 {
		return sha256.New()
	}
	return sha1.New()
}

func hashGitBlob(hashAlg string, data []byte) []byte {
	h := newGitHasher(hashAlg)
	fmt.Fprintf(h, "blob %d\x00", len(data))
	_, _ = h.Write(data)
	return h.Sum(nil)
}

type gitTreeLeaf struct {
	name   string
	mode   string
	digest []byte
	isDir  bool
}

type gitTreeNode struct {
	children map[string]*gitTreeNode
	leaves   map[string]gitTreeLeaf
}

func newGitTreeNode() *gitTreeNode {
	return &gitTreeNode{
		children: make(map[string]*gitTreeNode),
		leaves:   make(map[string]gitTreeLeaf),
	}
}

func (n *gitTreeNode) addEntry(relPath, mode string, digest []byte) {
	parts := strings.Split(relPath, "/")
	cur := n
	for _, dir := range parts[:len(parts)-1] {
		next, ok := cur.children[dir]
		if !ok {
			next = newGitTreeNode()
			cur.children[dir] = next
		}
		cur = next
	}
	name := parts[len(parts)-1]
	cur.leaves[name] = gitTreeLeaf{
		name:   name,
		mode:   mode,
		digest: digest,
		isDir:  false,
	}
}

func (n *gitTreeNode) computeDigest(hashAlg string) []byte {
	entries := make([]gitTreeLeaf, 0, len(n.leaves)+len(n.children))
	for _, leaf := range n.leaves {
		entries = append(entries, leaf)
	}
	for dirName, child := range n.children {
		entries = append(entries, gitTreeLeaf{
			name:   dirName,
			mode:   "40000",
			digest: child.computeDigest(hashAlg),
			isDir:  true,
		})
	}

	// Git sorts tree entries lexicographically by byte value, with subtrees sorted as `name + "/"`.
	sort.Slice(entries, func(i, j int) bool {
		ki := entries[i].name
		if entries[i].isDir {
			ki += "/"
		}
		kj := entries[j].name
		if entries[j].isDir {
			kj += "/"
		}
		return ki < kj
	})

	var body bytes.Buffer
	for _, e := range entries {
		body.WriteString(e.mode)
		body.WriteByte(' ')
		body.WriteString(e.name)
		body.WriteByte(0)
		body.Write(e.digest)
	}

	h := newGitHasher(hashAlg)
	fmt.Fprintf(h, "tree %d\x00", body.Len())
	_, _ = h.Write(body.Bytes())
	return h.Sum(nil)
}
