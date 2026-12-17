package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/luke-moss-dev/semel/internal/clierr"
	"github.com/luke-moss-dev/semel/internal/cliui"
	"github.com/luke-moss-dev/semel/pkg/spec"
	"github.com/spf13/cobra"
)

func newSpecCommand(app *appContext) *cobra.Command {
	specCmd := &cobra.Command{
		Use:     "spec",
		Short:   "Inspect and hash GitHub Actions workflow specifications",
		GroupID: "core",
		RunE: func(cmd *cobra.Command, _ []string) error {
			app.refreshUI()
			app.ui.RenderHelp(cmd)
			return nil
		},
	}

	var repoDir string
	var gitRef string

	hashCmd := &cobra.Command{
		Use:   "hash",
		Short: "Compute canonical ci_spec_hash values, job eligibility, and trust readiness",
		Args:  cobra.NoArgs,
		Example: strings.Join([]string{
			"semel spec hash",
			"semel spec hash --repo /path/to/repo --ref main",
			"semel spec hash --ref main --json",
		}, "\n"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runSpecHash(cmd.Context(), app, repoDir, gitRef)
		},
	}
	hashCmd.Flags().StringVar(&repoDir, "repo", ".", "Path to the target repository directory")
	hashCmd.Flags().StringVar(&gitRef, "ref", "", "Git ref (for example main) to read workflows, policy, and trust roots from without touching the working tree")

	specCmd.AddCommand(hashCmd)
	return specCmd
}

type loadedRepoSpecInputs struct {
	RepoRoot     string
	Source       string
	Workflows    map[string][]byte
	PolicyBytes  []byte
	TrustReadiness spec.TrustRootsReadiness
}

func runSpecHash(ctx context.Context, app *appContext, repoDir, gitRef string) error {
	if strings.TrimSpace(repoDir) == "" {
		repoDir = "."
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return clierr.New(
			clierr.CodeSpecRepoUnreadable,
			fmt.Sprintf("unable to resolve repository path %q", repoDir),
			"Pass a valid readable directory to `--repo`.",
		).WithCause(err)
	}
	info, err := os.Stat(absRepo)
	if err != nil || !info.IsDir() {
		return clierr.New(
			clierr.CodeSpecRepoUnreadable,
			fmt.Sprintf("repository path %q is not a readable directory", repoDir),
			"Verify the directory exists and is accessible, then retry.",
		).WithCause(err)
	}

	var loaded *loadedRepoSpecInputs
	if strings.TrimSpace(gitRef) != "" {
		loaded, err = loadSpecInputsFromGitRef(ctx, absRepo, strings.TrimSpace(gitRef))
	} else {
		loaded, err = loadSpecInputsFromFS(absRepo)
	}
	if err != nil {
		return err
	}

	report, parseErr := spec.ParseRepository(loaded.Workflows, spec.ParseOptions{
		PolicyBytes: loaded.PolicyBytes,
	})
	if parseErr != nil {
		return mapSpecParseError(parseErr)
	}

	return app.ui.RenderSpecHash(cliui.SpecHashInfo{
		RepoRoot:   loaded.RepoRoot,
		Ref:        strings.TrimSpace(gitRef),
		Source:     loaded.Source,
		Report:     report,
		TrustRoots: loaded.TrustReadiness,
	})
}

func loadSpecInputsFromFS(repoDir string) (*loadedRepoSpecInputs, error) {
	out := &loadedRepoSpecInputs{
		RepoRoot:       repoDir,
		Source:         "working_tree",
		Workflows:      map[string][]byte{},
		TrustReadiness: spec.InspectTrustRoots(nil, false),
	}

	wfDir := filepath.Join(repoDir, ".github", "workflows")
	entries, err := os.ReadDir(wfDir)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, clierr.New(
				clierr.CodeSpecRepoUnreadable,
				fmt.Sprintf("unable to read workflow directory %s", wfDir),
				"Verify read permissions on `.github/workflows/` and retry.",
			).WithCause(err)
		}
	} else {
		type wfFile struct {
			rel  string
			full string
			size int64
		}
		var files []wfFile
		for _, entry := range entries {
			name := entry.Name()
			ext := strings.ToLower(path.Ext(name))
			if ext != ".yml" && ext != ".yaml" {
				continue
			}
			full := filepath.Join(wfDir, name)
			st, statErr := os.Lstat(full)
			if statErr != nil {
				return nil, clierr.New(
					clierr.CodeSpecRepoUnreadable,
					fmt.Sprintf("unable to inspect workflow file .github/workflows/%s", name),
					"Verify file permissions and retry.",
				).WithCause(statErr)
			}
			if st.IsDir() {
				continue
			}
			if !st.Mode().IsRegular() {
				return nil, clierr.New(
					clierr.CodeSpecRepoUnreadable,
					fmt.Sprintf("workflow entry .github/workflows/%s is not a regular file", name),
					"Replace symlinks or special files under `.github/workflows/` with regular YAML files.",
				)
			}
			files = append(files, wfFile{
				rel:  ".github/workflows/" + name,
				full: full,
				size: st.Size(),
			})
		}

		if len(files) > spec.MaxWorkflowFiles {
			return nil, clierr.New(
				clierr.CodeSpecInputLimit,
				fmt.Sprintf("repository contains %d workflow files, exceeding limit %d", len(files), spec.MaxWorkflowFiles),
				"Reduce the number of workflow files under `.github/workflows/` to 64 or fewer.",
			)
		}

		for _, f := range files {
			if f.size > spec.MaxFileBytes {
				return nil, clierr.New(
					clierr.CodeSpecInputLimit,
					fmt.Sprintf("workflow file %s is %d bytes, exceeding limit %d bytes", f.rel, f.size, spec.MaxFileBytes),
					"Keep each workflow YAML file at or below 512 KiB.",
				)
			}
			data, readErr := readFileBounded(f.full, spec.MaxFileBytes)
			if readErr != nil {
				if errors.Is(readErr, spec.ErrInputLimit) {
					return nil, mapSpecParseError(readErr)
				}
				return nil, clierr.New(
					clierr.CodeSpecRepoUnreadable,
					fmt.Sprintf("unable to read workflow file %s", f.rel),
					"Verify file permissions and retry.",
				).WithCause(readErr)
			}
			out.Workflows[f.rel] = data
		}
	}

	// Optional .semel/policy.yml.
	policyFull := filepath.Join(repoDir, ".semel", "policy.yml")
	if st, statErr := os.Lstat(policyFull); statErr == nil {
		if !st.Mode().IsRegular() {
			return nil, clierr.New(
				clierr.CodeSpecRepoUnreadable,
				".semel/policy.yml is not a regular file",
				"Replace `.semel/policy.yml` with a regular v1 Semel policy YAML file or remove it.",
			)
		}
		if st.Size() > spec.MaxFileBytes {
			return nil, clierr.New(
				clierr.CodeSpecInputLimit,
				fmt.Sprintf(".semel/policy.yml is %d bytes, exceeding limit %d bytes", st.Size(), spec.MaxFileBytes),
				"Keep `.semel/policy.yml` at or below 512 KiB.",
			)
		}
		data, readErr := readFileBounded(policyFull, spec.MaxFileBytes)
		if readErr != nil {
			if errors.Is(readErr, spec.ErrInputLimit) {
				return nil, mapSpecParseError(readErr)
			}
			return nil, clierr.New(
				clierr.CodeSpecRepoUnreadable,
				"unable to read .semel/policy.yml",
				"Verify file permissions and retry.",
			).WithCause(readErr)
		}
		if data == nil {
			data = []byte{}
		}
		out.PolicyBytes = data
	} else if !os.IsNotExist(statErr) {
		return nil, clierr.New(
			clierr.CodeSpecRepoUnreadable,
			"unable to inspect .semel/policy.yml",
			"Verify file permissions and retry.",
		).WithCause(statErr)
	}

	// Optional .semel/trust-roots.yml (readiness diagnostic only; preserves exit 0).
	trustFull := filepath.Join(repoDir, ".semel", "trust-roots.yml")
	if st, statErr := os.Lstat(trustFull); statErr == nil {
		if !st.Mode().IsRegular() {
			out.TrustReadiness = spec.TrustRootsReadiness{
				Status: spec.TrustRootsStatusInvalid,
				Path:   spec.TrustRootsFilePath,
				Error:  ".semel/trust-roots.yml is not a regular file",
			}
		} else if st.Size() > spec.MaxFileBytes {
			out.TrustReadiness = spec.TrustRootsReadiness{
				Status: spec.TrustRootsStatusInvalid,
				Path:   spec.TrustRootsFilePath,
				Error:  fmt.Sprintf("trust-roots file size %d bytes exceeds limit %d", st.Size(), spec.MaxFileBytes),
			}
		} else if raw, readErr := readFileBounded(trustFull, spec.MaxFileBytes); readErr != nil {
			out.TrustReadiness = spec.TrustRootsReadiness{
				Status: spec.TrustRootsStatusInvalid,
				Path:   spec.TrustRootsFilePath,
				Error:  readErr.Error(),
			}
		} else {
			out.TrustReadiness = spec.InspectTrustRoots(raw, true)
		}
	} else if !os.IsNotExist(statErr) {
		out.TrustReadiness = spec.TrustRootsReadiness{
			Status: spec.TrustRootsStatusInvalid,
			Path:   spec.TrustRootsFilePath,
			Error:  statErr.Error(),
		}
	}

	return out, nil
}

type gitTreeEntry struct {
	Mode string
	Type string
	OID  string
	Size int64
	Path string
}

func loadSpecInputsFromGitRef(ctx context.Context, repoDir, gitRef string) (*loadedRepoSpecInputs, error) {
	if strings.HasPrefix(gitRef, "-") {
		return nil, clierr.New(
			clierr.CodeSpecRefNotFound,
			fmt.Sprintf("invalid git ref %q", gitRef),
			"Pass a valid Git branch, tag, or commit ref to `--ref` (for example `--ref main`).",
		)
	}

	topOut, err := runGitCommand(ctx, repoDir, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, clierr.New(
			clierr.CodeSpecRepoUnreadable,
			fmt.Sprintf("%q is not inside a readable Git repository", repoDir),
			"Run inside a Git repository or pass `--repo <git-repo>`.",
		).WithCause(err)
	}
	repoTop := strings.TrimSpace(string(topOut))

	treeOut, err := runGitCommand(ctx, repoTop, "rev-parse", "--verify", "--quiet", gitRef+"^{tree}")
	if err != nil {
		return nil, clierr.New(
			clierr.CodeSpecRefNotFound,
			fmt.Sprintf("git ref %q could not be resolved to a tree", gitRef),
			"Verify the branch, tag, or commit exists in the repository (for example `git rev-parse --verify main^{tree}`).",
		).WithCause(err)
	}
	treeSHA := strings.TrimSpace(string(treeOut))

	out := &loadedRepoSpecInputs{
		RepoRoot:       repoTop,
		Source:         "git_ref",
		Workflows:      map[string][]byte{},
		TrustReadiness: spec.InspectTrustRoots(nil, false),
	}

	// List direct blobs under .github/workflows/ in the target ref tree.
	wfEntries, err := listGitTreeEntries(ctx, repoTop, treeSHA, ".github/workflows/")
	if err != nil {
		return nil, clierr.New(
			clierr.CodeSpecRepoUnreadable,
			fmt.Sprintf("unable to list .github/workflows in git ref %q", gitRef),
			"Verify Git repository integrity and retry.",
		).WithCause(err)
	}

	var matchedWFs []gitTreeEntry
	for _, e := range wfEntries {
		if e.Type != "blob" || (e.Mode != "100644" && e.Mode != "100755") {
			continue
		}
		if !strings.HasPrefix(e.Path, ".github/workflows/") {
			continue
		}
		relName := strings.TrimPrefix(e.Path, ".github/workflows/")
		if strings.Contains(relName, "/") {
			continue
		}
		ext := strings.ToLower(path.Ext(relName))
		if ext != ".yml" && ext != ".yaml" {
			continue
		}
		matchedWFs = append(matchedWFs, e)
	}

	if len(matchedWFs) > spec.MaxWorkflowFiles {
		return nil, clierr.New(
			clierr.CodeSpecInputLimit,
			fmt.Sprintf("git ref %q contains %d workflow files, exceeding limit %d", gitRef, len(matchedWFs), spec.MaxWorkflowFiles),
			"Reduce the number of workflow files under `.github/workflows/` to 64 or fewer.",
		)
	}

	for _, e := range matchedWFs {
		if e.Size > spec.MaxFileBytes {
			return nil, clierr.New(
				clierr.CodeSpecInputLimit,
				fmt.Sprintf("workflow blob %s at ref %q is %d bytes, exceeding limit %d bytes", e.Path, gitRef, e.Size, spec.MaxFileBytes),
				"Keep each workflow YAML file at or below 512 KiB.",
			)
		}
		blob, readErr := readGitBlobBounded(ctx, repoTop, e.OID, spec.MaxFileBytes)
		if readErr != nil {
			if errors.Is(readErr, spec.ErrInputLimit) {
				return nil, mapSpecParseError(readErr)
			}
			return nil, clierr.New(
				clierr.CodeSpecRepoUnreadable,
				fmt.Sprintf("unable to read workflow blob %s from git ref %q", e.Path, gitRef),
				"Verify Git object store integrity and retry.",
			).WithCause(readErr)
		}
		out.Workflows[e.Path] = blob
	}

	// List optional .semel/policy.yml and .semel/trust-roots.yml blobs.
	semelEntries, err := listGitTreeEntries(ctx, repoTop, treeSHA, spec.PolicyFilePath, spec.TrustRootsFilePath)
	if err != nil {
		return nil, clierr.New(
			clierr.CodeSpecRepoUnreadable,
			fmt.Sprintf("unable to inspect .semel/ files in git ref %q", gitRef),
			"Verify Git repository integrity and retry.",
		).WithCause(err)
	}
	for _, e := range semelEntries {
		isRegularBlob := e.Type == "blob" && (e.Mode == "100644" || e.Mode == "100755")
		switch e.Path {
		case spec.PolicyFilePath:
			if !isRegularBlob {
				return nil, clierr.New(
					clierr.CodeSpecPolicySchema,
					fmt.Sprintf("%s at ref %q is not a regular file blob (mode=%s type=%s)", e.Path, gitRef, e.Mode, e.Type),
					"Commit `.semel/policy.yml` as a regular YAML file rather than a symlink or directory.",
				)
			}
			if e.Size > spec.MaxFileBytes {
				return nil, clierr.New(
					clierr.CodeSpecInputLimit,
					fmt.Sprintf("%s at ref %q is %d bytes, exceeding limit %d bytes", e.Path, gitRef, e.Size, spec.MaxFileBytes),
					"Keep `.semel/policy.yml` at or below 512 KiB.",
				)
			}
			blob, readErr := readGitBlobBounded(ctx, repoTop, e.OID, spec.MaxFileBytes)
			if readErr != nil {
				if errors.Is(readErr, spec.ErrInputLimit) {
					return nil, mapSpecParseError(readErr)
				}
				return nil, clierr.New(
					clierr.CodeSpecRepoUnreadable,
					fmt.Sprintf("unable to read %s from git ref %q", e.Path, gitRef),
					"Verify Git object store integrity and retry.",
				).WithCause(readErr)
			}
			if blob == nil {
				blob = []byte{}
			}
			out.PolicyBytes = blob

		case spec.TrustRootsFilePath:
			if !isRegularBlob {
				out.TrustReadiness = spec.TrustRootsReadiness{
					Status: spec.TrustRootsStatusInvalid,
					Path:   spec.TrustRootsFilePath,
					Error:  fmt.Sprintf(".semel/trust-roots.yml is not a regular file blob (mode=%s type=%s)", e.Mode, e.Type),
				}
				continue
			}
			if e.Size > spec.MaxFileBytes {
				out.TrustReadiness = spec.TrustRootsReadiness{
					Status: spec.TrustRootsStatusInvalid,
					Path:   spec.TrustRootsFilePath,
					Error:  fmt.Sprintf("trust-roots blob size %d bytes exceeds limit %d", e.Size, spec.MaxFileBytes),
				}
				continue
			}
			blob, readErr := readGitBlobBounded(ctx, repoTop, e.OID, spec.MaxFileBytes)
			if readErr != nil {
				out.TrustReadiness = spec.TrustRootsReadiness{
					Status: spec.TrustRootsStatusInvalid,
					Path:   spec.TrustRootsFilePath,
					Error:  readErr.Error(),
				}
				continue
			}
			out.TrustReadiness = spec.InspectTrustRoots(blob, true)
		}
	}

	return out, nil
}

func runGitCommand(ctx context.Context, repoDir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repoDir}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("git %v: %s: %w", args, msg, err)
		}
		return nil, fmt.Errorf("git %v: %w", args, err)
	}
	return stdout.Bytes(), nil
}

func listGitTreeEntries(ctx context.Context, repoDir, treeSHA string, paths ...string) ([]gitTreeEntry, error) {
	args := append([]string{"ls-tree", "-l", "-z", treeSHA, "--"}, paths...)
	raw, err := runGitCommand(ctx, repoDir, args...)
	if err != nil {
		return nil, err
	}
	var entries []gitTreeEntry
	for _, rec := range bytes.Split(raw, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tabIdx := bytes.IndexByte(rec, '\t')
		if tabIdx <= 0 {
			continue
		}
		meta := strings.Fields(string(rec[:tabIdx]))
		if len(meta) < 4 {
			continue
		}
		var size int64
		if meta[3] != "-" {
			parsed, err := strconv.ParseInt(meta[3], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("parse git ls-tree size %q: %w", meta[3], err)
			}
			size = parsed
		}
		entries = append(entries, gitTreeEntry{
			Mode: meta[0],
			Type: meta[1],
			OID:  meta[2],
			Size: size,
			Path: string(rec[tabIdx+1:]),
		})
	}
	return entries, nil
}

func readGitBlobBounded(ctx context.Context, repoDir, oid string, maxBytes int64) ([]byte, error) {
	blobCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd := exec.CommandContext(blobCtx, "git", "-C", repoDir, "cat-file", "blob", oid)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, maxBytes+1))
	// Close stdout and cancel the child when oversized BEFORE Wait() so git
	// cannot block writing into a full pipe buffer.
	_ = stdout.Close()
	oversized := int64(len(data)) > maxBytes
	if oversized {
		cancel()
	}
	waitErr := cmd.Wait()
	if readErr != nil {
		return nil, readErr
	}
	if oversized {
		return nil, fmt.Errorf("%w: git blob %s exceeds limit %d bytes", spec.ErrInputLimit, oid, maxBytes)
	}
	if waitErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("git cat-file blob %s: %s: %w", oid, msg, waitErr)
		}
		return nil, fmt.Errorf("git cat-file blob %s: %w", oid, waitErr)
	}
	return data, nil
}

func readFileBounded(fullPath string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(fullPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: file %s exceeds limit %d bytes", spec.ErrInputLimit, fullPath, maxBytes)
	}
	return data, nil
}

func mapSpecParseError(err error) *clierr.Error {
	switch {
	case errors.Is(err, spec.ErrInputLimit):
		return clierr.New(
			clierr.CodeSpecInputLimit,
			err.Error(),
			"Keep workflow and policy files at or below 512 KiB and 64 workflow files per repository.",
		).WithCause(err)
	case errors.Is(err, spec.ErrPolicySchema):
		return clierr.New(
			clierr.CodeSpecPolicySchema,
			err.Error(),
			"Fix `.semel/policy.yml` so it conforms to Semel policy schema v1 (no unknown fields, valid tiers and egress policy).",
		).WithCause(err)
	default:
		return clierr.New(
			clierr.CodeSpecYAMLSyntax,
			err.Error(),
			"Fix invalid or unsafe YAML syntax in `.github/workflows/*.y(a)ml` and retry.",
		).WithCause(err)
	}
}
