package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luke-moss-dev/semel/internal/clierr"
	"github.com/luke-moss-dev/semel/internal/cliui"
	"github.com/luke-moss-dev/semel/pkg/spec"
)

const (
	specTestDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	specTestImage  = "golang:1.26@sha256:" + specTestDigest
)

func runGitHelper(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, string(out))
	}
	return string(out)
}

func writeRepoFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("MkdirAll(%s): %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile(%s): %v", full, err)
	}
}

func makeValidTrustRootsYAML(org string, includeDevice bool) string {
	if !includeDevice {
		return fmt.Sprintf("schema_version: 1\norganization: %s\ndevices: []\n", org)
	}
	return fmt.Sprintf(`schema_version: 1
organization: %s
devices:
  - device_id: dev_0195a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b
    root_key_fingerprint: sha256:%s
    public_key_pem: |
      -----BEGIN PUBLIC KEY-----
      MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE1234567890abcdef1234567890ab
      cdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab
      -----END PUBLIC KEY-----
    hardware_backend: apple_secure_enclave
    github_user_id: 1001
    github_login: maya
    status: active
    enrolled_at: 2026-12-17T10:00:00Z
`, org, strings.Repeat("a", 64))
}

func TestSpecHash_BaseRefIsolationAndNoWorkingTreeMutation(t *testing.T) {
	repoDir := t.TempDir()
	runGitHelper(t, repoDir, "init", "-q", "-b", "main")
	runGitHelper(t, repoDir, "config", "user.name", "Test")
	runGitHelper(t, repoDir, "config", "user.email", "test@example.com")

	mainWF := `on:
  pull_request:
    branches: [main]
    paths: ['pkg/**']
jobs:
  unit-test:
    runs-on: ubuntu-latest
    container: ` + specTestImage + `
    steps:
      - uses: actions/checkout@v4
      - run: go test ./...
`
	mainPolicy := "schema_version: 1\nmode: auto\nregistry: ghcr.io\n"
	writeRepoFile(t, repoDir, ".github/workflows/ci.yml", mainWF)
	writeRepoFile(t, repoDir, ".semel/policy.yml", mainPolicy)
	writeRepoFile(t, repoDir, ".semel/trust-roots.yml", makeValidTrustRootsYAML("acme-corp", true))
	runGitHelper(t, repoDir, "add", ".")
	runGitHelper(t, repoDir, "commit", "-q", "-m", "init main specs")

	// Compute expected main hash directly via pkg/spec.
	wantRep, err := spec.ParseRepository(
		map[string][]byte{".github/workflows/ci.yml": []byte(mainWF)},
		spec.ParseOptions{PolicyBytes: []byte(mainPolicy)},
	)
	if err != nil {
		t.Fatalf("ParseRepository: %v", err)
	}
	wantHash := wantRep.Jobs[0].CISpecHash

	// Create PR branch with modified workflow + policy, plus dirty working-tree edits.
	runGitHelper(t, repoDir, "checkout", "-q", "-b", "pr-tamper")
	prWF := strings.ReplaceAll(mainWF, "go test ./...", "echo bypassed")
	writeRepoFile(t, repoDir, ".github/workflows/ci.yml", prWF)
	writeRepoFile(t, repoDir, ".semel/policy.yml", "schema_version: 1\nmode: explicit\n")
	runGitHelper(t, repoDir, "add", ".")
	runGitHelper(t, repoDir, "commit", "-q", "-m", "pr edits")

	// Add uncommitted dirty working-tree edit (invalid YAML that would fail if working tree were read).
	dirtyContent := "jobs: [broken dirty edit"
	writeRepoFile(t, repoDir, ".github/workflows/ci.yml", dirtyContent)
	statusBefore := runGitHelper(t, repoDir, "status", "--porcelain")

	var stdout, stderr bytes.Buffer
	code := Execute(context.Background(), []string{
		"--json", "spec", "hash", "--repo", repoDir, "--ref", "main",
	}, Deps{
		Stdout:         &stdout,
		Stderr:         &stderr,
		ForceTTYStdout: boolRef(false),
		ForceTTYStderr: boolRef(false),
	})
	if code != 0 {
		t.Fatalf("expected exit 0 for --ref main, got %d (stderr=%s)", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "\x1b[") {
		t.Fatalf("--json output must not contain ANSI escape codes")
	}

	var got cliui.SpecHashInfo
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &got); err != nil {
		t.Fatalf("unmarshal SpecHashInfo: %v\nraw=%s", err, stdout.String())
	}
	if got.Source != "git_ref" || got.Ref != "main" {
		t.Fatalf("unexpected source/ref: %+v", got)
	}
	if got.Report == nil || len(got.Report.Jobs) != 1 {
		t.Fatalf("expected 1 job from main, got %+v", got.Report)
	}
	if got.Report.Jobs[0].CISpecHash != wantHash {
		t.Fatalf("expected main ci_spec_hash %s, got %s", wantHash, got.Report.Jobs[0].CISpecHash)
	}
	if got.Report.PolicyMode != spec.PolicyModeAuto {
		t.Fatalf("expected main policy mode auto, got %s", got.Report.PolicyMode)
	}
	if got.TrustRoots.Status != spec.TrustRootsStatusReady || got.TrustRoots.ActiveDevices != 1 {
		t.Fatalf("expected ready trust roots from main, got %+v", got.TrustRoots)
	}

	// Confirm working tree and branch were never mutated.
	statusAfter := runGitHelper(t, repoDir, "status", "--porcelain")
	if statusBefore != statusAfter {
		t.Fatalf("working tree status changed:\nbefore: %s\nafter:  %s", statusBefore, statusAfter)
	}
	branchNow := strings.TrimSpace(runGitHelper(t, repoDir, "rev-parse", "--abbrev-ref", "HEAD"))
	if branchNow != "pr-tamper" {
		t.Fatalf("expected HEAD to remain on pr-tamper, got %s", branchNow)
	}
	rawAfter, _ := os.ReadFile(filepath.Join(repoDir, ".github", "workflows", "ci.yml"))
	if string(rawAfter) != dirtyContent {
		t.Fatalf("working tree workflow file was mutated")
	}
}

func TestSpecHash_TrustReadinessStatesAndMultiWorkflowCollision(t *testing.T) {
	wfA := `on:
  pull_request:
    branches: [main]
jobs:
  test:
    runs-on: ubuntu-latest
    container: ` + specTestImage + `
    steps:
      - run: go test ./...
  hosted:
    runs-on: ubuntu-latest
    steps:
      - run: echo no container
`
	wfB := `on: pull_request
jobs:
  test:
    runs-on: ubuntu-latest
    container: ` + specTestImage + `
    steps:
      - run: go vet ./...
`

	cases := []struct {
		name       string
		trustYAML  *string
		wantStatus spec.TrustRootsStatus
	}{
		{"missing", nil, spec.TrustRootsStatusMissing},
		{"empty", strPtr(makeValidTrustRootsYAML("acme", false)), spec.TrustRootsStatusEmpty},
		{"ready", strPtr(makeValidTrustRootsYAML("acme", true)), spec.TrustRootsStatusReady},
		{"invalid", strPtr("schema_version: 99\norganization: acme\ndevices: []\n"), spec.TrustRootsStatusInvalid},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeRepoFile(t, dir, ".github/workflows/ci.yml", wfA)
			writeRepoFile(t, dir, ".github/workflows/lint.yml", wfB)
			if tc.trustYAML != nil {
				writeRepoFile(t, dir, ".semel/trust-roots.yml", *tc.trustYAML)
			}

			var stdout, stderr bytes.Buffer
			code := Execute(context.Background(), []string{
				"--json", "spec", "hash", "--repo", dir,
			}, Deps{
				Stdout:         &stdout,
				Stderr:         &stderr,
				ForceTTYStdout: boolRef(false),
				ForceTTYStderr: boolRef(false),
			})
			if code != 0 {
				t.Fatalf("expected exit 0 even when trust status is %s, got %d (stderr=%s)", tc.wantStatus, code, stderr.String())
			}

			var got cliui.SpecHashInfo
			if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &got); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if got.TrustRoots.Status != tc.wantStatus {
				t.Fatalf("trust status = %s, want %s (err=%s)", got.TrustRoots.Status, tc.wantStatus, got.TrustRoots.Error)
			}
			if got.Report.Summary.TotalJobs != 3 || got.Report.Summary.EligibleTier1A != 2 || got.Report.Summary.HostedOnly != 1 {
				t.Fatalf("unexpected coverage summary: %+v", got.Report.Summary)
			}
			// Verify colliding job IDs got disambiguated Check Run names.
			names := map[string]bool{}
			for _, j := range got.Report.Jobs {
				if j.CheckRunName != "" {
					names[j.CheckRunName] = true
				}
			}
			if !names["semel / ci / test"] || !names["semel / lint / test"] {
				t.Fatalf("expected disambiguated Check Run names, got %+v", names)
			}

			// Verify plain/non-TTY output contains zero ANSI codes.
			var plainOut, plainErr bytes.Buffer
			plainCode := Execute(context.Background(), []string{
				"--no-color", "spec", "hash", "--repo", dir,
			}, Deps{
				Stdout:         &plainOut,
				Stderr:         &plainErr,
				ForceTTYStdout: boolRef(true),
				ForceTTYStderr: boolRef(true),
			})
			if plainCode != 0 {
				t.Fatalf("plain mode exit %d (stderr=%s)", plainCode, plainErr.String())
			}
			if strings.Contains(plainOut.String(), "\x1b[") {
				t.Fatalf("--no-color output must not contain ANSI escape codes")
			}
			if !strings.Contains(plainOut.String(), "semel / ci / test") {
				t.Fatalf("plain output missing expected Check Run name:\n%s", plainOut.String())
			}
		})
	}
}

func TestSpecHash_Exit2ErrorEnvelopes(t *testing.T) {
	t.Run("unreadable_repo", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Execute(context.Background(), []string{
			"--json", "spec", "hash", "--repo", filepath.Join(t.TempDir(), "does-not-exist"),
		}, Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			ForceTTYStdout: boolRef(false),
			ForceTTYStderr: boolRef(false),
		})
		assertExit2Code(t, code, stderr.Bytes(), clierr.CodeSpecRepoUnreadable)
	})

	t.Run("missing_git_ref_and_flag_injection", func(t *testing.T) {
		dir := t.TempDir()
		runGitHelper(t, dir, "init", "-q", "-b", "main")
		writeRepoFile(t, dir, "README.md", "hi\n")
		runGitHelper(t, dir, "config", "user.name", "Test")
		runGitHelper(t, dir, "config", "user.email", "test@example.com")
		runGitHelper(t, dir, "add", ".")
		runGitHelper(t, dir, "commit", "-q", "-m", "init")

		for _, badRef := range []string{"nonexistent-branch", "--all"} {
			var stdout, stderr bytes.Buffer
			code := Execute(context.Background(), []string{
				"--json", "spec", "hash", "--repo", dir, "--ref", badRef,
			}, Deps{
				Stdout:         &stdout,
				Stderr:         &stderr,
				ForceTTYStdout: boolRef(false),
				ForceTTYStderr: boolRef(false),
			})
			assertExit2Code(t, code, stderr.Bytes(), clierr.CodeSpecRefNotFound)
		}
	})

	t.Run("malformed_workflow_yaml", func(t *testing.T) {
		dir := t.TempDir()
		writeRepoFile(t, dir, ".github/workflows/ci.yml", "jobs:\n  test: [broken")
		var stdout, stderr bytes.Buffer
		code := Execute(context.Background(), []string{
			"--json", "spec", "hash", "--repo", dir,
		}, Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			ForceTTYStdout: boolRef(false),
			ForceTTYStderr: boolRef(false),
		})
		assertExit2Code(t, code, stderr.Bytes(), clierr.CodeSpecYAMLSyntax)
	})

	t.Run("invalid_policy_schema", func(t *testing.T) {
		dir := t.TempDir()
		writeRepoFile(t, dir, ".github/workflows/ci.yml", "on: pull_request\njobs:\n  t:\n    container: "+specTestImage+"\n    steps:\n      - run: echo hi\n")
		writeRepoFile(t, dir, ".semel/policy.yml", "schema_version: 1\nunknown_field: 123\n")
		var stdout, stderr bytes.Buffer
		code := Execute(context.Background(), []string{
			"--json", "spec", "hash", "--repo", dir,
		}, Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			ForceTTYStdout: boolRef(false),
			ForceTTYStderr: boolRef(false),
		})
		assertExit2Code(t, code, stderr.Bytes(), clierr.CodeSpecPolicySchema)
	})

	t.Run("oversized_workflow_blob_in_git_ref", func(t *testing.T) {
		dir := t.TempDir()
		runGitHelper(t, dir, "init", "-q", "-b", "main")
		runGitHelper(t, dir, "config", "user.name", "Test")
		runGitHelper(t, dir, "config", "user.email", "test@example.com")
		writeRepoFile(t, dir, ".github/workflows/huge.yml", strings.Repeat("a", spec.MaxFileBytes+10))
		runGitHelper(t, dir, "add", ".")
		runGitHelper(t, dir, "commit", "-q", "-m", "huge")

		var stdout, stderr bytes.Buffer
		code := Execute(context.Background(), []string{
			"--json", "spec", "hash", "--repo", dir, "--ref", "main",
		}, Deps{
			Stdout:         &stdout,
			Stderr:         &stderr,
			ForceTTYStdout: boolRef(false),
			ForceTTYStderr: boolRef(false),
		})
		assertExit2Code(t, code, stderr.Bytes(), clierr.CodeSpecInputLimit)
	})
}

func assertExit2Code(t *testing.T, code int, stderr []byte, wantCode string) {
	t.Helper()
	if code != clierr.ExitPolicyOrFault {
		t.Fatalf("expected exit 2, got %d (stderr=%s)", code, string(stderr))
	}
	var env clierr.Envelope
	if err := json.Unmarshal(bytes.TrimSpace(stderr), &env); err != nil {
		t.Fatalf("expected single-line JSON error envelope on stderr, got %q (err=%v)", string(stderr), err)
	}
	if env.Code != wantCode {
		t.Fatalf("error code = %q, want %q (envelope=%+v)", env.Code, wantCode, env)
	}
	if env.RequestID == "" {
		t.Fatalf("expected non-empty request_id in error envelope")
	}
}

func strPtr(s string) *string { return &s }

func TestSpecHash_ZeroBytePolicySymlinksPipeLimitAndGitIgnore(t *testing.T) {
	validWF := "on:\n  pull_request:\n    branches: [main]\njobs:\n  unit:\n    container: " + specTestImage + "\n    steps:\n      - run: go test ./...\n"

	t.Run("zero_byte_policy_fails_closed_fs_and_git_ref", func(t *testing.T) {
		dir := t.TempDir()
		runGitHelper(t, dir, "init", "-q", "-b", "main")
		runGitHelper(t, dir, "config", "user.name", "Test")
		runGitHelper(t, dir, "config", "user.email", "test@example.com")
		writeRepoFile(t, dir, ".github/workflows/ci.yml", validWF)
		writeRepoFile(t, dir, ".semel/policy.yml", "")
		runGitHelper(t, dir, "add", ".")
		runGitHelper(t, dir, "commit", "-q", "-m", "zero-byte policy")

		for _, args := range [][]string{
			{"--json", "spec", "hash", "--repo", dir},
			{"--json", "spec", "hash", "--repo", dir, "--ref", "main"},
		} {
			var stdout, stderr bytes.Buffer
			code := Execute(context.Background(), args, Deps{
				Stdout:         &stdout,
				Stderr:         &stderr,
				ForceTTYStdout: boolRef(false),
				ForceTTYStderr: boolRef(false),
			})
			assertExit2Code(t, code, stderr.Bytes(), clierr.CodeSpecPolicySchema)
		}
	})

	t.Run("fs_rejects_symlinks_for_workflow_policy_and_trust_roots", func(t *testing.T) {
		outside := filepath.Join(t.TempDir(), "secret.yml")
		if err := os.WriteFile(outside, []byte(validWF), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		// Workflow symlink -> CodeSpecRepoUnreadable.
		dirWF := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dirWF, ".github", "workflows"), 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.Symlink(outside, filepath.Join(dirWF, ".github", "workflows", "ci.yml")); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		var out1, err1 bytes.Buffer
		c1 := Execute(context.Background(), []string{"--json", "spec", "hash", "--repo", dirWF}, Deps{
			Stdout: &out1, Stderr: &err1, ForceTTYStdout: boolRef(false), ForceTTYStderr: boolRef(false),
		})
		assertExit2Code(t, c1, err1.Bytes(), clierr.CodeSpecRepoUnreadable)

		// Policy symlink -> CodeSpecRepoUnreadable.
		dirPol := t.TempDir()
		writeRepoFile(t, dirPol, ".github/workflows/ci.yml", validWF)
		if err := os.MkdirAll(filepath.Join(dirPol, ".semel"), 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.Symlink(outside, filepath.Join(dirPol, ".semel", "policy.yml")); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		var out2, err2 bytes.Buffer
		c2 := Execute(context.Background(), []string{"--json", "spec", "hash", "--repo", dirPol}, Deps{
			Stdout: &out2, Stderr: &err2, ForceTTYStdout: boolRef(false), ForceTTYStderr: boolRef(false),
		})
		assertExit2Code(t, c2, err2.Bytes(), clierr.CodeSpecRepoUnreadable)

		// Trust-roots symlink -> exit 0 with TrustRootsStatusInvalid.
		dirTR := t.TempDir()
		writeRepoFile(t, dirTR, ".github/workflows/ci.yml", validWF)
		if err := os.MkdirAll(filepath.Join(dirTR, ".semel"), 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.Symlink(outside, filepath.Join(dirTR, ".semel", "trust-roots.yml")); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		var out3, err3 bytes.Buffer
		c3 := Execute(context.Background(), []string{"--json", "spec", "hash", "--repo", dirTR}, Deps{
			Stdout: &out3, Stderr: &err3, ForceTTYStdout: boolRef(false), ForceTTYStderr: boolRef(false),
		})
		if c3 != 0 {
			t.Fatalf("expected exit 0 with invalid trust-roots symlink, got %d (stderr=%s)", c3, err3.String())
		}
		var info cliui.SpecHashInfo
		if err := json.Unmarshal(bytes.TrimSpace(out3.Bytes()), &info); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if info.TrustRoots.Status != spec.TrustRootsStatusInvalid {
			t.Fatalf("expected invalid trust-roots status for symlink, got %+v", info.TrustRoots)
		}
	})

	t.Run("git_ref_rejects_non_blob_policy_and_trust_roots_and_no_pipe_deadlock", func(t *testing.T) {
		dir := t.TempDir()
		runGitHelper(t, dir, "init", "-q", "-b", "main")
		runGitHelper(t, dir, "config", "user.name", "Test")
		runGitHelper(t, dir, "config", "user.email", "test@example.com")
		writeRepoFile(t, dir, ".github/workflows/ci.yml", validWF)
		writeRepoFile(t, dir, "target.yml", "schema_version: 1\n")
		if err := os.MkdirAll(filepath.Join(dir, ".semel"), 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.Symlink("../target.yml", filepath.Join(dir, ".semel", "policy.yml")); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		runGitHelper(t, dir, "add", ".")
		runGitHelper(t, dir, "commit", "-q", "-m", "symlink policy")

		var out1, err1 bytes.Buffer
		c1 := Execute(context.Background(), []string{"--json", "spec", "hash", "--repo", dir, "--ref", "main"}, Deps{
			Stdout: &out1, Stderr: &err1, ForceTTYStdout: boolRef(false), ForceTTYStderr: boolRef(false),
		})
		assertExit2Code(t, c1, err1.Bytes(), clierr.CodeSpecPolicySchema)

		// Replace policy with valid file and make trust-roots a symlink -> exit 0 + TrustRootsStatusInvalid.
		_ = os.Remove(filepath.Join(dir, ".semel", "policy.yml"))
		writeRepoFile(t, dir, ".semel/policy.yml", "schema_version: 1\n")
		if err := os.Symlink("../target.yml", filepath.Join(dir, ".semel", "trust-roots.yml")); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		// Also commit a 1 MiB blob to directly test readGitBlobBounded > pipe buffer without deadlock.
		writeRepoFile(t, dir, "big.bin", strings.Repeat("Z", 1024*1024))
		runGitHelper(t, dir, "add", "-A")
		runGitHelper(t, dir, "commit", "-q", "-m", "symlink trust-roots and big blob")

		var out2, err2 bytes.Buffer
		c2 := Execute(context.Background(), []string{"--json", "spec", "hash", "--repo", dir, "--ref", "main"}, Deps{
			Stdout: &out2, Stderr: &err2, ForceTTYStdout: boolRef(false), ForceTTYStderr: boolRef(false),
		})
		if c2 != 0 {
			t.Fatalf("expected exit 0 with symlink trust-roots in git ref, got %d (stderr=%s)", c2, err2.String())
		}
		var info cliui.SpecHashInfo
		if err := json.Unmarshal(bytes.TrimSpace(out2.Bytes()), &info); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if info.TrustRoots.Status != spec.TrustRootsStatusInvalid {
			t.Fatalf("expected invalid trust-roots for git symlink, got %+v", info.TrustRoots)
		}

		oid := strings.TrimSpace(runGitHelper(t, dir, "rev-parse", "main:big.bin"))
		if _, err := readGitBlobBounded(context.Background(), dir, oid, 1024); err == nil {
			t.Fatalf("expected ErrInputLimit reading 1 MiB blob with 1 KiB cap")
		}
	})

	t.Run("cli_tier1b_optout_matrix_triggers_nontty_and_gitignore", func(t *testing.T) {
		dir := t.TempDir()
		runGitHelper(t, dir, "init", "-q", "-b", "main")
		// Copy repository .gitignore into temp repo and verify check-ignore scope.
		rootGI, err := os.ReadFile(filepath.Join("..", "..", ".gitignore"))
		if err != nil {
			t.Fatalf("read repo .gitignore: %v", err)
		}
		writeRepoFile(t, dir, ".gitignore", string(rootGI))
		checkIgnore := func(p string) bool {
			cmd := exec.Command("git", "-C", dir, "check-ignore", "-q", p)
			return cmd.Run() == nil
		}
		if checkIgnore(".semel/policy.yml") {
			t.Fatalf(".semel/policy.yml must NOT be ignored by .gitignore")
		}
		if checkIgnore(".semel/trust-roots.yml") {
			t.Fatalf(".semel/trust-roots.yml must NOT be ignored by .gitignore")
		}
		if !checkIgnore(".semel/proofs/sample.dsse.json") {
			t.Fatalf(".semel/proofs/sample.dsse.json MUST be ignored by .gitignore")
		}

		wf := `on:
  pull_request:
    branches: [main]
    paths: ['pkg/**']
jobs:
  tier1b-job:
    container: ` + specTestImage + `
    steps:
      - run: echo ${{ secrets.API_KEY }}
  matrix-job:
    strategy:
      matrix:
        go: ["1.26", "1.27"]
    container: ` + specTestImage + `
    steps:
      - run: go test -tags=${{ matrix.go }} ./...
  opted-out:
    container: ` + specTestImage + `
    steps:
      - run: echo skip
`
		pol := `schema_version: 1
mode: auto
jobs:
  tier1b-job:
    tier: Tier-1B
    egress_policy:
      allowed_destinations: ["api.example.com:443"]
      secrets:
        - env_key: API_KEY
          provider: bws
          target_destination: "api.example.com:443"
          protocol: http-bearer
  opted-out:
    opt_out: true
`
		writeRepoFile(t, dir, ".github/workflows/ci.yml", wf)
		writeRepoFile(t, dir, ".semel/policy.yml", pol)

		var jsonOut, jsonErr bytes.Buffer
		c := Execute(context.Background(), []string{"--json", "spec", "hash", "--repo", dir}, Deps{
			Stdout: &jsonOut, Stderr: &jsonErr, ForceTTYStdout: boolRef(false), ForceTTYStderr: boolRef(false),
		})
		if c != 0 {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", c, jsonErr.String())
		}
		var info cliui.SpecHashInfo
		if err := json.Unmarshal(bytes.TrimSpace(jsonOut.Bytes()), &info); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if info.Report.Summary.EligibleTier1A != 2 || info.Report.Summary.EligibleTier1B != 1 || info.Report.Summary.HostedOnly != 1 {
			t.Fatalf("unexpected summary: %+v", info.Report.Summary)
		}
		if info.Report.Jobs[0].Triggers.PullRequest == nil || !info.Report.Jobs[0].Triggers.PullRequest.Enabled {
			t.Fatalf("expected parsed PullRequest trigger in CLI JSON, got %+v", info.Report.Jobs[0].Triggers)
		}

		// Non-TTY plain text mode must emit zero ANSI escapes.
		var textOut, textErr bytes.Buffer
		cText := Execute(context.Background(), []string{"spec", "hash", "--repo", dir}, Deps{
			Stdout: &textOut, Stderr: &textErr, ForceTTYStdout: boolRef(false), ForceTTYStderr: boolRef(false),
		})
		if cText != 0 {
			t.Fatalf("non-TTY text exit %d (stderr=%s)", cText, textErr.String())
		}
		if strings.Contains(textOut.String(), "\x1b[") {
			t.Fatalf("non-TTY output must not contain ANSI escapes")
		}
		if !strings.Contains(textOut.String(), "POLICY_OPT_OUT") || !strings.Contains(textOut.String(), "Tier-1B") {
			t.Fatalf("non-TTY output missing expected job details:\n%s", textOut.String())
		}
	})
}
