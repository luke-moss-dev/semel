// Command parity-hash builds the deterministic Workspace Snapshot fixture repository,
// captures its immutable snapshot, verifies its tree SHA against `git write-tree`, and
// prints a JSON report to stdout for cross-platform APFS-vs-ext4 CI comparison.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/luke-moss-dev/semel/tests/parity"
)

func main() {
	_ = os.Setenv("GIT_CONFIG_GLOBAL", "/dev/null")
	_ = os.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	_ = os.Unsetenv("GIT_DIR")
	_ = os.Unsetenv("GIT_WORK_TREE")
	baseDir, err := os.MkdirTemp("", "semel-parity-fixture-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "create temp dir: %v\n", err)
		os.Exit(2)
	}
	defer func() { _ = os.RemoveAll(baseDir) }()

	repoDir, err := parity.BuildFixtureRepo(baseDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build fixture repo: %v\n", err)
		os.Exit(2)
	}

	rep, err := parity.MeasureParity(context.Background(), repoDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "measure parity: %v\n", err)
		os.Exit(2)
	}
	if rep.TreeSHA != rep.ReferenceGitTreeSHA {
		fmt.Fprintf(os.Stderr, "tree SHA mismatch: snapshot=%s reference=%s\n", rep.TreeSHA, rep.ReferenceGitTreeSHA)
		os.Exit(1)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintf(os.Stderr, "encode JSON report: %v\n", err)
		os.Exit(2)
	}
}
