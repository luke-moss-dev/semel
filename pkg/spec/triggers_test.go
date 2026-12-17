package spec

import (
	"errors"
	"strings"
	"testing"
)

func TestMatchesPRContext(t *testing.T) {
	triggers := WorkflowTriggers{
		PullRequest: &PullRequestTrigger{
			Enabled:  true,
			Branches: []string{"main", "releases/**"},
			Paths:    []string{"pkg/**", "**/*.go", "!pkg/testdata/**"},
			Types:    []string{"opened", "synchronize", "reopened"},
		},
	}

	if !MatchesPRContext(triggers, "main", "opened", []string{"pkg/spec/parser.go"}) {
		t.Fatalf("expected main + pkg/spec/parser.go to match")
	}
	if !MatchesPRContext(triggers, "refs/heads/releases/v1/rc1", "synchronize", []string{"main.go"}) {
		t.Fatalf("expected refs/heads/releases/v1/rc1 + root main.go (**/*.go) to match")
	}
	if MatchesPRContext(triggers, "develop", "opened", []string{"pkg/spec/parser.go"}) {
		t.Fatalf("expected non-matching base branch develop to fail")
	}
	if MatchesPRContext(triggers, "main", "labeled", []string{"pkg/spec/parser.go"}) {
		t.Fatalf("expected non-matching PR action labeled to fail")
	}
	if MatchesPRContext(triggers, "main", "opened", []string{"pkg/testdata/fixture.yml"}) {
		t.Fatalf("expected negated path pkg/testdata/fixture.yml to be excluded")
	}
	if MatchesPRContext(triggers, "main", "opened", []string{"README.md"}) {
		t.Fatalf("expected README.md not to match paths filter")
	}

	ignoreTriggers := WorkflowTriggers{
		PullRequest: &PullRequestTrigger{
			Enabled:        true,
			BranchesIgnore: []string{"docs/**"},
			PathsIgnore:    []string{"**/*.md", "docs/**"},
		},
	}
	if MatchesPRContext(ignoreTriggers, "docs/v1", "opened", []string{"pkg/a.go"}) {
		t.Fatalf("expected ignored branch docs/v1 not to match")
	}
	if MatchesPRContext(ignoreTriggers, "main", "opened", []string{"README.md", "docs/guide.txt"}) {
		t.Fatalf("expected all-ignored changed files not to match")
	}
	if !MatchesPRContext(ignoreTriggers, "main", "opened", []string{"README.md", "pkg/a.go"}) {
		t.Fatalf("expected mixed ignored + non-ignored files to match")
	}

	disabled := WorkflowTriggers{}
	if MatchesPRContext(disabled, "main", "opened", []string{"pkg/a.go"}) {
		t.Fatalf("expected workflow without pull_request trigger not to match")
	}
}

func TestMatchesPRContext_GlobstarSegmentBoundaryAndLengthCap(t *testing.T) {
	// "**/test.go" must NOT match mid-segment suffix "mytest.go".
	if matchActionsGlob("**/test.go", "mytest.go") {
		t.Fatalf("**/test.go must not match mytest.go")
	}
	if matchActionsGlob("a/**/b", "a/xb") {
		t.Fatalf("a/**/b must not match a/xb")
	}
	for _, tc := range []struct {
		pat, target string
		want        bool
	}{
		{"**/test.go", "test.go", true},
		{"**/test.go", "a/test.go", true},
		{"**/test.go", "a/b/test.go", true},
		{"a/**/b", "a/b", true},
		{"a/**/b", "a/x/b", true},
		{"a/**/b", "a/x/y/b", true},
		{"pkg/[a-z].go", "pkg/c.go", true},
		{"pkg/[a-z].go", "pkg/1.go", false},
	} {
		if got := matchActionsGlob(tc.pat, tc.target); got != tc.want {
			t.Fatalf("matchActionsGlob(%q, %q) = %v, want %v", tc.pat, tc.target, got, tc.want)
		}
	}

	// Patterns/targets exceeding 4096 runes must fail closed without stack overflow.
	huge := strings.Repeat("a/", 2500)
	if matchActionsGlob(huge+"*", huge+"x") {
		t.Fatalf("expected oversized glob > 4096 runes to fail closed")
	}
}

func TestParseWorkflowTriggers_InvalidAndYAMLIntegration(t *testing.T) {
	badWorkflows := []string{
		"on: 123\njobs: {}\n",
		"on: [pull_request, 42]\njobs: {}\n",
		"on:\n  pull_request: false\njobs: {}\n",
		"on:\n  workflow_dispatch: true\njobs: {}\n",
		"on:\n  workflow_dispatch:\n    inputs: [a, b]\njobs: {}\n",
	}
	for _, wf := range badWorkflows {
		rep, err := ParseRepository(map[string][]byte{".github/workflows/bad.yml": []byte(wf)}, ParseOptions{})
		if !errors.Is(err, ErrYAMLSyntax) {
			t.Fatalf("expected ErrYAMLSyntax for %q, got %v", wf, err)
		}
		if rep == nil || rep.Summary.HostedOnly != 1 {
			t.Fatalf("expected fail-closed report for %q, got %+v", wf, rep)
		}
	}

	// End-to-end: parse YAML triggers and pass ParsedJob.Triggers directly to MatchesPRContext.
	validWF := `on:
  pull_request:
    branches: [main]
    paths: ['**/parser.go']
jobs:
  test:
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    steps:
      - run: go test ./...
`
	rep, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(validWF)}, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseRepository: %v", err)
	}
	tr := rep.Jobs[0].Triggers
	if !MatchesPRContext(tr, "main", "opened", []string{"pkg/spec/parser.go"}) {
		t.Fatalf("expected parsed YAML triggers to match pkg/spec/parser.go")
	}
	if MatchesPRContext(tr, "main", "opened", []string{"myparser.go"}) {
		t.Fatalf("expected parsed YAML triggers **/parser.go not to match myparser.go")
	}
}
