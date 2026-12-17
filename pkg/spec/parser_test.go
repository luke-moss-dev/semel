package spec

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

const testDigestHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const testPinnedImg = "golang:1.26@sha256:" + testDigestHex
const testNormImg = "golang@sha256:" + testDigestHex

func TestPkgSpecPureGoImportIsolation(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	fset := token.NewFileSet()
	forbidden := []string{
		"/cmd/",
		"/internal/",
		"/pkg/notaryipc",
		"github.com/google/go-tpm",
		"net/http",
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if p == "C" {
				t.Fatalf("%s must not use cgo (import \"C\")", name)
			}
			for _, bad := range forbidden {
				if p == bad || strings.HasPrefix(p, bad+"/") || strings.Contains(p, bad) {
					t.Fatalf("%s has forbidden import %q (pkg/spec must remain pure Go and isolated)", name, p)
				}
			}
		}
	}
}

func TestParseRepository_ZeroCommentTier1A_DeterminismAndGolden(t *testing.T) {
	wfA := `name: CI
on:
  pull_request:
    branches: [main]
env:
  CGO_ENABLED: "0"
jobs:
  unit-test:
    runs-on: ubuntu-latest
    container:
      image: GOLANG:1.26@SHA256:` + strings.ToUpper(testDigestHex) + `
      options: "  --cpus=2   --memory=2g  "
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
        with:
          persist-credentials: false
          show-progress: false
          set-safe-directory: true
          fetch-depth: 1
          clean: true
      - name: Run unit tests
        run: |
          go test ./...
`
	// Equivalent workflow: digest-only lowercase image, CRLF line endings, renamed step, no checkout step.
	wfB := strings.ReplaceAll(`name: CI
on: pull_request
env:
  CGO_ENABLED: "0"
jobs:
  unit-test:
    runs-on: ubuntu-latest
    container:
      image: `+testNormImg+`
      options: "--cpus=2 --memory=2g"
    steps:
      - name: Cosmetic label change should not alter hash
        run: |
          go test ./...
`, "\n", "\r\n")

	repA, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wfA)}, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseRepository(A): %v", err)
	}
	repB, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wfB)}, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseRepository(B): %v", err)
	}

	if len(repA.Jobs) != 1 || len(repB.Jobs) != 1 {
		t.Fatalf("expected 1 job each, got %d and %d", len(repA.Jobs), len(repB.Jobs))
	}
	jA, jB := repA.Jobs[0], repB.Jobs[0]
	if jA.SecretTier != SecretTier1A || jB.SecretTier != SecretTier1A {
		t.Fatalf("expected Tier-1A, got %s (%v) and %s (%v)", jA.SecretTier, jA.Reasons, jB.SecretTier, jB.Reasons)
	}
	if jA.ImageDigest != testNormImg || jB.ImageDigest != testNormImg {
		t.Fatalf("expected normalized image %q, got %q and %q", testNormImg, jA.ImageDigest, jB.ImageDigest)
	}
	if jA.CISpecHash != jB.CISpecHash {
		t.Fatalf("expected identical ci_spec_hash:\nA: %s (%s)\nB: %s (%s)", jA.CISpecHash, string(jA.CanonicalJSON), jB.CISpecHash, string(jB.CanonicalJSON))
	}
	if jA.CheckRunName != "semel / unit-test" {
		t.Fatalf("expected CheckRunName %q, got %q", "semel / unit-test", jA.CheckRunName)
	}

	// Pin exact RFC 8785 canonical JSON layout and SHA-256 digest as a cross-OS golden vector.
	wantCanonical := `{"container":{"env":{},"image_digest":"` + testNormImg + `","options":"--cpus=2 --memory=2g"},"egress_policy":null,"env":{"CGO_ENABLED":"0"},"job_id":"unit-test","schema_version":"1","secret_tier":"Tier-1A","steps":[{"env":{},"run":"go test ./...\n","shell":"default","working_directory":"."}],"workflow_path":".github/workflows/ci.yml"}`
	if string(jA.CanonicalJSON) != wantCanonical {
		t.Fatalf("canonical JSON drift:\ngot:  %s\nwant: %s", string(jA.CanonicalJSON), wantCanonical)
	}
	sum := sha256.Sum256([]byte(wantCanonical))
	wantHash := "sha256:" + hex.EncodeToString(sum[:])
	if jA.CISpecHash != wantHash {
		t.Fatalf("ci_spec_hash = %q, want %q", jA.CISpecHash, wantHash)
	}
	if strings.Contains(string(jA.CanonicalJSON), "matrix_leg") {
		t.Fatalf("matrix_leg must be completely omitted when job has no matrix")
	}
	if repA.Summary.TotalJobs != 1 || repA.Summary.EligibleTier1A != 1 || repA.Summary.HostedOnly != 0 {
		t.Fatalf("unexpected summary: %+v", repA.Summary)
	}
}

func TestParseRepository_Tier1BPolicyAndSecretNormalization(t *testing.T) {
	wfTemplate := `on: pull_request
jobs:
  integration:
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    env:
      API_KEY: %s
    steps:
      - uses: actions/checkout@v4
      - run: echo "$API_KEY" && curl %s
`
	wfSpaces := fmt.Sprintf(wfTemplate, `"${{   secrets.STRIPE_KEY   }}"`, `"${{secrets.STRIPE_KEY}}"`)
	wfNorm := fmt.Sprintf(wfTemplate, `"${{ secrets.STRIPE_KEY }}"`, `"${{ secrets.STRIPE_KEY }}"`)

	policyUnsorted := `schema_version: 1
mode: auto
registry: ghcr.io
jobs:
  integration:
    tier: Tier-1B
    egress_policy:
      allowed_destinations:
        - "https://api.stripe.com/v1"
        - "api.github.com:443"
      secrets:
        - env_key: DB_PASS
          provider: bws
          target_destination: "db.internal:5432"
          protocol: postgres
        - env_key: STRIPE_KEY
          provider: bws
          target_destination: "https://api.stripe.com/v1"
          protocol: http-bearer
      testcontainers: true
`
	policySorted := `schema_version: 1
mode: auto
registry: ghcr.io
jobs:
  .github/workflows/ci.yml::integration:
    tier: Tier-1B
    egress_policy:
      allowed_destinations:
        - "api.github.com:443"
        - "https://api.stripe.com/v1"
      secrets:
        - env_key: DB_PASS
          provider: bws
          target_destination: "db.internal:5432"
          protocol: postgres
        - env_key: STRIPE_KEY
          provider: bws
          target_destination: "https://api.stripe.com/v1"
          protocol: http-bearer
      testcontainers: true
`

	r1, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wfSpaces)}, ParseOptions{PolicyBytes: []byte(policyUnsorted)})
	if err != nil {
		t.Fatalf("ParseRepository(1): %v", err)
	}
	r2, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wfNorm)}, ParseOptions{PolicyBytes: []byte(policySorted)})
	if err != nil {
		t.Fatalf("ParseRepository(2): %v", err)
	}

	j1, j2 := r1.Jobs[0], r2.Jobs[0]
	if j1.SecretTier != SecretTier1B || j2.SecretTier != SecretTier1B {
		t.Fatalf("expected Tier-1B, got %s (%v) and %s (%v)", j1.SecretTier, j1.Reasons, j2.SecretTier, j2.Reasons)
	}
	if j1.CISpecHash != j2.CISpecHash {
		t.Fatalf("expected identical Tier-1B ci_spec_hash despite unsorted policy and secret whitespace:\n1: %s\n2: %s", string(j1.CanonicalJSON), string(j2.CanonicalJSON))
	}
	if len(j1.EgressPolicy.AllowedDestinations) != 2 || j1.EgressPolicy.AllowedDestinations[0] != "api.github.com:443" {
		t.Fatalf("expected sorted AllowedDestinations, got %+v", j1.EgressPolicy.AllowedDestinations)
	}
	if !j1.EgressPolicy.Testcontainers {
		t.Fatalf("expected testcontainers=true")
	}
	if r1.Summary.EligibleTier1B != 1 {
		t.Fatalf("expected EligibleTier1B=1, got %+v", r1.Summary)
	}

	// Mutating egress policy must change ci_spec_hash.
	policyChanged := strings.ReplaceAll(policySorted, "testcontainers: true", "testcontainers: false")
	r3, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wfNorm)}, ParseOptions{PolicyBytes: []byte(policyChanged)})
	if err != nil {
		t.Fatalf("ParseRepository(3): %v", err)
	}
	if r3.Jobs[0].CISpecHash == j1.CISpecHash {
		t.Fatalf("expected ci_spec_hash to change when policy testcontainers flag changes")
	}
}

func TestParseRepository_PolicyOptInOptOutAndDispatchMode(t *testing.T) {
	wf := `on:
  pull_request:
jobs:
  listed:
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    steps:
      - run: go test ./...
  unlisted:
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    steps:
      - run: go vet ./...
  opted-out:
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    steps:
      - run: echo flaky
`
	policy := `schema_version: 1
mode: explicit
fallback_mode: dispatch
jobs:
  listed:
    tier: Tier-1A
  opted-out:
    opt_out: true
`
	rep, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf)}, ParseOptions{PolicyBytes: []byte(policy)})
	if err != nil {
		t.Fatalf("ParseRepository: %v", err)
	}
	byID := map[string]ParsedJob{}
	for _, j := range rep.Jobs {
		byID[j.JobID] = j
	}
	assertHasReason(t, byID["listed"], ReasonDispatchContractMissing)
	assertHasReason(t, byID["unlisted"], ReasonPolicyExplicitUnlisted)
	assertHasReason(t, byID["opted-out"], ReasonPolicyOptOut)

	// Adding a dedicated dispatch_workflow with all 5 required inputs satisfies dispatch mode.
	dispatchWF := `on:
  workflow_dispatch:
    inputs:
      pr_head_sha:
        required: true
      job_id:
        required: true
      matrix_leg:
        required: false
      ci_spec_hash:
        required: true
      run_nonce:
        required: true
jobs:
  fallback:
    runs-on: ubuntu-latest
    steps:
      - run: echo fallback
`
	policyWithDispatch := policy + "dispatch_workflow: .github/workflows/semel-fallback.yml\n"
	rep2, err := ParseRepository(map[string][]byte{
		".github/workflows/ci.yml":             []byte(wf),
		".github/workflows/semel-fallback.yml": []byte(dispatchWF),
	}, ParseOptions{PolicyBytes: []byte(policyWithDispatch)})
	if err != nil {
		t.Fatalf("ParseRepository(dispatch): %v", err)
	}
	for _, j := range rep2.Jobs {
		if j.WorkflowPath == ".github/workflows/ci.yml" && j.JobID == "listed" {
			if j.SecretTier != SecretTier1A {
				t.Fatalf("expected listed job to be Tier-1A with valid dispatch_workflow, got %s (%v)", j.SecretTier, j.Reasons)
			}
		}
	}
}

func TestParseRepository_StaticMatrixAndLimit(t *testing.T) {
	wf := `on: pull_request
jobs:
  test:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        os: [ubuntu, alpine]
        go: ["1.26", "1.27"]
        exclude:
          - os: alpine
            go: "1.26"
        include:
          - os: ubuntu
            go: "1.27"
            race: "-race"
          - os: debian
            go: "1.27"
            race: "-v"
    container: ` + testPinnedImg + `
    env:
      TARGET_OS: ${{ matrix.os }}
    steps:
      - uses: actions/checkout@v4
      - run: go test ${{ matrix.race }} -tags=${{ matrix.go }} ./...
`
	rep, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf)}, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseRepository: %v", err)
	}
	// 2x2=4 base - 1 excluded = 3 base (1 augmented with race=-race) + 1 appended = 4 legs.
	if len(rep.Jobs) != 4 {
		t.Fatalf("expected 4 matrix legs, got %d", len(rep.Jobs))
	}

	seenHashes := map[string]struct{}{}
	seenNames := map[string]struct{}{}
	for _, j := range rep.Jobs {
		if j.SecretTier != SecretTier1A {
			t.Fatalf("expected Tier-1A on leg %q, got %s (%v)", j.MatrixLabel, j.SecretTier, j.Reasons)
		}
		if _, dup := seenHashes[j.CISpecHash]; dup {
			t.Fatalf("duplicate ci_spec_hash across matrix legs: %s", j.CISpecHash)
		}
		seenHashes[j.CISpecHash] = struct{}{}
		if _, dup := seenNames[j.CheckRunName]; dup {
			t.Fatalf("duplicate CheckRunName across matrix legs: %s", j.CheckRunName)
		}
		seenNames[j.CheckRunName] = struct{}{}
	}

	if rep.Jobs[0].MatrixLabel != "go=1.26, os=ubuntu" {
		t.Fatalf("unexpected first matrix label: %q", rep.Jobs[0].MatrixLabel)
	}
	if rep.Jobs[1].MatrixLabel != "go=1.27, os=ubuntu, race=-race" {
		t.Fatalf("unexpected augmented matrix label: %q", rep.Jobs[1].MatrixLabel)
	}
	if rep.Jobs[3].MatrixLabel != "go=1.27, os=debian, race=-v" {
		t.Fatalf("unexpected appended matrix label: %q", rep.Jobs[3].MatrixLabel)
	}
	if rep.Jobs[1].CheckRunName != "semel / test (go=1.27, os=ubuntu, race=-race)" {
		t.Fatalf("unexpected CheckRunName: %q", rep.Jobs[1].CheckRunName)
	}

	// Verify 257-leg matrix fails closed with MATRIX_LIMIT_EXCEEDED without OOM.
	var items []string
	for i := 0; i < 257; i++ {
		items = append(items, fmt.Sprintf("v%d", i))
	}
	bigWF := "on: pull_request\njobs:\n  huge:\n    container: " + testPinnedImg + "\n    strategy:\n      matrix:\n        item: [" + strings.Join(items, ", ") + "]\n    steps:\n      - run: echo ${{ matrix.item }}\n"
	bigRep, err := ParseRepository(map[string][]byte{".github/workflows/big.yml": []byte(bigWF)}, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseRepository(257): %v", err)
	}
	if len(bigRep.Jobs) != 1 {
		t.Fatalf("expected 1 fail-closed job entry for 257-leg matrix, got %d", len(bigRep.Jobs))
	}
	assertHasReason(t, bigRep.Jobs[0], ReasonMatrixLimitExceeded)

	// Exact 256-leg boundary must succeed.
	items256 := items[:256]
	ok256WF := "on: pull_request\njobs:\n  max:\n    container: " + testPinnedImg + "\n    strategy:\n      matrix:\n        item: [" + strings.Join(items256, ", ") + "]\n    steps:\n      - run: echo ${{ matrix.item }}\n"
	ok256Rep, err := ParseRepository(map[string][]byte{".github/workflows/max.yml": []byte(ok256WF)}, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseRepository(256): %v", err)
	}
	if len(ok256Rep.Jobs) != 256 || ok256Rep.Summary.EligibleTier1A != 256 {
		t.Fatalf("expected 256 Tier-1A legs, got total=%d tier1a=%d", len(ok256Rep.Jobs), ok256Rep.Summary.EligibleTier1A)
	}

	// Strict typed JSON equality on exclude: string "1" must not exclude int 1.
	typedWF := `on: pull_request
jobs:
  typed:
    container: ` + testPinnedImg + `
    strategy:
      matrix:
        n: [1, "1"]
        exclude:
          - n: "1"
    steps:
      - run: echo ${{ matrix.n }}
`
	typedRep, err := ParseRepository(map[string][]byte{".github/workflows/typed.yml": []byte(typedWF)}, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseRepository(typed): %v", err)
	}
	if len(typedRep.Jobs) != 1 || typedRep.Jobs[0].SecretTier != SecretTier1A {
		t.Fatalf("expected 1 surviving integer leg, got %+v", typedRep.Jobs)
	}
	if _, isInt := typedRep.Jobs[0].MatrixLeg["n"].(int64); !isInt {
		t.Fatalf("expected surviving leg n to be int64(1), got %T (%v)", typedRep.Jobs[0].MatrixLeg["n"], typedRep.Jobs[0].MatrixLeg["n"])
	}

	// Include-only matrix (no base dimensions).
	incOnlyWF := `on: pull_request
jobs:
  inc:
    container: ` + testPinnedImg + `
    strategy:
      matrix:
        include:
          - arch: amd64
          - arch: arm64
    steps:
      - run: echo ${{ matrix.arch }}
`
	incRep, err := ParseRepository(map[string][]byte{".github/workflows/inc.yml": []byte(incOnlyWF)}, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseRepository(include-only): %v", err)
	}
	if len(incRep.Jobs) != 2 || incRep.Jobs[0].MatrixLabel != "arch=amd64" || incRep.Jobs[1].MatrixLabel != "arch=arm64" {
		t.Fatalf("unexpected include-only legs: %+v", incRep.Jobs)
	}
}

func TestParseRepository_DefaultsAndEnvPrecedence(t *testing.T) {
	wf := `on: pull_request
env:
  SHARED: from-wf
  WF_ONLY: keep
defaults:
  run:
    shell: sh
    working-directory: services/api
jobs:
  build:
    container:
      image: ` + testPinnedImg + `
      env:
        CTR: "1"
    env:
      SHARED: from-job
    defaults:
      run:
        working-directory: ./pkg/spec/
    steps:
      - run: go test ./...
      - shell: bash
        working-directory: cmd/semel
        env:
          STEP_VAR: yes
        run: go vet ./...
`
	rep, err := ParseRepository(map[string][]byte{".github/workflows/prec.yml": []byte(wf)}, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseRepository: %v", err)
	}
	j := rep.Jobs[0]
	if j.SecretTier != SecretTier1A {
		t.Fatalf("expected Tier-1A, got %s (%v)", j.SecretTier, j.Reasons)
	}
	got := string(j.CanonicalJSON)
	for _, wantSub := range []string{
		`"env":{"SHARED":"from-job","WF_ONLY":"keep"}`,
		`"container":{"env":{"CTR":"1"},`,
		`{"env":{},"run":"go test ./...","shell":"sh","working_directory":"pkg/spec"}`,
		`{"env":{"STEP_VAR":"yes"},"run":"go vet ./...","shell":"bash","working_directory":"cmd/semel"}`,
	} {
		if !strings.Contains(got, wantSub) {
			t.Fatalf("canonical JSON missing %s:\n%s", wantSub, got)
		}
	}
}

func TestParseRepository_AllHostedOnlyUnsupportedConstructs(t *testing.T) {
	wf := `on: pull_request
jobs:
  no-container:
    runs-on: ubuntu-latest
    steps:
      - run: go test ./...
  unpinned-container:
    runs-on: ubuntu-latest
    container: golang:1.26
    steps:
      - run: go test ./...
  docker-sock-vol:
    runs-on: ubuntu-latest
    container:
      image: ` + testPinnedImg + `
      volumes:
        - /var/run/docker.sock:/var/run/docker.sock
    steps:
      - run: go test ./...
  docker-sock-opt:
    runs-on: ubuntu-latest
    container:
      image: ` + testPinnedImg + `
      options: -v /var/run/docker.sock:/var/run/docker.sock
    steps:
      - run: go test ./...
  host-volume:
    runs-on: ubuntu-latest
    container:
      image: ` + testPinnedImg + `
      volumes:
        - /tmp/cache:/cache
    steps:
      - run: go test ./...
  opt-volume:
    runs-on: ubuntu-latest
    container:
      image: ` + testPinnedImg + `
      options: --mount type=bind,src=/tmp,dst=/tmp
    steps:
      - run: go test ./...
  ports-field:
    runs-on: ubuntu-latest
    container:
      image: ` + testPinnedImg + `
      ports:
        - 8080:8080
    steps:
      - run: go test ./...
  creds-field:
    runs-on: ubuntu-latest
    container:
      image: ` + testPinnedImg + `
      credentials:
        username: user
        password: pw
    steps:
      - run: go test ./...
  uses-action:
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/setup-go@v5
      - run: go test ./...
  uses-cache:
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/cache@v4
        with:
          path: ~/.cache
          key: test-cache
          fail-on-cache-miss: true
      - run: go test ./...
  reusable:
    uses: org/repo/.github/workflows/reusable.yml@main
  with-services:
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    services:
      postgres:
        image: postgres:16
    steps:
      - run: go test ./...
  dynamic-matrix:
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    strategy:
      matrix: ${{ fromJSON(needs.prep.outputs.matrix) }}
    steps:
      - run: go test ./...
  dynamic-if:
    runs-on: ubuntu-latest
    if: github.event_name == 'pull_request'
    container: ` + testPinnedImg + `
    steps:
      - run: go test ./...
  dynamic-expr:
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    steps:
      - run: echo ${{ github.ref }}
  second-checkout:
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/checkout@v4
      - uses: actions/checkout@v4
      - run: go test ./...
  trailing-checkout:
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    steps:
      - run: echo first
      - uses: actions/checkout@v4
  non-default-checkout:
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          repository: other/repo
      - run: go test ./...
  undeclared-secret:
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    env:
      TOKEN: ${{ secrets.MY_SECRET }}
    steps:
      - run: echo hi
`
	rep, err := ParseRepository(map[string][]byte{".github/workflows/all.yml": []byte(wf)}, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseRepository: %v", err)
	}

	byID := map[string]ParsedJob{}
	for _, j := range rep.Jobs {
		byID[j.JobID] = j
		if j.SecretTier != SecretTierHostedOnly {
			t.Fatalf("job %q should be Hosted-Only, got %s", j.JobID, j.SecretTier)
		}
		if j.CheckRunName != "" {
			t.Fatalf("Hosted-Only job %q must have empty CheckRunName, got %q", j.JobID, j.CheckRunName)
		}
		if j.CISpecHash != "" {
			t.Fatalf("Hosted-Only job %q must have empty CISpecHash, got %q", j.JobID, j.CISpecHash)
		}
	}

	expected := map[string]string{
		"no-container":         ReasonContainerMissing,
		"unpinned-container":   ReasonContainerUnpinned,
		"docker-sock-vol":      ReasonContainerDockerSock,
		"docker-sock-opt":      ReasonContainerDockerSock,
		"host-volume":          ReasonContainerHostVolume,
		"opt-volume":           ReasonContainerHostVolume,
		"ports-field":          ReasonContainerPortsUnsupported,
		"creds-field":          ReasonContainerCredentialsUnsupported,
		"uses-action":          ReasonUnsupportedUsesAction,
		"uses-cache":           ReasonActionsCacheUnsupported,
		"reusable":             ReasonReusableWorkflowUnsupported,
		"with-services":        ReasonServicesUnsupported,
		"dynamic-matrix":       ReasonDynamicMatrixUnsupported,
		"dynamic-if":           ReasonDynamicExpressionUnsupported,
		"dynamic-expr":         ReasonDynamicExpressionUnsupported,
		"second-checkout":      ReasonNonDefaultCheckout,
		"trailing-checkout":    ReasonNonDefaultCheckout,
		"non-default-checkout": ReasonNonDefaultCheckout,
		"undeclared-secret":    ReasonUnconfiguredSecret,
	}
	for jobID, wantReason := range expected {
		assertHasReason(t, byID[jobID], wantReason)
	}
}

func TestParseRepository_CrossWorkflowJobCollisionDisambiguation(t *testing.T) {
	wf := `on: pull_request
jobs:
  test:
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    steps:
      - run: go test ./...
`
	rep, err := ParseRepository(map[string][]byte{
		".github/workflows/ci.yml":   []byte(wf),
		".github/workflows/lint.yml": []byte(wf),
	}, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseRepository: %v", err)
	}
	if len(rep.Jobs) != 2 {
		t.Fatalf("expected 2 jobs, got %d", len(rep.Jobs))
	}
	if rep.Jobs[0].CheckRunName != "semel / ci / test" {
		t.Fatalf("expected %q, got %q", "semel / ci / test", rep.Jobs[0].CheckRunName)
	}
	if rep.Jobs[1].CheckRunName != "semel / lint / test" {
		t.Fatalf("expected %q, got %q", "semel / lint / test", rep.Jobs[1].CheckRunName)
	}
	if rep.Jobs[0].CISpecHash == rep.Jobs[1].CISpecHash {
		t.Fatalf("expected distinct ci_spec_hash for different workflow paths")
	}
}

func TestParseRepository_MalformedAndHostileYAML(t *testing.T) {
	t.Run("bad_yaml_syntax", func(t *testing.T) {
		rep, err := ParseRepository(map[string][]byte{
			".github/workflows/bad.yml": []byte("jobs:\n  test: [unclosed"),
		}, ParseOptions{})
		if !errors.Is(err, ErrYAMLSyntax) {
			t.Fatalf("expected ErrYAMLSyntax, got %v", err)
		}
		if rep == nil || rep.Summary.HostedOnly != 1 || rep.Summary.ReasonCounts[ReasonYAMLSyntaxError] != 1 {
			t.Fatalf("expected fail-closed report with YAML_SYNTAX_ERROR, got %+v", rep)
		}
	})

	t.Run("duplicate_yaml_keys", func(t *testing.T) {
		dup := "on: pull_request\njobs:\n  test:\n    container: " + testPinnedImg + "\n    steps:\n      - run: echo 1\n  test:\n    container: " + testPinnedImg + "\n    steps:\n      - run: echo 2\n"
		rep, err := ParseRepository(map[string][]byte{".github/workflows/dup.yml": []byte(dup)}, ParseOptions{})
		if !errors.Is(err, ErrYAMLSyntax) {
			t.Fatalf("expected ErrYAMLSyntax for duplicate key, got %v", err)
		}
		if rep == nil || rep.Summary.ReasonCounts[ReasonYAMLSyntaxError] == 0 {
			t.Fatalf("expected fail-closed report, got %+v", rep)
		}
	})

	t.Run("alias_bomb_rejected", func(t *testing.T) {
		bomb := `a: &a ["x","x","x","x","x","x","x","x","x","x"]
b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]
c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]
d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]
e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]
`
		rep, err := ParseRepository(map[string][]byte{".github/workflows/bomb.yml": []byte(bomb)}, ParseOptions{})
		if !errors.Is(err, ErrYAMLSyntax) {
			t.Fatalf("expected ErrYAMLSyntax for alias bomb, got %v", err)
		}
		if rep == nil || rep.Summary.HostedOnly != 1 {
			t.Fatalf("expected fail-closed report, got %+v", rep)
		}
	})

	t.Run("deep_nesting_rejected", func(t *testing.T) {
		var b strings.Builder
		for i := 0; i < 80; i++ {
			b.WriteString(strings.Repeat("  ", i))
			b.WriteString("k:\n")
		}
		rep, err := ParseRepository(map[string][]byte{".github/workflows/deep.yml": []byte(b.String())}, ParseOptions{})
		if !errors.Is(err, ErrYAMLSyntax) {
			t.Fatalf("expected ErrYAMLSyntax for deep nesting, got %v", err)
		}
		if rep == nil || rep.Summary.HostedOnly != 1 {
			t.Fatalf("expected fail-closed report, got %+v", rep)
		}
	})

	t.Run("file_exceeds_512kib", func(t *testing.T) {
		oversized := make([]byte, MaxFileBytes+1)
		for i := range oversized {
			oversized[i] = ' '
		}
		rep, err := ParseRepository(map[string][]byte{".github/workflows/big.yml": oversized}, ParseOptions{})
		if !errors.Is(err, ErrInputLimit) {
			t.Fatalf("expected ErrInputLimit, got %v", err)
		}
		if rep == nil || rep.Summary.HostedOnly != 1 {
			t.Fatalf("expected fail-closed report, got %+v", rep)
		}
	})

	t.Run("more_than_64_workflow_files", func(t *testing.T) {
		wfs := make(map[string][]byte, MaxWorkflowFiles+1)
		for i := 0; i <= MaxWorkflowFiles; i++ {
			wfs[fmt.Sprintf(".github/workflows/wf-%02d.yml", i)] = []byte("on: pull_request\njobs: {}\n")
		}
		rep, err := ParseRepository(wfs, ParseOptions{})
		if !errors.Is(err, ErrInputLimit) {
			t.Fatalf("expected ErrInputLimit for 65 files, got %v", err)
		}
		if rep == nil || rep.Summary.HostedOnly != 1 {
			t.Fatalf("expected fail-closed report, got %+v", rep)
		}
	})

	t.Run("invalid_policy_schema_unknown_field", func(t *testing.T) {
		wf := "on: pull_request\njobs:\n  test:\n    container: " + testPinnedImg + "\n    steps:\n      - run: echo ok\n"
		badPolicy := "schema_version: 1\nunknown_knob: true\n"
		rep, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf)}, ParseOptions{PolicyBytes: []byte(badPolicy)})
		if !errors.Is(err, ErrPolicySchema) {
			t.Fatalf("expected ErrPolicySchema, got %v", err)
		}
		if rep == nil || rep.Summary.HostedOnly != 1 || rep.Summary.ReasonCounts[ReasonPolicySchemaError] != 1 {
			t.Fatalf("expected fail-closed Hosted-Only report with POLICY_SCHEMA_ERROR, got %+v", rep)
		}
	})
}

func TestInspectTrustRoots(t *testing.T) {
	samplePEM := "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE1234567890abcdef1234567890ab\ncdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab\n-----END PUBLIC KEY-----\n"

	t.Run("missing", func(t *testing.T) {
		r := InspectTrustRoots(nil, false)
		if r.Status != TrustRootsStatusMissing {
			t.Fatalf("got %s, want missing", r.Status)
		}
	})

	t.Run("empty_devices", func(t *testing.T) {
		raw := []byte("schema_version: 1\norganization: acme-corp\ndevices: []\n")
		r := InspectTrustRoots(raw, true)
		if r.Status != TrustRootsStatusEmpty || r.Organization != "acme-corp" {
			t.Fatalf("got %+v, want empty", r)
		}
	})

	t.Run("ready_active_and_revoked", func(t *testing.T) {
		raw := fmt.Sprintf(`schema_version: 1
organization: acme-corp
devices:
  - device_id: dev_0195a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b
    root_key_fingerprint: sha256:%s
    public_key_pem: |
      %s
    hardware_backend: apple_secure_enclave
    github_user_id: 42
    github_login: maya_acme
    status: active
    enrolled_at: 2026-12-17T10:00:00Z
  - device_id: dev_0195a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5c
    root_key_fingerprint: sha256:%s
    public_key_pem: |
      %s
    hardware_backend: linux_tpm2
    github_user_id: 43
    github_login: old-laptop
    status: revoked
    enrolled_at: 2026-12-01T10:00:00Z
    revoked_at: 2026-12-10T10:00:00Z
    revocation_reason: laptop retired
`, strings.Repeat("a", 64), strings.ReplaceAll(strings.TrimSpace(samplePEM), "\n", "\n      "), strings.Repeat("b", 64), strings.ReplaceAll(strings.TrimSpace(samplePEM), "\n", "\n      "))

		r := InspectTrustRoots([]byte(raw), true)
		if r.Status != TrustRootsStatusReady || r.ActiveDevices != 1 || r.RevokedDevices != 1 || r.TotalDevices != 2 {
			t.Fatalf("unexpected readiness: %+v", r)
		}
	})

	t.Run("invalid_duplicate_fingerprint", func(t *testing.T) {
		fp := strings.Repeat("a", 64)
		raw := fmt.Sprintf(`schema_version: 1
organization: acme-corp
devices:
  - device_id: dev_0195a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b
    root_key_fingerprint: sha256:%s
    public_key_pem: |
      %s
    hardware_backend: apple_secure_enclave
    github_user_id: 42
    github_login: maya
    status: active
    enrolled_at: 2026-12-17T10:00:00Z
  - device_id: dev_0195a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5c
    root_key_fingerprint: sha256:%s
    public_key_pem: |
      %s
    hardware_backend: apple_secure_enclave
    github_user_id: 42
    github_login: maya
    status: active
    enrolled_at: 2026-12-17T10:00:00Z
`, fp, strings.ReplaceAll(strings.TrimSpace(samplePEM), "\n", "\n      "), fp, strings.ReplaceAll(strings.TrimSpace(samplePEM), "\n", "\n      "))

		r := InspectTrustRoots([]byte(raw), true)
		if r.Status != TrustRootsStatusInvalid || !strings.Contains(r.Error, "duplicate root_key_fingerprint") {
			t.Fatalf("expected invalid duplicate fingerprint, got %+v", r)
		}
	})

	t.Run("invalid_revoked_missing_revoked_at", func(t *testing.T) {
		raw := fmt.Sprintf(`schema_version: 1
organization: acme-corp
devices:
  - device_id: dev_0195a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b
    root_key_fingerprint: sha256:%s
    public_key_pem: |
      %s
    hardware_backend: apple_secure_enclave
    github_user_id: 42
    github_login: maya
    status: revoked
    enrolled_at: 2026-12-17T10:00:00Z
`, strings.Repeat("c", 64), strings.ReplaceAll(strings.TrimSpace(samplePEM), "\n", "\n      "))

		r := InspectTrustRoots([]byte(raw), true)
		if r.Status != TrustRootsStatusInvalid {
			t.Fatalf("expected invalid when status=revoked omits revoked_at, got %+v", r)
		}
	})

	t.Run("invalid_duplicate_device_id", func(t *testing.T) {
		raw := fmt.Sprintf(`schema_version: 1
organization: acme-corp
devices:
  - device_id: dev_0195a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b
    root_key_fingerprint: sha256:%s
    public_key_pem: |
      %s
    hardware_backend: apple_secure_enclave
    github_user_id: 42
    github_login: maya
    status: active
    enrolled_at: 2026-12-17T10:00:00Z
  - device_id: dev_0195a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b
    root_key_fingerprint: sha256:%s
    public_key_pem: |
      %s
    hardware_backend: linux_tpm2
    github_user_id: 43
    github_login: alex
    status: active
    enrolled_at: 2026-12-17T10:00:00Z
`, strings.Repeat("a", 64), strings.ReplaceAll(strings.TrimSpace(samplePEM), "\n", "\n      "), strings.Repeat("b", 64), strings.ReplaceAll(strings.TrimSpace(samplePEM), "\n", "\n      "))

		r := InspectTrustRoots([]byte(raw), true)
		if r.Status != TrustRootsStatusInvalid || !strings.Contains(r.Error, "duplicate device_id") {
			t.Fatalf("expected invalid duplicate device_id, got %+v", r)
		}
	})
}

func TestParseRepository_SecurityHardeningRegressions(t *testing.T) {
	t.Run("empty_container_string_and_unclosed_expressions_fail_closed", func(t *testing.T) {
		wf := `on: pull_request
jobs:
  empty-str:
    runs-on: ubuntu-latest
    container: ""
    steps:
      - run: echo ok
  ws-str:
    runs-on: ubuntu-latest
    container: "   "
    steps:
      - run: echo ok
  unclosed-container:
    runs-on: ubuntu-latest
    container: "evil${{"
    steps:
      - run: echo ok
  unclosed-run-secret:
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    steps:
      - run: "echo ${{ secrets.X"
`
		rep, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf)}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}
		byID := map[string]ParsedJob{}
		for _, j := range rep.Jobs {
			byID[j.JobID] = j
		}
		assertHasReason(t, byID["empty-str"], ReasonContainerMissing)
		assertHasReason(t, byID["ws-str"], ReasonContainerMissing)
		assertHasReason(t, byID["unclosed-container"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["unclosed-run-secret"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["unclosed-run-secret"], ReasonUnconfiguredSecret)
	})

	t.Run("case_insensitive_secrets_quote_escape_checkout_with_and_workflow_env", func(t *testing.T) {
		wf := `on: pull_request
env:
  WF_MAT: ${{ matrix.v }}
jobs:
  upper-secret:
    container: ` + testPinnedImg + `
    steps:
      - run: echo ${{ SECRETS.TOKEN }}
  standalone-secrets:
    container: ` + testPinnedImg + `
    steps:
      - run: echo ${{ toJSON(secrets) }}
  quoted-braces-secret:
    container: ` + testPinnedImg + `
    steps:
      - run: echo ${{ '}}' && secrets.LEAK }}
  escaped-quote-braces-secret:
    container: ` + testPinnedImg + `
    steps:
      - run: echo ${{ '''}}' && secrets.LEAK2 }}
  checkout-with-secret:
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/checkout@v4
        with:
          token: ${{ secrets.PAT }}
      - run: go test ./...
  wf-env-no-matrix-sub:
    strategy:
      matrix:
        v: ["1"]
    container: ` + testPinnedImg + `
    steps:
      - run: echo ok
`
		rep, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf)}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}
		byID := map[string]ParsedJob{}
		for _, j := range rep.Jobs {
			byID[j.JobID] = j
		}
		assertHasReason(t, byID["upper-secret"], ReasonUnconfiguredSecret)
		assertHasReason(t, byID["standalone-secrets"], ReasonUnconfiguredSecret)
		assertHasReason(t, byID["standalone-secrets"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["quoted-braces-secret"], ReasonUnconfiguredSecret)
		assertHasReason(t, byID["escaped-quote-braces-secret"], ReasonUnconfiguredSecret)
		assertHasReason(t, byID["checkout-with-secret"], ReasonNonDefaultCheckout)
		assertHasReason(t, byID["checkout-with-secret"], ReasonUnconfiguredSecret)
		assertHasReason(t, byID["wf-env-no-matrix-sub"], ReasonDynamicExpressionUnsupported)
	})

	t.Run("malformed_job_and_step_structures_propagate_ErrYAMLSyntax", func(t *testing.T) {
		cases := []struct {
			name string
			wf   string
		}{
			{"steps_non_sequence", "on: pull_request\njobs:\n  t:\n    container: " + testPinnedImg + "\n    steps: not-a-list\n"},
			{"step_non_mapping", "on: pull_request\njobs:\n  t:\n    container: " + testPinnedImg + "\n    steps:\n      - not-a-map\n"},
			{"step_run_non_scalar", "on: pull_request\njobs:\n  t:\n    container: " + testPinnedImg + "\n    steps:\n      - run: [a, b]\n"},
			{"job_env_non_mapping", "on: pull_request\njobs:\n  t:\n    container: " + testPinnedImg + "\n    env: [a, b]\n    steps:\n      - run: echo hi\n"},
			{"job_defaults_non_mapping", "on: pull_request\njobs:\n  t:\n    container: " + testPinnedImg + "\n    defaults: nope\n    steps:\n      - run: echo hi\n"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rep, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(tc.wf)}, ParseOptions{})
				if !errors.Is(err, ErrYAMLSyntax) {
					t.Fatalf("%s: expected ErrYAMLSyntax, got %v", tc.name, err)
				}
				if rep == nil || len(rep.Jobs) != 1 {
					t.Fatalf("%s: expected 1 fail-closed job, got %+v", tc.name, rep)
				}
				assertHasReason(t, rep.Jobs[0], ReasonYAMLSyntaxError)
			})
		}
	})

	t.Run("duplicate_normalized_workflow_paths_and_syntax_failed_isolation", func(t *testing.T) {
		validWF := "on: pull_request\njobs:\n  test:\n    container: " + testPinnedImg + "\n    steps:\n      - run: echo 1\n"
		// Duplicate normalized paths must deterministically fail closed without picking a random winner.
		rep, err := ParseRepository(map[string][]byte{
			".github/workflows/ci.yml":   []byte(validWF),
			"./.github/workflows/ci.yml": []byte(validWF),
		}, ParseOptions{})
		if !errors.Is(err, ErrYAMLSyntax) {
			t.Fatalf("expected ErrYAMLSyntax for duplicate normalized path, got %v", err)
		}
		if rep.Summary.EligibleTier1A != 0 || rep.Summary.HostedOnly != 1 {
			t.Fatalf("duplicate normalized path must fail closed, got %+v", rep.Summary)
		}
		assertHasReason(t, rep.Jobs[0], ReasonYAMLSyntaxError)

		// A syntax-failed workflow with partial JobOrder must not cause false collisions for valid workflows.
		badSibling := "on: pull_request\njobs:\n  test:\n    container: " + testPinnedImg + "\n  broken: 123\n"
		rep2, err2 := ParseRepository(map[string][]byte{
			".github/workflows/ci.yml":  []byte(validWF),
			".github/workflows/bad.yml": []byte(badSibling),
		}, ParseOptions{})
		if !errors.Is(err2, ErrYAMLSyntax) {
			t.Fatalf("expected ErrYAMLSyntax for bad sibling, got %v", err2)
		}
		for _, j := range rep2.Jobs {
			if j.WorkflowPath == ".github/workflows/ci.yml" && j.CheckRunName != "semel / test" {
				t.Fatalf("syntax-failed sibling leaked into wfCountByJobID: got CheckRunName %q", j.CheckRunName)
			}
		}
	})

	t.Run("container_options_hardening", func(t *testing.T) {
		cases := []struct {
			name   string
			opts   string
			reason string
		}{
			{"port_short_space", "-p 8080:8080", ReasonContainerPortsUnsupported},
			{"port_attached", "-p8080:8080", ReasonContainerPortsUnsupported},
			{"combined_Pv_port", "-Pv", ReasonContainerPortsUnsupported},
			{"combined_Pv_vol", "-Pv", ReasonContainerHostVolume},
			{"volumes_from", "--volumes-from other", ReasonContainerHostVolume},
			{"privileged", "--privileged", ReasonContainerHostVolume},
			{"device", "--device /dev/kvm", ReasonContainerHostVolume},
			{"cap_add", "--cap-add=SYS_ADMIN", ReasonContainerHostVolume},
			{"network_host_eq", "--network=host", ReasonContainerHostVolume},
			{"net_host_space", "--net host", ReasonContainerHostVolume},
			{"pid_host", "--pid=host", ReasonContainerHostVolume},
			{"ipc_host", "--ipc=host", ReasonContainerHostVolume},
			{"security_opt", "--security-opt seccomp=unconfined", ReasonContainerHostVolume},
			{"env_file", "--env-file .env", ReasonContainerHostVolume},
			{"device_docker_sock", "--device /var/run/docker.sock", ReasonContainerDockerSock},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				wf := "on: pull_request\njobs:\n  t:\n    container:\n      image: " + testPinnedImg + "\n      options: " + fmt.Sprintf("%q", tc.opts) + "\n    steps:\n      - run: echo ok\n"
				rep, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf)}, ParseOptions{})
				if err != nil {
					t.Fatalf("ParseRepository(%s): %v", tc.name, err)
				}
				assertHasReason(t, rep.Jobs[0], tc.reason)
			})
		}
	})

	t.Run("if_false_continue_on_error_runs_on_and_step_checks", func(t *testing.T) {
		wf := `on: pull_request
jobs:
  if-true-ok:
    if: ${{ true }}
    continue-on-error: false
    runs-on: [ubuntu-latest]
    container: ` + testPinnedImg + `
    steps:
      - if: true
        continue-on-error: false
        run: echo ok
  if-false-rejected:
    if: false
    container: ` + testPinnedImg + `
    steps:
      - run: echo never
  step-if-dynamic:
    container: ` + testPinnedImg + `
    steps:
      - if: ${{ always() }}
        run: echo dyn
  job-coe-true:
    continue-on-error: true
    container: ` + testPinnedImg + `
    steps:
      - run: echo ok
  step-coe-expr:
    container: ` + testPinnedImg + `
    steps:
      - continue-on-error: ${{ vars.ALLOW }}
        run: echo ok
  runs-on-expr:
    runs-on: ${{ vars.RUNNER }}
    container: ` + testPinnedImg + `
    steps:
      - run: echo ok
  runs-on-secret:
    runs-on:
      - ubuntu-latest
      - ${{ secrets.RUNNER_LABEL }}
    container: ` + testPinnedImg + `
    steps:
      - run: echo ok
  checkout-fetch-depth-0:
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - run: echo ok
  checkout-clean-false:
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/checkout@v4
        with:
          clean: false
      - run: echo ok
`
		rep, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf)}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}
		byID := map[string]ParsedJob{}
		for _, j := range rep.Jobs {
			byID[j.JobID] = j
		}
		if byID["if-true-ok"].SecretTier != SecretTier1A {
			t.Fatalf("expected if-true-ok to be Tier-1A, got %s (%v)", byID["if-true-ok"].SecretTier, byID["if-true-ok"].Reasons)
		}
		assertHasReason(t, byID["if-false-rejected"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["step-if-dynamic"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["job-coe-true"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["step-coe-expr"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["runs-on-expr"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["runs-on-secret"], ReasonUnconfiguredSecret)
		assertHasReason(t, byID["checkout-fetch-depth-0"], ReasonNonDefaultCheckout)
		assertHasReason(t, byID["checkout-clean-false"], ReasonNonDefaultCheckout)
	})

	t.Run("dispatch_mode_edge_cases_and_same_stem_check_run_names", func(t *testing.T) {
		origWith5 := `on:
  pull_request:
  workflow_dispatch:
    inputs:
      pr_head_sha: {}
      job_id: {}
      matrix_leg: {}
      ci_spec_hash: {}
      run_nonce: {}
jobs:
  test:
    container: ` + testPinnedImg + `
    steps:
      - run: go test ./...
`
		origWith4 := `on:
  pull_request:
  workflow_dispatch:
    inputs:
      pr_head_sha: {}
      job_id: {}
      matrix_leg: {}
      ci_spec_hash: {}
jobs:
  test:
    container: ` + testPinnedImg + `
    steps:
      - run: go test ./...
`
		// 1. Originating workflow with 5 inputs succeeds when dispatch_workflow is omitted.
		rep5, err := ParseRepository(
			map[string][]byte{".github/workflows/ci.yml": []byte(origWith5)},
			ParseOptions{PolicyBytes: []byte("schema_version: 1\nfallback_mode: dispatch\n")},
		)
		if err != nil || rep5.Jobs[0].SecretTier != SecretTier1A {
			t.Fatalf("expected Tier-1A with originating 5-input dispatch, got err=%v job=%+v", err, rep5.Jobs[0])
		}

		// 2. Originating workflow with only 4 of 5 inputs fails with DISPATCH_CONTRACT_MISSING.
		rep4, err := ParseRepository(
			map[string][]byte{".github/workflows/ci.yml": []byte(origWith4)},
			ParseOptions{PolicyBytes: []byte("schema_version: 1\nfallback_mode: dispatch\n")},
		)
		if err != nil {
			t.Fatalf("ParseRepository(4-of-5): %v", err)
		}
		assertHasReason(t, rep4.Jobs[0], ReasonDispatchContractMissing)

		// 3. Explicit invalid policy.dispatch_workflow MUST fail even when originating workflow has 5 inputs.
		repBadExplicit, err := ParseRepository(
			map[string][]byte{".github/workflows/ci.yml": []byte(origWith5)},
			ParseOptions{PolicyBytes: []byte("schema_version: 1\nfallback_mode: dispatch\ndispatch_workflow: .github/workflows/missing.yml\n")},
		)
		if err != nil {
			t.Fatalf("ParseRepository(bad-explicit): %v", err)
		}
		assertHasReason(t, repBadExplicit.Jobs[0], ReasonDispatchContractMissing)

		// 4. Same-stem collision (ci.yml vs ci.yaml) disambiguates with full basename.
		repStem, err := ParseRepository(map[string][]byte{
			".github/workflows/ci.yml":  []byte(origWith5),
			".github/workflows/ci.yaml": []byte(origWith5),
		}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository(same-stem): %v", err)
		}
		names := map[string]bool{}
		for _, j := range repStem.Jobs {
			names[j.CheckRunName] = true
		}
		if !names["semel / ci.yml / test"] || !names["semel / ci.yaml / test"] {
			t.Fatalf("expected full basename disambiguation for ci.yml vs ci.yaml, got %+v", names)
		}
	})

	t.Run("policy_empty_yaml_merge_tags_ambiguous_selector_and_tier1b_edges", func(t *testing.T) {
		wf := "on: pull_request\njobs:\n  test:\n    container: " + testPinnedImg + "\n    steps:\n      - run: echo ok\n"

		// Non-nil 0-byte policy fails closed with ErrPolicySchema.
		if _, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf)}, ParseOptions{PolicyBytes: []byte{}}); !errors.Is(err, ErrPolicySchema) {
			t.Fatalf("expected ErrPolicySchema for non-nil 0-byte policy, got %v", err)
		}

		// YAML merge key (<<:) rejected.
		mergeWF := "base: &b\n  a: 1\non: pull_request\njobs:\n  test:\n    <<: *b\n    container: " + testPinnedImg + "\n    steps:\n      - run: echo ok\n"
		if _, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(mergeWF)}, ParseOptions{}); !errors.Is(err, ErrYAMLSyntax) {
			t.Fatalf("expected ErrYAMLSyntax for YAML merge key <<:, got %v", err)
		}

		// Explicit non-string tag on quoted scalar rejected.
		taggedWF := "on: pull_request\njobs:\n  test:\n    container: !!binary \"YWJj\"\n    steps:\n      - run: echo ok\n"
		if _, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(taggedWF)}, ParseOptions{}); !errors.Is(err, ErrYAMLSyntax) {
			t.Fatalf("expected ErrYAMLSyntax for explicit tag on quoted scalar, got %v", err)
		}

		// Bare job_id selector matching colliding workflows fails closed with ErrPolicySchema.
		repAmbig, err := ParseRepository(
			map[string][]byte{
				".github/workflows/ci.yml":   []byte(wf),
				".github/workflows/lint.yml": []byte(wf),
			},
			ParseOptions{PolicyBytes: []byte("schema_version: 1\njobs:\n  test:\n    opt_out: true\n")},
		)
		if !errors.Is(err, ErrPolicySchema) {
			t.Fatalf("expected ErrPolicySchema for ambiguous bare job selector, got %v", err)
		}
		if repAmbig.Summary.HostedOnly != 2 || repAmbig.Summary.ReasonCounts[ReasonPolicySchemaError] != 2 {
			t.Fatalf("expected fail-closed POLICY_SCHEMA_ERROR for ambiguous selector, got %+v", repAmbig.Summary)
		}

		// Policy semantic checks: Tier-1A with egress_policy, out-of-range registry port, and ZeroServerAllowTrustFileOnly.
		if _, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf)}, ParseOptions{PolicyBytes: []byte("schema_version: 1\njobs:\n  test:\n    tier: Tier-1A\n    egress_policy:\n      allowed_destinations: []\n")}); !errors.Is(err, ErrPolicySchema) {
			t.Fatalf("expected ErrPolicySchema for Tier-1A with egress_policy, got %v", err)
		}
		if _, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf)}, ParseOptions{PolicyBytes: []byte("schema_version: 1\nregistry: ghcr.io:99999\n")}); !errors.Is(err, ErrPolicySchema) {
			t.Fatalf("expected ErrPolicySchema for registry port > 65535, got %v", err)
		}
		repZS, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf)}, ParseOptions{PolicyBytes: []byte("schema_version: 1\nzero_server_allow_trust_file_only_revocation: true\n")})
		if err != nil || !repZS.ZeroServerAllowTrustFileOnly {
			t.Fatalf("expected ZeroServerAllowTrustFileOnly=true, got err=%v val=%v", err, repZS.ZeroServerAllowTrustFileOnly)
		}

		// Tier-1B: Provider tiebreaker sorting, undeclared secret rejection, and declared secret in disallowed field.
		polTie := `schema_version: 1
jobs:
  ok-job:
    tier: Tier-1B
    egress_policy:
      allowed_destinations: ["api.example.com:443"]
      secrets:
        - env_key: KEY
          provider: oidc-vault
          target_destination: "api.example.com:443"
          protocol: http-bearer
        - env_key: KEY
          provider: bws
          target_destination: "api.example.com:443"
          protocol: http-bearer
  bad-undeclared:
    tier: Tier-1B
    egress_policy:
      allowed_destinations: []
      secrets:
        - env_key: KEY
          provider: bws
          target_destination: "api.example.com:443"
          protocol: http-bearer
  bad-disallowed-field:
    tier: Tier-1B
    egress_policy:
      allowed_destinations: []
      secrets:
        - env_key: KEY
          provider: bws
          target_destination: "api.example.com:443"
          protocol: http-bearer
`
		wf1B := `on: pull_request
jobs:
  ok-job:
    container: ` + testPinnedImg + `
    steps:
      - run: echo ${{ secrets.KEY }}
  bad-undeclared:
    container: ` + testPinnedImg + `
    steps:
      - run: echo ${{ secrets.OTHER }}
  bad-disallowed-field:
    container: ` + testPinnedImg + `
    steps:
      - shell: ${{ secrets.KEY }}
        run: echo hi
`
		rep1B, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf1B)}, ParseOptions{PolicyBytes: []byte(polTie)})
		if err != nil {
			t.Fatalf("ParseRepository(Tier-1B): %v", err)
		}
		byID := map[string]ParsedJob{}
		for _, j := range rep1B.Jobs {
			byID[j.JobID] = j
		}
		if byID["ok-job"].SecretTier != SecretTier1B || byID["ok-job"].EgressPolicy.Secrets[0].Provider != "bws" {
			t.Fatalf("expected deterministic Provider tiebreaker bws before oidc-vault, got %+v", byID["ok-job"])
		}
		assertHasReason(t, byID["bad-undeclared"], ReasonUnconfiguredSecret)
		assertHasReason(t, byID["bad-disallowed-field"], ReasonDynamicExpressionUnsupported)
	})

	t.Run("matrix_vacuous_include_duplicate_labels_cloning_and_substitution", func(t *testing.T) {
		// 0 shared base keys in include augments all existing base legs + matrix substitution across container/options/shell/workdir.
		wf := `on: pull_request
jobs:
  sub:
    strategy:
      matrix:
        cfg:
          - img: ` + testPinnedImg + `
            sh: bash
            wd: pkg/spec
            cpus: "2"
          - img: ` + testPinnedImg + `
            sh: sh
            wd: cmd/semel
            cpus: "4"
        include:
          - shared_meta:
              tag: alpha
    container:
      image: ${{ matrix.cfg.img }}
      options: --cpus=${{ matrix.cfg.cpus }}
    steps:
      - shell: ${{ matrix.cfg.sh }}
        working-directory: ${{ matrix.cfg.wd }}
        run: echo ${{ matrix.shared_meta.tag }}
`
		rep, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf)}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository(matrix-sub): %v", err)
		}
		if len(rep.Jobs) != 2 {
			t.Fatalf("expected 2 augmented legs (not 3), got %d", len(rep.Jobs))
		}
		for _, j := range rep.Jobs {
			if j.SecretTier != SecretTier1A {
				t.Fatalf("expected Tier-1A, got %s (%v)", j.SecretTier, j.Reasons)
			}
		}
		if !strings.Contains(string(rep.Jobs[0].CanonicalJSON), `"options":"--cpus=2"`) ||
			!strings.Contains(string(rep.Jobs[0].CanonicalJSON), `"shell":"bash"`) ||
			!strings.Contains(string(rep.Jobs[0].CanonicalJSON), `"working_directory":"pkg/spec"`) ||
			!strings.Contains(string(rep.Jobs[0].CanonicalJSON), `"run":"echo alpha"`) {
			t.Fatalf("unexpected substituted canonical JSON[0]: %s", string(rep.Jobs[0].CanonicalJSON))
		}
		// Mutating nested map on leg 0 must NOT alias leg 1.
		rep.Jobs[0].MatrixLeg["shared_meta"].(map[string]any)["tag"] = "mutated"
		if rep.Jobs[1].MatrixLeg["shared_meta"].(map[string]any)["tag"] != "alpha" {
			t.Fatalf("MatrixLeg nested map aliased across legs")
		}

		// Duplicate matrix leg labels must be rejected fail-closed.
		dupMatWF := `on: pull_request
jobs:
  dup:
    strategy:
      matrix:
        v: ["a", "a"]
    container: ` + testPinnedImg + `
    steps:
      - run: echo ${{ matrix.v }}
`
		repDup, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(dupMatWF)}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository(dup-matrix): %v", err)
		}
		assertHasReason(t, repDup.Jobs[0], ReasonDynamicMatrixUnsupported)
	})
}

func FuzzParseRepository(f *testing.F) {
	f.Add(
		[]byte("on: pull_request\njobs:\n  test:\n    container: "+testPinnedImg+"\n    steps:\n      - run: go test ./...\n"),
		[]byte(""),
		[]byte(""),
	)
	f.Add(
		[]byte("on:\n  pull_request:\n    paths: ['**/*.go']\njobs:\n  m:\n    strategy:\n      matrix:\n        a: [1, 2]\n    container: "+testPinnedImg+"\n    steps:\n      - run: echo ${{ matrix.a }}\n"),
		[]byte(""),
		[]byte("schema_version: 1\nmode: auto\n"),
	)
	f.Add(
		[]byte("on: pull_request\njobs:\n  ci:\n    uses: ./.github/workflows/_callee.yml\n    with:\n      area: api\n    secrets: inherit\n"),
		[]byte("on:\n  workflow_call:\n    inputs:\n      area:\n        type: string\n        required: true\njobs:\n  build:\n    if: ${{ inputs.area == 'api' }}\n    container: "+testPinnedImg+"\n    steps:\n      - uses: actions/cache@v4\n      - run: echo ${{ inputs.area }}\n"),
		[]byte("schema_version: 1\njobs:\n  .github/workflows/_callee.yml::build:\n    ignore_steps: [cachix/install-nix-action]\n"),
	)
	f.Add([]byte("a: &a [1, 2]\nb: [*a, *a]\n"), []byte("on: workflow_call\njobs:\n  c:\n    uses: ./.github/workflows/ci.yml\n"), []byte("schema_version: 2\n"))

	f.Fuzz(func(t *testing.T, wfBytes, calleeBytes, polBytes []byte) {
		wfs := map[string][]byte{".github/workflows/ci.yml": wfBytes}
		if len(calleeBytes) > 0 {
			wfs[".github/workflows/_callee.yml"] = calleeBytes
		}
		rep, _ := ParseRepository(wfs, ParseOptions{PolicyBytes: polBytes})
		if rep == nil {
			t.Fatalf("ParseRepository returned nil report")
		}
		if rep.Summary.TotalJobs != len(rep.Jobs) {
			t.Fatalf("TotalJobs %d != len(Jobs) %d", rep.Summary.TotalJobs, len(rep.Jobs))
		}
		for _, j := range rep.Jobs {
			if j.SecretTier == SecretTierHostedOnly && (j.CheckRunName != "" || j.CISpecHash != "") {
				t.Fatalf("Hosted-Only job must not emit CheckRunName or CISpecHash: %+v", j)
			}
		}
	})
}

func assertHasReason(t *testing.T, job ParsedJob, want string) {
	t.Helper()
	if job.SecretTier != SecretTierHostedOnly {
		t.Fatalf("job %q expected Hosted-Only, got %s", job.JobID, job.SecretTier)
	}
	for _, r := range job.Reasons {
		if r == want {
			return
		}
	}
	t.Fatalf("job %q reasons %v missing expected %q", job.JobID, job.Reasons, want)
}
