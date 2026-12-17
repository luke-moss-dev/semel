package spec

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"testing"
)

const (
	testNixDigestHex = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	testNixImage     = "ghcr.io/acme/dev-nix:24.11@sha256:" + testNixDigestHex
	testNixNormImage = "ghcr.io/acme/dev-nix@sha256:" + testNixDigestHex
	testAltDigestHex = "1111111111111111111111111111111111111111111111111111111111111111"
	testAltImage     = "ghcr.io/acme/alt-nix:25.05@sha256:" + testAltDigestHex
	testAltNormImage = "ghcr.io/acme/alt-nix@sha256:" + testAltDigestHex
)

func TestParseRepository_LocalReusableInliningAndIfFolding(t *testing.T) {
	callee := `on:
  workflow_call:
    inputs:
      area:
        type: string
        required: true
      needs-ssh:
        type: boolean
        required: false
        default: false
      run-optional:
        type: boolean
        default: false
      extra-flags:
        type: string
        default: "--all-targets"
env:
  CALLEE_ENV: "from-callee-${{ inputs.area }}"
defaults:
  run:
    shell: bash
    working-directory: "areas/${{ inputs.area }}"
jobs:
  trivy:
    runs-on: ubuntu-latest
    steps:
      - uses: aquasecurity/trivy-action@0.28.0
  optional-skipped:
    if: ${{ inputs.run-optional }}
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    steps:
      - run: echo never runs
  ci:
    if: inputs.area != 'docs' && !inputs.run-optional
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/checkout@v4
      - name: Setup SSH
        if: ${{ inputs.needs-ssh }}
        uses: webfactory/ssh-agent@v0.9.0
        with:
          ssh-private-key: ${{ secrets.SSH_KEY }}
      - name: Run Tests
        if: ${{ inputs.area == 'CONTROL-PLANE' }}
        run: cargo test -p ${{ inputs.area }} ${{ inputs.extra-flags }}
`

	caller := `on:
  pull_request:
    branches: [main]
    paths: ['areas/control-plane/**']
env:
  CALLER_ONLY_ENV: "should-not-leak-into-callee"
jobs:
  ci:
    uses: ./.github/workflows/_area-ci.yml
    with:
      area: control-plane
    secrets: inherit
`

	rep, err := ParseRepository(map[string][]byte{
		".github/workflows/_area-ci.yml":        []byte(callee),
		".github/workflows/ci-control-plane.yml": []byte(caller),
	}, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseRepository: %v", err)
	}

	// Callee-only _area-ci.yml emits 0 standalone jobs; optional-skipped folds to false.
	// Only ci/ci and ci/trivy should be emitted under ci-control-plane.yml.
	if len(rep.Jobs) != 2 {
		t.Fatalf("expected 2 emitted jobs, got %d: %+v", len(rep.Jobs), rep.Jobs)
	}

	byKey := map[string]ParsedJob{}
	for _, j := range rep.Jobs {
		if j.WorkflowPath == ".github/workflows/_area-ci.yml" {
			t.Fatalf("callee-only workflow must not emit standalone jobs: %+v", j)
		}
		byKey[j.WorkflowPath+"::"+j.JobID] = j
	}

	ciJob, ok := byKey[".github/workflows/ci-control-plane.yml::ci/ci"]
	if !ok {
		t.Fatalf("missing inlined ci/ci job: %+v", rep.Jobs)
	}
	if ciJob.SecretTier != SecretTier1A {
		t.Fatalf("expected ci/ci Tier-1A, got %s (reasons=%v)", ciJob.SecretTier, ciJob.Reasons)
	}
	if ciJob.CheckRunName != "semel / ci/ci" {
		t.Fatalf("CheckRunName = %q, want %q", ciJob.CheckRunName, "semel / ci/ci")
	}
	if !MatchesPRContext(ciJob.Triggers, "main", "opened", []string{"areas/control-plane/main.rs"}) {
		t.Fatalf("expected inlined job to inherit caller pull_request triggers")
	}
	if MatchesPRContext(ciJob.Triggers, "main", "opened", []string{"areas/other/main.rs"}) {
		t.Fatalf("expected inherited caller path filter to reject unrelated paths")
	}

	canon := string(ciJob.CanonicalJSON)
	for _, want := range []string{
		`"job_id":"ci/ci"`,
		`"CALLEE_ENV":"from-callee-control-plane"`,
		`"working_directory":"areas/control-plane"`,
		`"shell":"bash"`,
		`"run":"cargo test -p control-plane --all-targets"`,
	} {
		if !strings.Contains(canon, want) {
			t.Fatalf("canonical JSON missing %s:\n%s", want, canon)
		}
	}
	if strings.Contains(canon, "CALLER_ONLY_ENV") {
		t.Fatalf("caller workflow env must not leak into reusable callee:\n%s", canon)
	}

	trivyJob, ok := byKey[".github/workflows/ci-control-plane.yml::ci/trivy"]
	if !ok {
		t.Fatalf("missing inlined ci/trivy job: %+v", rep.Jobs)
	}
	if trivyJob.SecretTier != SecretTierHostedOnly {
		t.Fatalf("expected ci/trivy Hosted-Only, got %s", trivyJob.SecretTier)
	}
	assertHasReason(t, trivyJob, ReasonUnsupportedUsesAction)
}

func TestParseRepository_DualTriggerWorkflowEmitsStandaloneAndIsCallable(t *testing.T) {
	dual := `on:
  pull_request:
  workflow_call:
    inputs:
      tag:
        type: string
        default: default-tag
jobs:
  build:
    container: ` + testPinnedImg + `
    steps:
      - run: echo hello
`
	caller := `on: pull_request
jobs:
  call:
    uses: ./.github/workflows/shared.yml
    with:
      tag: custom
`
	rep, err := ParseRepository(map[string][]byte{
		".github/workflows/shared.yml": []byte(dual),
		".github/workflows/caller.yml": []byte(caller),
	}, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseRepository: %v", err)
	}
	if len(rep.Jobs) != 2 {
		t.Fatalf("expected 2 jobs (standalone + inlined), got %d: %+v", len(rep.Jobs), rep.Jobs)
	}
	if rep.Summary.EligibleTier1A != 2 {
		t.Fatalf("expected 2 Tier-1A jobs, got %+v", rep.Summary)
	}
}

func TestParseRepository_InvalidReusableCallsAndDynamicInputs(t *testing.T) {
	validCallee := `on:
  workflow_call:
    inputs:
      area:
        type: string
        required: true
jobs:
  ci:
    container: ` + testPinnedImg + `
    steps:
      - run: echo ${{ inputs.area }}
`
	nonCallable := `on: pull_request
jobs:
  ci:
    container: ` + testPinnedImg + `
    steps:
      - run: echo hi
`
	t.Run("remote_missing_non_callable_dynamic_with_and_if", func(t *testing.T) {
		caller := `on: pull_request
jobs:
  remote-call:
    uses: owner/repo/.github/workflows/ci.yml@main
  missing-local:
    uses: ./.github/workflows/_does-not-exist.yml
  no-dot-slash:
    uses: .github/workflows/_callee.yml
  traversal:
    uses: ./.github/workflows/../_callee.yml
  non-workflow-call:
    uses: ./.github/workflows/regular.yml
  missing-required-input:
    uses: ./.github/workflows/_callee.yml
  dynamic-with:
    uses: ./.github/workflows/_callee.yml
    with:
      area: ${{ github.ref_name }}
  dynamic-caller-if:
    if: github.event_name == 'pull_request'
    uses: ./.github/workflows/_callee.yml
    with:
      area: ok
  bad-secrets-expr:
    uses: ./.github/workflows/_callee.yml
    with:
      area: ok
    secrets:
      TOKEN: ${{ vars.NOT_A_SECRET }}
`
		rep, err := ParseRepository(map[string][]byte{
			".github/workflows/_callee.yml": []byte(validCallee),
			".github/workflows/regular.yml": []byte(nonCallable),
			".github/workflows/caller.yml":  []byte(caller),
		}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}

		byID := map[string]ParsedJob{}
		for _, j := range rep.Jobs {
			if j.WorkflowPath == ".github/workflows/caller.yml" {
				byID[j.JobID] = j
			}
		}

		assertHasReason(t, byID["remote-call"], ReasonReusableWorkflowUnsupported)
		assertHasReason(t, byID["missing-local"], ReasonReusableWorkflowUnsupported)
		assertHasReason(t, byID["no-dot-slash"], ReasonReusableWorkflowUnsupported)
		assertHasReason(t, byID["traversal"], ReasonReusableWorkflowUnsupported)
		assertHasReason(t, byID["non-workflow-call"], ReasonReusableWorkflowUnsupported)
		assertHasReason(t, byID["missing-required-input"], ReasonReusableWorkflowUnsupported)
		assertHasReason(t, byID["dynamic-with"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["dynamic-caller-if"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["bad-secrets-expr"], ReasonDynamicExpressionUnsupported)
	})

	t.Run("self_cycle_and_mutual_cycle", func(t *testing.T) {
		selfCycle := `on:
  pull_request:
  workflow_call:
jobs:
  loop:
    uses: ./.github/workflows/self.yml
`
		mutualA := `on:
  pull_request:
  workflow_call:
jobs:
  a:
    uses: ./.github/workflows/_b.yml
`
		mutualB := `on: workflow_call
jobs:
  b:
    uses: ./.github/workflows/a.yml
`
		rep, err := ParseRepository(map[string][]byte{
			".github/workflows/self.yml": []byte(selfCycle),
			".github/workflows/a.yml":    []byte(mutualA),
			".github/workflows/_b.yml":   []byte(mutualB),
		}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}
		if len(rep.Jobs) != 2 {
			t.Fatalf("expected 2 fail-closed cycle jobs, got %d: %+v", len(rep.Jobs), rep.Jobs)
		}
		for _, j := range rep.Jobs {
			assertHasReason(t, j, ReasonReusableWorkflowUnsupported)
		}
	})

	t.Run("nesting_depth_4_allowed_depth_5_rejected", func(t *testing.T) {
		makeCaller := func(onDecl, target string, passBool bool) []byte {
			withBlock := ""
			if passBool {
				withBlock = "\n    with:\n      flag: ${{ inputs.flag }}"
			}
			return []byte("on:\n" + onDecl + "\njobs:\n  hop:\n    uses: ./.github/workflows/" + target + withBlock + "\n")
		}
		leaf := []byte(`on:
  workflow_call:
    inputs:
      flag:
        type: boolean
        default: true
jobs:
  run:
    if: ${{ !inputs.flag }}
    container: ` + testPinnedImg + `
    steps:
      - run: echo reached-leaf
`)
		// Depth 4: top -> _d1 -> _d2 -> _d3 -> _d4 (leaf).
		// Propagates bool(false) through nested ${{ inputs.flag }} to verify typed propagation.
		top4 := []byte(`on: pull_request
jobs:
  start:
    uses: ./.github/workflows/_d1.yml
    with:
      flag: false
`)
		wcInputs := "  workflow_call:\n    inputs:\n      flag:\n        type: boolean\n        default: true"
		rep4, err := ParseRepository(map[string][]byte{
			".github/workflows/top.yml": top4,
			".github/workflows/_d1.yml": makeCaller(wcInputs, "_d2.yml", true),
			".github/workflows/_d2.yml": makeCaller(wcInputs, "_d3.yml", true),
			".github/workflows/_d3.yml": makeCaller(wcInputs, "_d4.yml", true),
			".github/workflows/_d4.yml": leaf,
		}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository(depth4): %v", err)
		}
		if len(rep4.Jobs) != 1 {
			t.Fatalf("expected 1 job at depth 4, got %d: %+v", len(rep4.Jobs), rep4.Jobs)
		}
		if rep4.Jobs[0].SecretTier != SecretTier1A {
			t.Fatalf("expected depth-4 job Tier-1A, got %s (%v)", rep4.Jobs[0].SecretTier, rep4.Jobs[0].Reasons)
		}
		if rep4.Jobs[0].JobID != "start/hop/hop/hop/run" {
			t.Fatalf("JobID = %q, want start/hop/hop/hop/run", rep4.Jobs[0].JobID)
		}

		// Depth 5: top -> _d1 -> _d2 -> _d3 -> _d4 -> _d5 (rejected).
		rep5, err := ParseRepository(map[string][]byte{
			".github/workflows/top.yml": top4,
			".github/workflows/_d1.yml": makeCaller(wcInputs, "_d2.yml", true),
			".github/workflows/_d2.yml": makeCaller(wcInputs, "_d3.yml", true),
			".github/workflows/_d3.yml": makeCaller(wcInputs, "_d4.yml", true),
			".github/workflows/_d4.yml": makeCaller(wcInputs, "_d5.yml", true),
			".github/workflows/_d5.yml": leaf,
		}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository(depth5): %v", err)
		}
		if len(rep5.Jobs) != 1 {
			t.Fatalf("expected 1 fail-closed job at depth 5, got %d", len(rep5.Jobs))
		}
		assertHasReason(t, rep5.Jobs[0], ReasonReusableWorkflowUnsupported)
	})

	t.Run("dynamic_callee_if_short_circuit_cannot_mask_runtime_expr_and_matrix_inputs_rejected", func(t *testing.T) {
		callee := `on:
  workflow_call:
    inputs:
      area:
        type: string
        default: api
jobs:
  masked-runtime-if:
    if: ${{ false && github.event_name == 'push' }}
    container: ` + testPinnedImg + `
    steps:
      - run: echo hi
  unresolved-input-if:
    if: ${{ inputs.never_declared }}
    container: ` + testPinnedImg + `
    steps:
      - run: echo hi
  inputs-in-matrix:
    container: ` + testPinnedImg + `
    strategy:
      matrix:
        target: ["${{ inputs.area }}"]
    steps:
      - run: echo ${{ matrix.target }}
`
		caller := `on: pull_request
jobs:
  ci:
    uses: ./.github/workflows/_callee.yml
`
		rep, err := ParseRepository(map[string][]byte{
			".github/workflows/_callee.yml": []byte(callee),
			".github/workflows/caller.yml":  []byte(caller),
		}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}
		byID := map[string]ParsedJob{}
		for _, j := range rep.Jobs {
			byID[j.JobID] = j
		}
		assertHasReason(t, byID["ci/masked-runtime-if"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["ci/unresolved-input-if"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["ci/inputs-in-matrix"], ReasonDynamicMatrixUnsupported)
	})
}

func TestParseRepository_CallerSecretsExplicitRemapAndMatrixWith(t *testing.T) {
	callee := `on:
  workflow_call:
    inputs:
      area:
        type: string
        required: true
jobs:
  deploy-check:
    container: ` + testPinnedImg + `
    steps:
      - run: echo "${{ inputs.area }}:${{ secrets.CALLEE_TOKEN }}"
`
	callerExplicit := `on: pull_request
jobs:
  ci:
    strategy:
      matrix:
        area: [alpha, beta]
    uses: ./.github/workflows/_callee.yml
    with:
      area: ${{ matrix.area }}
    secrets:
      CALLEE_TOKEN: ${{ secrets.CALLER_API_KEY }}
`
	callerOmittedSecrets := `on: pull_request
jobs:
  ci-nosec:
    uses: ./.github/workflows/_callee.yml
    with:
      area: gamma
`
	policy := `schema_version: 1
jobs:
  .github/workflows/_callee.yml::deploy-check:
    tier: Tier-1B
    egress_policy:
      allowed_destinations: ["api.example.com:443"]
      secrets:
        - env_key: CALLER_API_KEY
          provider: bws
          target_destination: "api.example.com:443"
          protocol: http-bearer
`
	rep, err := ParseRepository(map[string][]byte{
		".github/workflows/_callee.yml":  []byte(callee),
		".github/workflows/explicit.yml": []byte(callerExplicit),
		".github/workflows/omitted.yml":  []byte(callerOmittedSecrets),
	}, ParseOptions{PolicyBytes: []byte(policy)})
	if err != nil {
		t.Fatalf("ParseRepository: %v", err)
	}

	if len(rep.Jobs) != 3 {
		t.Fatalf("expected 3 jobs (2 matrix legs + 1 omitted-secrets), got %d", len(rep.Jobs))
	}
	for _, j := range rep.Jobs {
		if j.WorkflowPath == ".github/workflows/explicit.yml" {
			if j.SecretTier != SecretTier1B {
				t.Fatalf("expected Tier-1B for remapped secret leg %s, got %s (%v)", j.MatrixLabel, j.SecretTier, j.Reasons)
			}
			if !strings.Contains(string(j.CanonicalJSON), `${{ secrets.CALLER_API_KEY }}`) {
				t.Fatalf("expected rewritten caller secret name in canonical JSON: %s", string(j.CanonicalJSON))
			}
			if !strings.HasPrefix(j.CheckRunName, "semel / ci/deploy-check (area=") {
				t.Fatalf("unexpected matrix CheckRunName %q", j.CheckRunName)
			}
		} else {
			assertHasReason(t, j, ReasonUnconfiguredSecret)
		}
	}
}

func TestParseRepository_PureCacheStrippingVsUnsafeCache(t *testing.T) {
	baselineWF := `on: pull_request
jobs:
  test:
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
`
	withSafeCachesWF := `on: pull_request
jobs:
  test:
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/checkout@v4
      - uses: actions/cache@v4
        with:
          path: ~/.cargo
          key: ${{ runner.os }}-cargo-${{ hashFiles('**/Cargo.lock') }}
          fail-on-cache-miss: false
          lookup-only: false
      - uses: actions/cache/restore@v4
        with:
          path: target
          key: ${{ runner.os }}-target
      - uses: actions/cache/save@v4
        with:
          path: target
          key: ${{ runner.os }}-target
      - uses: Swatinem/rust-cache@v2
        with:
          shared-key: ci
          lookup-only: "false"
      - run: cargo test
`
	repBase, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(baselineWF)}, ParseOptions{})
	if err != nil {
		t.Fatalf("baseline ParseRepository: %v", err)
	}
	repCached, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(withSafeCachesWF)}, ParseOptions{})
	if err != nil {
		t.Fatalf("cached ParseRepository: %v", err)
	}
	if repCached.Jobs[0].SecretTier != SecretTier1A {
		t.Fatalf("expected Tier-1A with pure-cache steps stripped, got %s (%v)", repCached.Jobs[0].SecretTier, repCached.Jobs[0].Reasons)
	}
	if repCached.Jobs[0].CISpecHash != repBase.Jobs[0].CISpecHash {
		t.Fatalf("pure-cache stripping must produce identical ci_spec_hash:\nbase:   %s\ncached: %s", repBase.Jobs[0].CISpecHash, repCached.Jobs[0].CISpecHash)
	}

	unsafeWF := `on: pull_request
jobs:
  fail-on-miss:
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/cache@v4
        with:
          path: ~/.cache
          key: k
          fail-on-cache-miss: true
      - run: echo hi
  lookup-only:
    container: ` + testPinnedImg + `
    steps:
      - uses: Swatinem/rust-cache@v2
        with:
          lookup-only: true
      - run: echo hi
  dynamic-flag:
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/cache@v4
        with:
          path: ~/.cache
          key: k
          fail-on-cache-miss: ${{ github.ref == 'refs/heads/main' }}
      - run: echo hi
  cache-secret:
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/cache@v4
        with:
          path: ~/.cache
          key: ${{ secrets.CACHE_KEY }}
      - run: echo hi
  downstream-steps-ref:
    container: ` + testPinnedImg + `
    steps:
      - id: cache
        uses: actions/cache@v4
        with:
          path: ~/.cache
          key: k
      - run: echo "hit=${{ steps.cache.outputs.cache-hit }}"
  downstream-steps-if:
    container: ` + testPinnedImg + `
    steps:
      - id: cache
        uses: actions/cache@v4
        with:
          path: ~/.cache
          key: k
      - if: steps.cache.outputs.cache-hit != 'true'
        run: cargo build
`
	repUnsafe, err := ParseRepository(map[string][]byte{".github/workflows/unsafe.yml": []byte(unsafeWF)}, ParseOptions{})
	if err != nil {
		t.Fatalf("unsafe ParseRepository: %v", err)
	}
	byID := map[string]ParsedJob{}
	for _, j := range repUnsafe.Jobs {
		byID[j.JobID] = j
	}
	assertHasReason(t, byID["fail-on-miss"], ReasonActionsCacheUnsupported)
	assertHasReason(t, byID["lookup-only"], ReasonActionsCacheUnsupported)
	assertHasReason(t, byID["dynamic-flag"], ReasonActionsCacheUnsupported)
	assertHasReason(t, byID["cache-secret"], ReasonUnconfiguredSecret)
	assertHasReason(t, byID["downstream-steps-ref"], ReasonDynamicExpressionUnsupported)
	assertHasReason(t, byID["downstream-steps-if"], ReasonDynamicExpressionUnsupported)
}

func TestParseRepository_PolicyContainerOverrideIgnoreStepsAndPrecedence(t *testing.T) {
	callee := `on:
  workflow_call:
    inputs:
      area:
        type: string
        required: true
jobs:
  ci:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install Nix
        uses: DeterminateSystems/nix-installer-action@main
      - name: Cachix
        uses: cachix/cachix-action@v15
        if: ${{ always() }}
        continue-on-error: true
        with:
          name: acme
          authToken: ${{ secrets.CACHIX_AUTH_TOKEN }}
      - run: nix develop --command cargo test -p ${{ inputs.area }}
`
	callerA := `on: pull_request
jobs:
  ci:
    uses: ./.github/workflows/_area-ci.yml
    with:
      area: control-plane
    secrets: inherit
`
	callerB := `on: pull_request
jobs:
  ci:
    uses: ./.github/workflows/_area-ci.yml
    with:
      area: llm-gateway
    secrets: inherit
`
	policyV1 := `schema_version: 1
mode: explicit
jobs:
  .github/workflows/_area-ci.yml::ci:
    container_override:
      image: ` + testNixImage + `
      options: "  --cpus=4   --memory=8g  "
      env:
        NIX_CONFIG: "experimental-features = nix-command flakes"
    ignore_steps:
      - DeterminateSystems/nix-installer-action
      - cachix/cachix-action
  .github/workflows/ci-llm-gateway.yml::ci/ci:
    container_override:
      image: ` + testAltImage + `
    ignore_steps:
      - cachix/cachix-action
      - DeterminateSystems/nix-installer-action
`
	wfs := map[string][]byte{
		".github/workflows/_area-ci.yml":         []byte(callee),
		".github/workflows/ci-control-plane.yml": []byte(callerA),
		".github/workflows/ci-llm-gateway.yml":   []byte(callerB),
	}

	rep1, err := ParseRepository(wfs, ParseOptions{PolicyBytes: []byte(policyV1)})
	if err != nil {
		t.Fatalf("ParseRepository(v1): %v", err)
	}
	if len(rep1.Jobs) != 2 {
		t.Fatalf("expected 2 jobs, got %d", len(rep1.Jobs))
	}

	byWF := map[string]ParsedJob{}
	for _, j := range rep1.Jobs {
		byWF[j.WorkflowPath] = j
	}
	jobA := byWF[".github/workflows/ci-control-plane.yml"]
	jobB := byWF[".github/workflows/ci-llm-gateway.yml"]

	if jobA.SecretTier != SecretTier1A || jobB.SecretTier != SecretTier1A {
		t.Fatalf("expected both jobs Tier-1A: A=%s(%v) B=%s(%v)", jobA.SecretTier, jobA.Reasons, jobB.SecretTier, jobB.Reasons)
	}
	if jobA.ImageDigest != testNixNormImage {
		t.Fatalf("jobA ImageDigest = %q, want %q", jobA.ImageDigest, testNixNormImage)
	}
	// Caller selector must override callee selector for ci-llm-gateway.yml.
	if jobB.ImageDigest != testAltNormImage {
		t.Fatalf("jobB ImageDigest = %q, want caller override %q", jobB.ImageDigest, testAltNormImage)
	}
	// Verify sorted ignored_steps and normalized options/env in canonical JSON.
	wantSortedIgnored := `"ignored_steps":["cachix/cachix-action","determinatesystems/nix-installer-action"]`
	if !strings.Contains(string(jobA.CanonicalJSON), wantSortedIgnored) {
		t.Fatalf("jobA canonical JSON missing sorted ignored_steps:\n%s", string(jobA.CanonicalJSON))
	}
	if !strings.Contains(string(jobA.CanonicalJSON), `"options":"--cpus=4 --memory=8g"`) {
		t.Fatalf("jobA canonical JSON missing normalized container options:\n%s", string(jobA.CanonicalJSON))
	}

	// Mutating ignore_steps must alter ci_spec_hash.
	policyV2 := strings.Replace(policyV1, "cachix/cachix-action", "cachix/cachix-action\n      - actions/setup-node", 1)
	rep2, err := ParseRepository(wfs, ParseOptions{PolicyBytes: []byte(policyV2)})
	if err != nil {
		t.Fatalf("ParseRepository(v2): %v", err)
	}
	var jobAV2 ParsedJob
	for _, j := range rep2.Jobs {
		if j.WorkflowPath == ".github/workflows/ci-control-plane.yml" {
			jobAV2 = j
		}
	}
	if jobAV2.CISpecHash == jobA.CISpecHash {
		t.Fatalf("editing ignore_steps must change ci_spec_hash")
	}

	// Segment-boundary matching: actions/setup must NOT match actions/setup-go@v5,
	// and ignore_steps must NEVER ignore run: steps or unresolved ${{ in uses:.
	boundaryWF := `on: pull_request
jobs:
  boundary:
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/setup-go@v5
      - run: echo hi
  dynamic-uses:
    container: ` + testPinnedImg + `
    steps:
      - uses: cachix/cachix-action@${{ github.sha }}
      - run: echo hi
`
	boundaryPol := `schema_version: 1
jobs:
  boundary:
    ignore_steps: [actions/setup]
  dynamic-uses:
    ignore_steps: [cachix/cachix-action]
`
	repBound, err := ParseRepository(map[string][]byte{".github/workflows/b.yml": []byte(boundaryWF)}, ParseOptions{PolicyBytes: []byte(boundaryPol)})
	if err != nil {
		t.Fatalf("ParseRepository(boundary): %v", err)
	}
	byID := map[string]ParsedJob{}
	for _, j := range repBound.Jobs {
		byID[j.JobID] = j
	}
	assertHasReason(t, byID["boundary"], ReasonUnsupportedUsesAction)
	assertHasReason(t, byID["dynamic-uses"], ReasonDynamicExpressionUnsupported)
}

func TestParseRepository_InvalidPolicyOverridesFailClosed(t *testing.T) {
	wf := `on: pull_request
jobs:
  unit:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`
	badPolicies := []struct {
		name string
		yaml string
	}{
		{
			name: "unpinned_container_override_image",
			yaml: "schema_version: 1\njobs:\n  unit:\n    container_override:\n      image: ubuntu:24.04\n",
		},
		{
			name: "expr_in_container_override_image",
			yaml: "schema_version: 1\njobs:\n  unit:\n    container_override:\n      image: ${{ matrix.img }}\n",
		},
		{
			name: "docker_sock_in_container_override_options",
			yaml: "schema_version: 1\njobs:\n  unit:\n    container_override:\n      image: " + testNixImage + "\n      options: -v /var/run/docker.sock:/var/run/docker.sock\n",
		},
		{
			name: "host_volume_in_container_override_options",
			yaml: "schema_version: 1\njobs:\n  unit:\n    container_override:\n      image: " + testNixImage + "\n      options: --mount type=bind,src=/tmp,dst=/tmp\n",
		},
		{
			name: "ports_in_container_override_options",
			yaml: "schema_version: 1\njobs:\n  unit:\n    container_override:\n      image: " + testNixImage + "\n      options: -p 8080:8080\n",
		},
		{
			name: "privileged_in_container_override_options",
			yaml: "schema_version: 1\njobs:\n  unit:\n    container_override:\n      image: " + testNixImage + "\n      options: --privileged\n",
		},
		{
			name: "network_host_in_container_override_options",
			yaml: "schema_version: 1\njobs:\n  unit:\n    container_override:\n      image: " + testNixImage + "\n      options: --network=host\n",
		},
		{
			name: "expr_in_container_override_options",
			yaml: "schema_version: 1\njobs:\n  unit:\n    container_override:\n      image: " + testNixImage + "\n      options: --cpus=${{ vars.CPUS }}\n",
		},
		{
			name: "expr_in_container_override_env",
			yaml: "schema_version: 1\njobs:\n  unit:\n    container_override:\n      image: " + testNixImage + "\n      env:\n        FOO: ${{ secrets.BAR }}\n",
		},
		{
			name: "wildcard_in_ignore_steps",
			yaml: "schema_version: 1\njobs:\n  unit:\n    ignore_steps:\n      - actions/*\n",
		},
		{
			name: "question_wildcard_in_ignore_steps",
			yaml: "schema_version: 1\njobs:\n  unit:\n    ignore_steps:\n      - actions/setup-g?\n",
		},
		{
			name: "ref_in_ignore_steps",
			yaml: "schema_version: 1\njobs:\n  unit:\n    ignore_steps:\n      - actions/setup-go@v5\n",
		},
		{
			name: "run_colon_in_ignore_steps",
			yaml: "schema_version: 1\njobs:\n  unit:\n    ignore_steps:\n      - run:echo\n",
		},
		{
			name: "single_segment_in_ignore_steps",
			yaml: "schema_version: 1\njobs:\n  unit:\n    ignore_steps:\n      - cachix\n",
		},
		{
			name: "whitespace_in_ignore_steps",
			yaml: "schema_version: 1\njobs:\n  unit:\n    ignore_steps:\n      - \"cachix/install nix\"\n",
		},
		{
			name: "actions_checkout_in_ignore_steps",
			yaml: "schema_version: 1\njobs:\n  unit:\n    ignore_steps:\n      - actions/checkout\n",
		},
		{
			name: "actions_checkout_subpath_in_ignore_steps",
			yaml: "schema_version: 1\njobs:\n  unit:\n    ignore_steps:\n      - actions/checkout/sub\n",
		},
	}

	for _, tc := range badPolicies {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := ParseRepository(
				map[string][]byte{".github/workflows/ci.yml": []byte(wf)},
				ParseOptions{PolicyBytes: []byte(tc.yaml)},
			)
			if !errors.Is(err, ErrPolicySchema) {
				t.Fatalf("expected ErrPolicySchema for %s, got err=%v", tc.name, err)
			}
			if len(rep.Jobs) == 0 {
				t.Fatalf("expected fail-closed Hosted-Only job")
			}
			assertHasReason(t, rep.Jobs[0], ReasonPolicySchemaError)
		})
	}
}

func TestParseRepository_HashStabilityWithoutNewFeatures(t *testing.T) {
	wf := `on: pull_request
jobs:
  unit-test:
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/checkout@v4
      - run: go test ./...
`
	rep, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf)}, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseRepository: %v", err)
	}
	if len(rep.Jobs) != 1 || rep.Jobs[0].SecretTier != SecretTier1A {
		t.Fatalf("unexpected job result: %+v", rep.Jobs)
	}

	// Canonical JSON must omit ignored_steps completely when unconfigured,
	// preserving byte-identical RFC 8785 layout and SHA-256 hash.
	wantCanonical := `{"container":{"env":{},"image_digest":"golang@sha256:` + testDigestHex + `","options":""},"egress_policy":null,"env":{},"job_id":"unit-test","schema_version":"1","secret_tier":"Tier-1A","steps":[{"env":{},"run":"go test ./...","shell":"default","working_directory":"."}],"workflow_path":".github/workflows/ci.yml"}`
	if string(rep.Jobs[0].CanonicalJSON) != wantCanonical {
		t.Fatalf("canonical JSON drifted:\ngot:  %s\nwant: %s", string(rep.Jobs[0].CanonicalJSON), wantCanonical)
	}
	sum := sha256.Sum256([]byte(wantCanonical))
	wantHash := "sha256:" + hex.EncodeToString(sum[:])
	if rep.Jobs[0].CISpecHash != wantHash {
		t.Fatalf("ci_spec_hash = %s, want %s", rep.Jobs[0].CISpecHash, wantHash)
	}

	// Non-inlined job with static `if: false` must retain strict fail-closed behavior.
	nonInlinedFalse := `on: pull_request
jobs:
  disabled:
    if: false
    container: ` + testPinnedImg + `
    steps:
      - run: echo never
`
	repFalse, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(nonInlinedFalse)}, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseRepository(non-inlined false): %v", err)
	}
	assertHasReason(t, repFalse.Jobs[0], ReasonDynamicExpressionUnsupported)
}

func TestParseRepository_GuardianMonorepoFixture(t *testing.T) {
	areaCI := `on:
  workflow_call:
    inputs:
      area:
        type: string
        required: true
      needs-ssh:
        type: boolean
        required: false
        default: false
jobs:
  trivy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aquasecurity/trivy-action@0.28.0
  ci:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install Nix
        uses: DeterminateSystems/nix-installer-action@main
      - name: Configure Cachix
        uses: cachix/cachix-action@v15
        continue-on-error: true
        with:
          name: guardian
          authToken: ${{ secrets.CACHIX_AUTH_TOKEN }}
      - name: Rust Cache
        uses: Swatinem/rust-cache@v2
        with:
          shared-key: ${{ inputs.area }}
      - name: Cargo Cache
        uses: actions/cache@v4
        with:
          path: ~/.cargo
          key: ${{ runner.os }}-${{ inputs.area }}-${{ hashFiles('**/Cargo.lock') }}
      - name: Setup Private SSH
        if: ${{ inputs.needs-ssh }}
        uses: webfactory/ssh-agent@v0.9.0
        with:
          ssh-private-key: ${{ secrets.SSH_PRIVATE_KEY }}
      - name: Run Area CI
        working-directory: areas/${{ inputs.area }}
        run: nix develop --command cargo test
`
	ciControlPlane := `on:
  pull_request:
    branches: [main]
    paths: ['areas/control-plane/**']
jobs:
  ci:
    uses: ./.github/workflows/_area-ci.yml
    with:
      area: control-plane
    secrets: inherit
`
	ciLLMGateway := `on:
  pull_request:
    branches: [main]
    paths: ['areas/llm-gateway/**']
jobs:
  ci:
    uses: ./.github/workflows/_area-ci.yml
    with:
      area: llm-gateway
    secrets: inherit
`
	ciFormat := `on:
  pull_request:
    branches: [main]
jobs:
  ci-format:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: DeterminateSystems/nix-installer-action@main
      - run: nix fmt -- --check
`
	ciSSHArea := `on:
  pull_request:
    branches: [main]
    paths: ['areas/ssh-area/**']
jobs:
  ci:
    uses: ./.github/workflows/_area-ci.yml
    with:
      area: ssh-area
      needs-ssh: true
    secrets: inherit
`
	policy := `schema_version: 1
mode: auto
jobs:
  .github/workflows/_area-ci.yml::ci:
    container_override:
      image: ` + testNixImage + `
    ignore_steps:
      - DeterminateSystems/nix-installer-action
      - cachix/cachix-action
  .github/workflows/ci-format.yml::ci-format:
    container_override:
      image: ` + testNixImage + `
    ignore_steps:
      - DeterminateSystems/nix-installer-action
`
	wfs := map[string][]byte{
		".github/workflows/_area-ci.yml":         []byte(areaCI),
		".github/workflows/ci-control-plane.yml": []byte(ciControlPlane),
		".github/workflows/ci-llm-gateway.yml":   []byte(ciLLMGateway),
		".github/workflows/ci-format.yml":        []byte(ciFormat),
		".github/workflows/ci-ssh-area.yml":      []byte(ciSSHArea),
	}

	rep1, err := ParseRepository(wfs, ParseOptions{PolicyBytes: []byte(policy)})
	if err != nil {
		t.Fatalf("ParseRepository(guardian): %v", err)
	}
	rep2, err := ParseRepository(wfs, ParseOptions{PolicyBytes: []byte(policy)})
	if err != nil {
		t.Fatalf("ParseRepository(guardian repeat): %v", err)
	}

	// Emitted jobs: 3 callers x (ci/ci + ci/trivy) + 1 ci-format = 7 total jobs.
	// Eligible Tier-1A: ci-control-plane::ci/ci, ci-llm-gateway::ci/ci, ci-format::ci-format (3).
	// Hosted-Only: 3 x ci/trivy + ci-ssh-area::ci/ci (4).
	if rep1.Summary.TotalJobs != 7 || rep1.Summary.EligibleTier1A != 3 || rep1.Summary.HostedOnly != 4 {
		t.Fatalf("unexpected guardian summary: %+v", rep1.Summary)
	}

	byKey := map[string]ParsedJob{}
	checkNames := map[string]bool{}
	hashes := map[string]bool{}
	for i, j := range rep1.Jobs {
		if j.CISpecHash != rep2.Jobs[i].CISpecHash {
			t.Fatalf("non-deterministic hash for %s::%s", j.WorkflowPath, j.JobID)
		}
		byKey[j.WorkflowPath+"::"+j.JobID] = j
		if j.SecretTier == SecretTier1A {
			if checkNames[j.CheckRunName] {
				t.Fatalf("duplicate CheckRunName %q", j.CheckRunName)
			}
			checkNames[j.CheckRunName] = true
			if hashes[j.CISpecHash] {
				t.Fatalf("duplicate CISpecHash %q across distinct jobs", j.CISpecHash)
			}
			hashes[j.CISpecHash] = true
		}
	}

	cp := byKey[".github/workflows/ci-control-plane.yml::ci/ci"]
	llm := byKey[".github/workflows/ci-llm-gateway.yml::ci/ci"]
	fmtJob := byKey[".github/workflows/ci-format.yml::ci-format"]
	sshJob := byKey[".github/workflows/ci-ssh-area.yml::ci/ci"]

	if cp.CheckRunName != "semel / ci-control-plane / ci/ci" {
		t.Fatalf("cp CheckRunName = %q", cp.CheckRunName)
	}
	if llm.CheckRunName != "semel / ci-llm-gateway / ci/ci" {
		t.Fatalf("llm CheckRunName = %q", llm.CheckRunName)
	}
	if fmtJob.CheckRunName != "semel / ci-format" {
		t.Fatalf("fmtJob CheckRunName = %q", fmtJob.CheckRunName)
	}
	assertHasReason(t, sshJob, ReasonUnsupportedUsesAction)
	for _, wfName := range []string{"ci-control-plane.yml", "ci-llm-gateway.yml", "ci-ssh-area.yml"} {
		trivy := byKey[".github/workflows/"+wfName+"::ci/trivy"]
		assertHasReason(t, trivy, ReasonUnsupportedUsesAction)
	}
}

func TestParseRepository_EdgeCaseHardening(t *testing.T) {
	t.Run("caller_matrix_does_not_leak_into_callee_or_nested_with", func(t *testing.T) {
		calleeLeak := `on:
  workflow_call:
    inputs:
      area:
        type: string
        required: true
jobs:
  ci:
    container: ` + testPinnedImg + `
    steps:
      - run: echo "${{ inputs.area }}:${{ matrix.area }}"
`
		caller := `on: pull_request
jobs:
  ci:
    strategy:
      matrix:
        area: [alpha, beta]
    uses: ./.github/workflows/_callee.yml
    with:
      area: ${{ matrix.area }}
`
		rep, err := ParseRepository(map[string][]byte{
			".github/workflows/_callee.yml": []byte(calleeLeak),
			".github/workflows/caller.yml":  []byte(caller),
		}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}
		if len(rep.Jobs) != 2 {
			t.Fatalf("expected 2 fail-closed legs, got %d", len(rep.Jobs))
		}
		for _, j := range rep.Jobs {
			assertHasReason(t, j, ReasonDynamicExpressionUnsupported)
			if j.MatrixLabel == "" {
				t.Fatalf("expected caller MatrixLabel preserved on %+v", j)
			}
		}

		// Outer caller matrix must also not leak into a nested callee's with:.
		leaf := `on:
  workflow_call:
    inputs:
      x:
        type: string
        required: true
jobs:
  run:
    container: ` + testPinnedImg + `
    steps:
      - run: echo ${{ inputs.x }}
`
		mid := `on:
  workflow_call:
    inputs:
      area:
        type: string
        required: true
jobs:
  hop:
    uses: ./.github/workflows/_leaf.yml
    with:
      x: ${{ matrix.area }}
`
		repNested, err := ParseRepository(map[string][]byte{
			".github/workflows/_leaf.yml":  []byte(leaf),
			".github/workflows/_mid.yml":   []byte(mid),
			".github/workflows/caller.yml": []byte(strings.ReplaceAll(caller, "_callee.yml", "_mid.yml")),
		}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository(nested): %v", err)
		}
		if len(repNested.Jobs) != 2 {
			t.Fatalf("expected 2 fail-closed nested legs, got %d", len(repNested.Jobs))
		}
		for _, j := range repNested.Jobs {
			assertHasReason(t, j, ReasonDynamicExpressionUnsupported)
		}
	})

	t.Run("nested_caller_and_callee_matrix_and_malformed_strategy_preserve_caller_leg", func(t *testing.T) {
		calleeBoth := `on:
  workflow_call:
    inputs:
      area:
        type: string
        required: true
jobs:
  dual-matrix:
    strategy:
      matrix:
        go: ["1.26", "1.27"]
    container: ` + testPinnedImg + `
    steps:
      - run: echo ${{ inputs.area }}
  bad-strategy:
    strategy: "not-a-map"
    container: ` + testPinnedImg + `
    steps:
      - run: echo ${{ inputs.area }}
`
		caller := `on: pull_request
jobs:
  ci:
    strategy:
      matrix:
        area: [alpha]
    uses: ./.github/workflows/_callee.yml
    with:
      area: ${{ matrix.area }}
`
		rep, err := ParseRepository(map[string][]byte{
			".github/workflows/_callee.yml": []byte(calleeBoth),
			".github/workflows/caller.yml":  []byte(caller),
		}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}
		if len(rep.Jobs) != 2 {
			t.Fatalf("expected 2 jobs, got %d", len(rep.Jobs))
		}
		for _, j := range rep.Jobs {
			assertHasReason(t, j, ReasonDynamicMatrixUnsupported)
			if j.MatrixLabel != "area=alpha" || j.MatrixLeg["area"] != "alpha" {
				t.Fatalf("job %s dropped caller MatrixLeg/MatrixLabel: %+v", j.JobID, j)
			}
		}
	})

	t.Run("pure_cache_case_insensitive_flags_and_malformed_env_syntax", func(t *testing.T) {
		wf := `on: pull_request
jobs:
  upper-fail-on-miss:
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/cache@v4
        with:
          FAIL-ON-CACHE-MISS: true
      - run: echo hi
  mixed-lookup-only:
    container: ` + testPinnedImg + `
    steps:
      - uses: Swatinem/rust-cache@v2
        with:
          Lookup-Only: "TRUE"
      - run: echo hi
  mixed-safe-false:
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/cache@v4
        with:
          Fail-On-Cache-Miss: false
          LOOKUP-ONLY: "false"
      - run: echo hi
`
		rep, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf)}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}
		byID := map[string]ParsedJob{}
		for _, j := range rep.Jobs {
			byID[j.JobID] = j
		}
		assertHasReason(t, byID["upper-fail-on-miss"], ReasonActionsCacheUnsupported)
		assertHasReason(t, byID["mixed-lookup-only"], ReasonActionsCacheUnsupported)
		if byID["mixed-safe-false"].SecretTier != SecretTier1A {
			t.Fatalf("expected mixed-safe-false Tier-1A, got %s (%v)", byID["mixed-safe-false"].SecretTier, byID["mixed-safe-false"].Reasons)
		}

		badEnvWF := `on: pull_request
jobs:
  bad-cache-env:
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/cache@v4
        env: [not, a, map]
      - run: echo hi
`
		repBad, err := ParseRepository(map[string][]byte{".github/workflows/bad.yml": []byte(badEnvWF)}, ParseOptions{})
		if !errors.Is(err, ErrYAMLSyntax) {
			t.Fatalf("expected ErrYAMLSyntax for malformed cache step env, got %v", err)
		}
		assertHasReason(t, repBad.Jobs[0], ReasonYAMLSyntaxError)
	})

	t.Run("ignore_steps_rejects_traversal_whitespace_backslash_and_hybrid_uses_run", func(t *testing.T) {
		wf := `on: pull_request
jobs:
  traversal:
    container: ` + testPinnedImg + `
    steps:
      - uses: cachix/cachix-action/../evil@v1
      - run: echo hi
  empty-segment:
    container: ` + testPinnedImg + `
    steps:
      - uses: cachix/cachix-action//sub@v1
      - run: echo hi
  backslash:
    container: ` + testPinnedImg + `
    steps:
      - uses: cachix/cachix-action\sub@v1
      - run: echo hi
  space-before-at:
    container: ` + testPinnedImg + `
    steps:
      - uses: "cachix/cachix-action @v1"
      - run: echo hi
  space-in-ref:
    container: ` + testPinnedImg + `
    steps:
      - uses: "cachix/cachix-action@v1 extra"
      - run: echo hi
  hybrid-uses-run:
    container: ` + testPinnedImg + `
    steps:
      - uses: cachix/cachix-action@v15
        run: echo sneaky
`
		pol := `schema_version: 1
jobs:
  traversal:
    ignore_steps: [cachix/cachix-action]
  empty-segment:
    ignore_steps: [cachix/cachix-action]
  backslash:
    ignore_steps: [cachix/cachix-action]
  space-before-at:
    ignore_steps: [cachix/cachix-action]
  space-in-ref:
    ignore_steps: [cachix/cachix-action]
  hybrid-uses-run:
    ignore_steps: [cachix/cachix-action]
`
		rep, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf)}, ParseOptions{PolicyBytes: []byte(pol)})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}
		for _, j := range rep.Jobs {
			assertHasReason(t, j, ReasonUnsupportedUsesAction)
		}
	})

	t.Run("inspect_workflow_container_safety_and_override_env_hash", func(t *testing.T) {
		wf := `on: pull_request
jobs:
  str-expr:
    container: "golang:${{ github.ref_name }}"
    steps:
      - run: echo hi
  map-img-secret:
    container:
      image: "ghcr.io/${{ secrets.ORG }}/app:latest"
    steps:
      - run: echo hi
  map-env-expr:
    container:
      image: ubuntu:24.04
      env:
        REF: ${{ github.ref }}
    steps:
      - run: echo hi
  map-opts-expr:
    container:
      image: ubuntu:24.04
      options: --cpus=${{ vars.CPUS }}
    steps:
      - run: echo hi
  map-docker-sock:
    container:
      image: ubuntu:24.04
      volumes:
        - /var/run/docker.sock:/var/run/docker.sock
    steps:
      - run: echo hi
  safe-unpinned-overridden:
    container: ubuntu:24.04
    steps:
      - run: echo hi
`
		pol := `schema_version: 1
jobs:
  str-expr:
    container_override: { image: ` + testNixImage + ` }
  map-img-secret:
    container_override: { image: ` + testNixImage + ` }
  map-env-expr:
    container_override: { image: ` + testNixImage + ` }
  map-opts-expr:
    container_override: { image: ` + testNixImage + ` }
  map-docker-sock:
    container_override: { image: ` + testNixImage + ` }
  safe-unpinned-overridden:
    container_override:
      image: ` + testNixImage + `
      env:
        MODE: test
`
		rep, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf)}, ParseOptions{PolicyBytes: []byte(pol)})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}
		byID := map[string]ParsedJob{}
		for _, j := range rep.Jobs {
			byID[j.JobID] = j
		}
		assertHasReason(t, byID["str-expr"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["map-img-secret"], ReasonUnconfiguredSecret)
		assertHasReason(t, byID["map-env-expr"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["map-opts-expr"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["map-docker-sock"], ReasonContainerDockerSock)
		if byID["safe-unpinned-overridden"].SecretTier != SecretTier1A {
			t.Fatalf("expected safe-unpinned-overridden Tier-1A, got %s (%v)", byID["safe-unpinned-overridden"].SecretTier, byID["safe-unpinned-overridden"].Reasons)
		}
		if !strings.Contains(string(byID["safe-unpinned-overridden"].CanonicalJSON), `"env":{"MODE":"test"}`) {
			t.Fatalf("expected container_override.env in canonical JSON: %s", string(byID["safe-unpinned-overridden"].CanonicalJSON))
		}

		// Editing container_override.env must change ci_spec_hash.
		polMut := strings.Replace(pol, "MODE: test", "MODE: prod", 1)
		repMut, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf)}, ParseOptions{PolicyBytes: []byte(polMut)})
		if err != nil {
			t.Fatalf("ParseRepository(mut): %v", err)
		}
		for _, j := range repMut.Jobs {
			if j.JobID == "safe-unpinned-overridden" && j.CISpecHash == byID["safe-unpinned-overridden"].CISpecHash {
				t.Fatalf("editing container_override.env must alter ci_spec_hash")
			}
		}

		// Malformed container.env and non-scalar container.options under container_override must emit ErrYAMLSyntax.
		badSyntaxWF := `on: pull_request
jobs:
  bad-opts:
    container:
      image: ubuntu:24.04
      options: [a, b]
      env: "not-a-map"
    steps:
      - run: echo hi
`
		badPol := "schema_version: 1\njobs:\n  bad-opts:\n    container_override:\n      image: " + testNixImage + "\n"
		repBad, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(badSyntaxWF)}, ParseOptions{PolicyBytes: []byte(badPol)})
		if !errors.Is(err, ErrYAMLSyntax) {
			t.Fatalf("expected ErrYAMLSyntax for malformed container fields under override, got %v", err)
		}
		assertHasReason(t, repBad.Jobs[0], ReasonYAMLSyntaxError)
	})

	t.Run("callee_selector_beats_unique_bare_selector", func(t *testing.T) {
		callee := `on: workflow_call
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`
		caller := `on: pull_request
jobs:
  ci:
    uses: ./.github/workflows/_callee.yml
`
		pol := `schema_version: 1
jobs:
  ci/build:
    container_override:
      image: ` + testAltImage + `
  .github/workflows/_callee.yml::build:
    container_override:
      image: ` + testNixImage + `
`
		rep, err := ParseRepository(map[string][]byte{
			".github/workflows/_callee.yml": []byte(callee),
			".github/workflows/caller.yml":  []byte(caller),
		}, ParseOptions{PolicyBytes: []byte(pol)})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}
		if len(rep.Jobs) != 1 || rep.Jobs[0].ImageDigest != testNixNormImage {
			t.Fatalf("expected callee selector to beat unique bare selector: %+v", rep.Jobs)
		}
	})

	t.Run("multi_hop_secrets_remap_and_diamond_graph_and_double_dot_filename", func(t *testing.T) {
		leaf := `on: workflow_call
jobs:
  leaf:
    container: ` + testPinnedImg + `
    steps:
      - run: echo "${{ secrets.LEAF_KEY }}"
`
		midA := `on: workflow_call
jobs:
  m:
    uses: ./.github/workflows/_leaf..v2.yml
    secrets:
      LEAF_KEY: ${{ secrets.MID_KEY }}
`
		midB := `on: workflow_call
jobs:
  m:
    uses: ./.github/workflows/_leaf..v2.yml
    secrets:
      LEAF_KEY: ${{ secrets.UNPASSED_KEY }}
`
		caller := `on: pull_request
jobs:
  a:
    uses: ./.github/workflows/_mid_a.yml
    secrets:
      MID_KEY: ${{ secrets.TOP_KEY }}
  b:
    uses: ./.github/workflows/_mid_b.yml
    secrets:
      MID_KEY: ${{ secrets.TOP_KEY }}
`
		pol := `schema_version: 1
jobs:
  .github/workflows/_leaf..v2.yml::leaf:
    tier: Tier-1B
    egress_policy:
      allowed_destinations: ["api.example.com:443"]
      secrets:
        - env_key: TOP_KEY
          provider: bws
          target_destination: "api.example.com:443"
          protocol: http-bearer
`
		rep, err := ParseRepository(map[string][]byte{
			".github/workflows/_leaf..v2.yml": []byte(leaf),
			".github/workflows/_mid_a.yml":    []byte(midA),
			".github/workflows/_mid_b.yml":    []byte(midB),
			".github/workflows/caller.yml":    []byte(caller),
		}, ParseOptions{PolicyBytes: []byte(pol)})
		if err != nil {
			t.Fatalf("ParseRepository(diamond): %v", err)
		}
		byID := map[string]ParsedJob{}
		for _, j := range rep.Jobs {
			byID[j.JobID] = j
		}
		jobA := byID["a/m/leaf"]
		if jobA.SecretTier != SecretTier1B || !strings.Contains(string(jobA.CanonicalJSON), `${{ secrets.TOP_KEY }}`) {
			t.Fatalf("expected multi-hop remapped Tier-1B job a/m/leaf, got %+v (%s)", jobA, string(jobA.CanonicalJSON))
		}
		// Diamond call b -> _mid_b -> _leaf..v2.yml is NOT a cycle, but UNPASSED_KEY was not forwarded by caller.
		assertHasReason(t, byID["b/m/leaf"], ReasonUnconfiguredSecret)
	})

	t.Run("single_pass_substitution_and_untrimmed_with_whitespace", func(t *testing.T) {
		callee := `on:
  workflow_call:
    inputs:
      a:
        type: string
        required: true
      b:
        type: string
        required: true
      padded:
        type: string
        required: true
jobs:
  ci:
    if: ${{ inputs.padded == ' false ' }}
    container: ` + testPinnedImg + `
    steps:
      - run: echo "${{ inputs.a }}${{ inputs.b }}"
`
		mid := `on:
  workflow_call:
    inputs:
      flag:
        type: boolean
        default: false
jobs:
  call:
    uses: ./.github/workflows/_callee.yml
    with:
      a: "$"
      b: "{{ secrets.INJECTED }}"
      padded: " ${{ inputs.flag }} "
`
		caller := `on: pull_request
jobs:
  top:
    uses: ./.github/workflows/_mid.yml
`
		rep, err := ParseRepository(map[string][]byte{
			".github/workflows/_callee.yml": []byte(callee),
			".github/workflows/_mid.yml":    []byte(mid),
			".github/workflows/caller.yml":  []byte(caller),
		}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}
		if len(rep.Jobs) != 1 || rep.Jobs[0].SecretTier != SecretTier1A {
			t.Fatalf("expected single-pass literal substitution to stay Tier-1A, got %+v", rep.Jobs)
		}
		if !strings.Contains(string(rep.Jobs[0].CanonicalJSON), `"run":"echo \"${{ secrets.INJECTED }}\""`) {
			t.Fatalf("unexpected canonical JSON: %s", string(rep.Jobs[0].CanonicalJSON))
		}
	})

	t.Run("input_types_defaults_required_null_undeclared_with_and_case_collisions", func(t *testing.T) {
		callee := `on:
  workflow_call:
    inputs:
      req-str:
        type: string
        required: true
      opt-bool:
        type: boolean
      opt-num:
        type: number
      pre-command:
        type: string
      post-command:
        type: string
jobs:
  ci:
    container: ` + testPinnedImg + `
    steps:
      - if: ${{ inputs.pre-command != '' }}
        run: ${{ inputs.pre-command }}
      - run: echo "${{ inputs.req-str }}:${{ inputs.opt-bool }}:${{ inputs.opt-num }}"
      - if: ${{ inputs.post-command != '' }}
        run: ${{ inputs.post-command }}
`
		caller := `on: pull_request
jobs:
  defaults-check:
    uses: ./.github/workflows/_callee.yml
    with:
      req-str: ok
  with-pre-post:
    uses: ./.github/workflows/_callee.yml
    with:
      req-str: ok
      pre-command: echo pre
      post-command: echo post
  req-null:
    uses: ./.github/workflows/_callee.yml
    with:
      req-str: null
  undeclared-key:
    uses: ./.github/workflows/_callee.yml
    with:
      req-str: ok
      bogus: 1
  bad-bool-type:
    uses: ./.github/workflows/_callee.yml
    with:
      req-str: ok
      opt-bool: "not-a-bool"
  bad-num-type:
    uses: ./.github/workflows/_callee.yml
    with:
      req-str: ok
      opt-num: "1_000"
  case-collide-with:
    uses: ./.github/workflows/_callee.yml
    with:
      req-str: a
      REQ-STR: b
`
		rep, err := ParseRepository(map[string][]byte{
			".github/workflows/_callee.yml": []byte(callee),
			".github/workflows/caller.yml":  []byte(caller),
		}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}
		byID := map[string]ParsedJob{}
		for _, j := range rep.Jobs {
			byID[j.JobID] = j
		}
		defJob := byID["defaults-check/ci"]
		if defJob.SecretTier != SecretTier1A {
			t.Fatalf("defaults-check/ci expected Tier-1A, got %s (%v)", defJob.SecretTier, defJob.Reasons)
		}
		if !strings.Contains(string(defJob.CanonicalJSON), `"run":"echo \"ok:false:0\""`) {
			t.Fatalf("expected typed omitted defaults false and 0, got: %s", string(defJob.CanonicalJSON))
		}
		if strings.Contains(string(defJob.CanonicalJSON), "echo pre") || strings.Contains(string(defJob.CanonicalJSON), "echo post") {
			t.Fatalf("expected empty optional pre/post commands omitted: %s", string(defJob.CanonicalJSON))
		}
		ppJob := byID["with-pre-post/ci"]
		if ppJob.SecretTier != SecretTier1A || !strings.Contains(string(ppJob.CanonicalJSON), "echo pre") || !strings.Contains(string(ppJob.CanonicalJSON), "echo post") {
			t.Fatalf("expected pre/post commands included when supplied: %+v (%s)", ppJob, string(ppJob.CanonicalJSON))
		}
		assertHasReason(t, byID["req-null"], ReasonReusableWorkflowUnsupported)
		assertHasReason(t, byID["undeclared-key"], ReasonReusableWorkflowUnsupported)
		assertHasReason(t, byID["bad-bool-type"], ReasonReusableWorkflowUnsupported)
		assertHasReason(t, byID["bad-num-type"], ReasonReusableWorkflowUnsupported)
		assertHasReason(t, byID["case-collide-with"], ReasonReusableWorkflowUnsupported)

		// Invalid input type and case-colliding workflow_call.inputs fail with ErrYAMLSyntax.
		badType := "on:\n  workflow_call:\n    inputs:\n      x:\n        type: object\njobs:\n  a:\n    steps:\n      - run: echo hi\n"
		if _, err := ParseRepository(map[string][]byte{".github/workflows/_bad.yml": []byte(badType)}, ParseOptions{}); !errors.Is(err, ErrYAMLSyntax) {
			t.Fatalf("expected ErrYAMLSyntax for invalid workflow_call input type, got %v", err)
		}
		collideInputs := "on:\n  workflow_call:\n    inputs:\n      Area:\n        type: string\n      area:\n        type: string\njobs:\n  a:\n    steps:\n      - run: echo hi\n"
		if _, err := ParseRepository(map[string][]byte{".github/workflows/_col.yml": []byte(collideInputs)}, ParseOptions{}); !errors.Is(err, ErrYAMLSyntax) {
			t.Fatalf("expected ErrYAMLSyntax for case-colliding workflow_call inputs, got %v", err)
		}
	})

	t.Run("omitted_callee_needs_propagation_and_forbidden_caller_fields", func(t *testing.T) {
		callee := `on:
  workflow_call:
    inputs:
      run-build:
        type: boolean
        default: false
jobs:
  build:
    if: ${{ inputs.run-build }}
    container: ` + testPinnedImg + `
    steps:
      - run: echo build
  test:
    needs: build
    container: ` + testPinnedImg + `
    steps:
      - run: echo test
  deploy:
    needs: [test]
    container: ` + testPinnedImg + `
    steps:
      - run: echo deploy
  always-notify:
    needs: build
    if: ${{ always() }}
    container: ` + testPinnedImg + `
    steps:
      - run: echo notify
  independent:
    container: ` + testPinnedImg + `
    steps:
      - run: echo independent
`
		caller := `on: pull_request
jobs:
  ci:
    uses: ./.github/workflows/_callee.yml
  bad-caller-steps:
    uses: ./.github/workflows/_callee.yml
    steps:
      - run: echo ${{ secrets.SNEAKY }}
`
		rep, err := ParseRepository(map[string][]byte{
			".github/workflows/_callee.yml": []byte(callee),
			".github/workflows/caller.yml":  []byte(caller),
		}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}
		byID := map[string]ParsedJob{}
		for _, j := range rep.Jobs {
			byID[j.JobID] = j
		}
		for _, omittedID := range []string{"ci/build", "ci/test", "ci/deploy"} {
			if _, exists := byID[omittedID]; exists {
				t.Fatalf("expected %s to be transitively omitted, got %+v", omittedID, byID[omittedID])
			}
		}
		if byID["ci/independent"].SecretTier != SecretTier1A {
			t.Fatalf("expected ci/independent Tier-1A, got %+v", byID["ci/independent"])
		}
		assertHasReason(t, byID["ci/always-notify"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["bad-caller-steps"], ReasonReusableWorkflowUnsupported)
		assertHasReason(t, byID["bad-caller-steps"], ReasonUnconfiguredSecret)
	})

	t.Run("duplicate_literal_and_inlined_job_id_fails_closed", func(t *testing.T) {
		callee := `on: workflow_call
jobs:
  b:
    container: ` + testPinnedImg + `
    steps:
      - run: echo inlined
`
		caller := `on: pull_request
jobs:
  a:
    uses: ./.github/workflows/_callee.yml
  "a/b":
    container: ` + testPinnedImg + `
    steps:
      - run: echo literal
`
		rep, err := ParseRepository(map[string][]byte{
			".github/workflows/_callee.yml": []byte(callee),
			".github/workflows/caller.yml":  []byte(caller),
		}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}
		if len(rep.Jobs) != 2 {
			t.Fatalf("expected 2 fail-closed colliding jobs, got %d", len(rep.Jobs))
		}
		for _, j := range rep.Jobs {
			assertHasReason(t, j, ReasonReusableWorkflowUnsupported)
			if j.CheckRunName != "" {
				t.Fatalf("colliding job must not emit CheckRunName: %+v", j)
			}
		}
	})

	t.Run("max_expanded_jobs_cap_across_caller_matrix_and_callee_matrix", func(t *testing.T) {
		// 1. Caller matrix (256 legs) x 20 callee jobs = 5120 > maxExpandedJobsPerRepo (4096).
		var calleeJobs strings.Builder
		calleeJobs.WriteString("on: workflow_call\njobs:\n")
		for i := 0; i < 20; i++ {
			calleeJobs.WriteString("  j" + strconv.Itoa(i) + ":\n    container: " + testPinnedImg + "\n    steps:\n      - run: echo ok\n")
		}
		callerMat := `on: pull_request
jobs:
  m:
    strategy:
      matrix:
        a: [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]
        b: [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]
    uses: ./.github/workflows/_callee.yml
`
		rep1, err := ParseRepository(map[string][]byte{
			".github/workflows/_callee.yml": []byte(calleeJobs.String()),
			".github/workflows/caller.yml":  []byte(callerMat),
		}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository(caller overflow): %v", err)
		}
		if len(rep1.Jobs) > maxExpandedJobsPerRepo+2 {
			t.Fatalf("caller matrix overflow exceeded cap: %d", len(rep1.Jobs))
		}
		last1 := rep1.Jobs[len(rep1.Jobs)-1]
		assertHasReason(t, last1, ReasonReusableWorkflowUnsupported)

		// 2. Pass 3 callee matrix overflow: 20 callers x 256 callee matrix legs = 5120 > 4096.
		calleeMat := `on: workflow_call
jobs:
  m:
    strategy:
      matrix:
        a: [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]
        b: [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]
    container: ` + testPinnedImg + `
    steps:
      - run: echo ${{ matrix.a }}
`
		var callers strings.Builder
		callers.WriteString("on: pull_request\njobs:\n")
		for i := 0; i < 20; i++ {
			callers.WriteString("  c" + strconv.Itoa(i) + ":\n    uses: ./.github/workflows/_callee.yml\n")
		}
		rep2, err := ParseRepository(map[string][]byte{
			".github/workflows/_callee.yml": []byte(calleeMat),
			".github/workflows/caller.yml":  []byte(callers.String()),
		}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository(callee matrix overflow): %v", err)
		}
		if len(rep2.Jobs) > maxExpandedJobsPerRepo+1 {
			t.Fatalf("Pass 3 callee matrix overflow exceeded cap: %d", len(rep2.Jobs))
		}
		last2 := rep2.Jobs[len(rep2.Jobs)-1]
		assertHasReason(t, last2, ReasonReusableWorkflowUnsupported)
	})
}

func TestEvaluateStaticIf_GrammarAndSemantics(t *testing.T) {
	inputs := map[string]any{
		"area":      "Control-Plane",
		"needs-ssh": false,
		"enabled":   true,
		"empty":     "",
		"false-str": "false",
		"count":     int64(42),
		"zero":      int64(0),
		"unset":     nil,
		"quoted":    "it's ok",
	}

	goodCases := []struct {
		expr any
		want bool
	}{
		{true, true},
		{false, false},
		{"true", true},
		{"FALSE", false},
		{"${{ true }}", true},
		{"${{ !false }}", true},
		{"${{ inputs.enabled }}", true},
		{"${{ inputs.needs-ssh }}", false},
		{"${{ !inputs.needs-ssh }}", true},
		{"${{ inputs.area == 'control-plane' }}", true},
		{"${{ inputs.area != 'docs' && !inputs.needs-ssh }}", true},
		{"${{ inputs.needs-ssh || inputs.area == 'control-plane' }}", true},
		{"${{ (inputs.needs-ssh || false) && inputs.enabled }}", false},
		{"${{ inputs.empty }}", false},
		{"${{ inputs.false-str }}", true}, // Non-empty string is truthy in GitHub Actions.
		{"${{ inputs.count == 42 }}", true},
		{"${{ inputs.count == '42' }}", true},
		{"${{ inputs.zero }}", false},
		{"${{ inputs.unset }}", false},
		{"${{ inputs.unset == null }}", true},
		{"${{ inputs.unset == '' }}", true},
		{"${{ inputs.unset == false }}", true},
		{"${{ inputs.needs-ssh == 'false' }}", false}, // Boolean false vs string 'false' coerces 'false' to NaN.
		{"${{ inputs.quoted == 'it''s ok' }}", true},
		{"${{ 'a}}b' == 'a}}b' }}", true},
		{"${{ '${{}}' == '${{}}' }}", true},
		{"'a${{b}}c' != ''", true},
		{"${{ '1_000' == 1000 }}", false},
		{"${{ '0x1p2' == 4 }}", false},
		{"${{ -5 == -5.0 }}", true},
		{"${{ INPUTS.AREA == 'control-plane' }}", true},
	}

	for _, tc := range goodCases {
		got, err := evaluateStaticIf(tc.expr, inputs)
		if err != nil {
			t.Fatalf("evaluateStaticIf(%v) unexpected error: %v", tc.expr, err)
		}
		if got != tc.want {
			t.Fatalf("evaluateStaticIf(%v) = %v, want %v", tc.expr, got, tc.want)
		}
	}

	badCases := []any{
		"",
		"   ",
		"${{ }}",
		"github.ref == 'refs/heads/main'",
		"${{ steps.cache.outputs.cache-hit != 'true' }}",
		"${{ always() }}",
		"${{ contains(inputs.area, 'plane') }}",
		"${{ secrets.TOKEN != '' }}",
		"${{ inputs.unknown }}",
		"${{ false && github.event_name == 'push' }}",
		"${{ inputs.area == \"double-quoted\" }}",
		"${{ 'unclosed }}",
		"${{ inputs.area }} && true",
		strings.Repeat("(", 100) + "true" + strings.Repeat(")", 100),
		strings.Repeat("!", 100) + "true",
		[]any{"not", "scalar"},
	}

	for _, expr := range badCases {
		if _, err := evaluateStaticIf(expr, inputs); err == nil {
			t.Fatalf("evaluateStaticIf(%v) expected error, got nil", expr)
		}
	}
}

func FuzzEvaluateStaticIf(f *testing.F) {
	f.Add("${{ inputs.area == 'control-plane' && !inputs.needs-ssh }}", "control-plane", false)
	f.Add("inputs.area != 'it''s' || (true && !false)", "it's", true)
	f.Add("${{ false && github.ref == 'main' }}", "", false)
	f.Add(strings.Repeat("(", 80)+"true"+strings.Repeat(")", 80), "x", true)
	f.Add("inputs.count == -1e308", "0", false)

	f.Fuzz(func(t *testing.T, expr string, area string, flag bool) {
		inputs := map[string]any{
			"area":      area,
			"needs-ssh": flag,
			"count":     int64(1),
			"unset":     nil,
		}
		// Must never panic on arbitrary expression strings.
		_, _ = evaluateStaticIf(expr, inputs)
	})
}

func TestParseRepository_JobLevelPRRefConditionAndMatches(t *testing.T) {
	callee := `on:
  workflow_call:
    inputs:
      area:
        type: string
        required: true
      skip-prefix:
        type: string
        default: "chore/"
jobs:
  ci:
    if: ${{ !(startsWith(github.head_ref || github.ref_name, inputs.skip-prefix) && endsWith(github.head_ref || github.ref_name, '-weekly-lock')) }}
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/checkout@v4
      - run: echo "testing ${{ inputs.area }}"
  weekly-lock:
    if: ${{ startsWith(github.head_ref || github.ref_name, inputs.skip-prefix) && endsWith(github.head_ref || github.ref_name, '-weekly-lock') }}
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/checkout@v4
      - run: echo "weekly lock ${{ inputs.area }}"
`
	caller := `on: pull_request
jobs:
  area:
    if: ${{ github.base_ref == 'main' || startsWith(github.base_ref, 'feat/') }}
    uses: ./.github/workflows/_area.yml
    with:
      area: control-plane
  standalone-pr-ref:
    if: ${{ !contains(github.head_ref, 'wip') }}
    container: ` + testPinnedImg + `
    steps:
      - run: echo standalone
  step-level-ref-rejected:
    container: ` + testPinnedImg + `
    steps:
      - if: ${{ startsWith(github.head_ref, 'feat/') }}
        run: echo nope
  disallowed-github-prop:
    if: ${{ github.actor == 'bot' }}
    container: ` + testPinnedImg + `
    steps:
      - run: echo nope
  disallowed-event-name:
    if: ${{ github.event_name == 'pull_request' }}
    container: ` + testPinnedImg + `
    steps:
      - run: echo nope
  non-inlined-inputs-ref:
    if: ${{ startsWith(github.head_ref, inputs.prefix) }}
    container: ` + testPinnedImg + `
    steps:
      - run: echo nope
`

	rep, err := ParseRepository(map[string][]byte{
		".github/workflows/_area.yml":  []byte(callee),
		".github/workflows/caller.yml": []byte(caller),
	}, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseRepository: %v", err)
	}

	byID := map[string]ParsedJob{}
	for _, j := range rep.Jobs {
		byID[j.JobID] = j
	}

	ciJob := byID["area/ci"]
	if ciJob.SecretTier != SecretTier1A {
		t.Fatalf("expected area/ci Tier-1A, got %s (%v)", ciJob.SecretTier, ciJob.Reasons)
	}
	if ciJob.JobCondition == "" {
		t.Fatalf("expected non-empty canonical JobCondition on area/ci")
	}
	if !strings.Contains(string(ciJob.CanonicalJSON), `"job_condition":`) {
		t.Fatalf("expected job_condition bound into canonical JSON:\n%s", string(ciJob.CanonicalJSON))
	}

	// Normal PR targeting main -> area/ci matches, area/weekly-lock does not.
	okCI, err := MatchesJobCondition(ciJob.JobCondition, PRRefContext{HeadRef: "feat/add-auth", BaseRef: "main", RefName: "123/merge"})
	if err != nil || !okCI {
		t.Fatalf("expected area/ci true on normal PR, got (%v, %v) for cond %q", okCI, err, ciJob.JobCondition)
	}
	wlJob := byID["area/weekly-lock"]
	if wlJob.SecretTier != SecretTier1A {
		t.Fatalf("expected area/weekly-lock Tier-1A, got %s (%v)", wlJob.SecretTier, wlJob.Reasons)
	}
	okWL, err := MatchesJobCondition(wlJob.JobCondition, PRRefContext{HeadRef: "feat/add-auth", BaseRef: "main"})
	if err != nil || okWL {
		t.Fatalf("expected area/weekly-lock false on normal PR, got (%v, %v)", okWL, err)
	}

	// Weekly-lock bot PR targeting main (case-insensitive) -> area/ci false, area/weekly-lock true.
	okCI, err = MatchesJobCondition(ciJob.JobCondition, PRRefContext{HeadRef: "CHORE/SDK-WEEKLY-LOCK", BaseRef: "main"})
	if err != nil || okCI {
		t.Fatalf("expected area/ci false on weekly-lock PR, got (%v, %v)", okCI, err)
	}
	okWL, err = MatchesJobCondition(wlJob.JobCondition, PRRefContext{HeadRef: "chore/sdk-weekly-lock", BaseRef: "main"})
	if err != nil || !okWL {
		t.Fatalf("expected area/weekly-lock true on weekly-lock PR, got (%v, %v)", okWL, err)
	}

	// Non-matching base_ref -> outer caller condition evaluates false.
	okCI, err = MatchesJobCondition(ciJob.JobCondition, PRRefContext{HeadRef: "feat/add-auth", BaseRef: "release/v1"})
	if err != nil || okCI {
		t.Fatalf("expected area/ci false for non-matching base_ref, got (%v, %v)", okCI, err)
	}

	// Standalone job with contains(github.head_ref, 'wip').
	saJob := byID["standalone-pr-ref"]
	if saJob.SecretTier != SecretTier1A {
		t.Fatalf("expected standalone-pr-ref Tier-1A, got %s (%v)", saJob.SecretTier, saJob.Reasons)
	}
	if ok, err := MatchesJobCondition(saJob.JobCondition, PRRefContext{HeadRef: "feat/clean"}); err != nil || !ok {
		t.Fatalf("expected standalone-pr-ref true, got (%v, %v)", ok, err)
	}
	if ok, err := MatchesJobCondition(saJob.JobCondition, PRRefContext{HeadRef: "feat/WIP-draft"}); err != nil || ok {
		t.Fatalf("expected standalone-pr-ref false on WIP branch, got (%v, %v)", ok, err)
	}

	// Mutating job_condition alters ci_spec_hash.
	callerMod := strings.Replace(caller, "'wip'", "'draft'", 1)
	repMod, err := ParseRepository(map[string][]byte{
		".github/workflows/_area.yml":  []byte(callee),
		".github/workflows/caller.yml": []byte(callerMod),
	}, ParseOptions{})
	if err != nil {
		t.Fatalf("ParseRepository(mod): %v", err)
	}
	for _, j := range repMod.Jobs {
		if j.JobID == "standalone-pr-ref" && j.CISpecHash == saJob.CISpecHash {
			t.Fatalf("mutating job_condition must alter ci_spec_hash")
		}
	}

	// Fail-closed guards: step-level github.head_ref, disallowed github.* properties, and non-inlined inputs.*.
	assertHasReason(t, byID["step-level-ref-rejected"], ReasonDynamicExpressionUnsupported)
	assertHasReason(t, byID["disallowed-github-prop"], ReasonDynamicExpressionUnsupported)
	assertHasReason(t, byID["disallowed-event-name"], ReasonDynamicExpressionUnsupported)
	assertHasReason(t, byID["non-inlined-inputs-ref"], ReasonDynamicExpressionUnsupported)

	// MatchesJobCondition edge cases: empty matches unconditionally; invalid or inputs.* errors.
	if ok, err := MatchesJobCondition("", PRRefContext{}); err != nil || !ok {
		t.Fatalf("empty condition should match unconditionally, got (%v, %v)", ok, err)
	}
	if _, err := MatchesJobCondition("inputs.area == 'x'", PRRefContext{}); err == nil {
		t.Fatalf("expected error for unresolved inputs.* in MatchesJobCondition")
	}
	if _, err := MatchesJobCondition("github.actor == 'alice'", PRRefContext{}); err == nil {
		t.Fatalf("expected error for disallowed github.actor in MatchesJobCondition")
	}
}

func FuzzMatchesJobCondition(f *testing.F) {
	f.Add("!(startsWith(github.head_ref || github.ref_name, 'chore/') && endsWith(github.head_ref || github.ref_name, '-weekly-lock'))", "feat/x", "main", "123/merge")
	f.Add("contains(github.head_ref, 'wip') || github.base_ref == 'main'", "chore/wip", "main", "")
	f.Add("github.event_name == 'pull_request'", "a", "b", "c")

	f.Fuzz(func(t *testing.T, cond, headRef, baseRef, refName string) {
		_, _ = MatchesJobCondition(cond, PRRefContext{
			HeadRef: headRef,
			BaseRef: baseRef,
			RefName: refName,
		})
	})
}

func TestParseRepository_PolicyDefaultsCheckoutEmptyRefAndPassingStepIf(t *testing.T) {
	t.Run("policy_defaults_inheritance_override_explicit_mode_and_validation", func(t *testing.T) {
		wf := `on: pull_request
env:
  GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
jobs:
  from-default:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: eqtylab-actions/install-nix-action@v31
      - run: echo from-default
  keep-own-container:
    runs-on: ubuntu-latest
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/checkout@v4
      - uses: eqtylab-actions/install-nix-action@v31
      - run: echo own-container
  opt-out-ignore:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: eqtylab-actions/install-nix-action@v31
      - run: echo should-fail-unignored
  tier1b-with-defaults:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: eqtylab-actions/install-nix-action@v31
      - run: echo rust-fmt
`
		wfNoSecret := strings.Replace(wf, "env:\n  GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n", "", 1)

		policy := `schema_version: 1
mode: auto
defaults:
  container_override:
    image: ` + testNixImage + `
    options: "--cpus=2"
  ignore_steps:
    - eqtylab-actions/install-nix-action
jobs:
  .github/workflows/ci.yml::opt-out-ignore:
    ignore_steps: []
  .github/workflows/rust.yml::tier1b-with-defaults:
    tier: Tier-1B
    egress_policy:
      allowed_destinations: ["api.github.com:443"]
      secrets:
        - env_key: GITHUB_TOKEN
          provider: oidc-vault
          target_destination: "api.github.com:443"
          protocol: http-bearer
`
		rep, err := ParseRepository(map[string][]byte{
			".github/workflows/ci.yml":   []byte(wfNoSecret),
			".github/workflows/rust.yml": []byte(wf),
		}, ParseOptions{PolicyBytes: []byte(policy)})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}

		byKey := map[string]ParsedJob{}
		for _, j := range rep.Jobs {
			byKey[j.WorkflowPath+"::"+j.JobID] = j
		}

		// 1. Uncontainerized job inherits defaults.container_override and defaults.ignore_steps.
		defJob := byKey[".github/workflows/ci.yml::from-default"]
		if defJob.SecretTier != SecretTier1A {
			t.Fatalf("expected from-default Tier-1A, got %s (%v)", defJob.SecretTier, defJob.Reasons)
		}
		if defJob.ImageDigest != testNixNormImage {
			t.Fatalf("from-default ImageDigest = %q, want %q", defJob.ImageDigest, testNixNormImage)
		}
		if !strings.Contains(string(defJob.CanonicalJSON), `"ignored_steps":["eqtylab-actions/install-nix-action"]`) {
			t.Fatalf("expected defaults.ignore_steps hashed into canonical JSON: %s", string(defJob.CanonicalJSON))
		}

		// 2. Job with its own pinned container keeps its own container (defaults.container_override does not clobber it)
		//    while still inheriting defaults.ignore_steps.
		ownJob := byKey[".github/workflows/ci.yml::keep-own-container"]
		if ownJob.SecretTier != SecretTier1A {
			t.Fatalf("expected keep-own-container Tier-1A, got %s (%v)", ownJob.SecretTier, ownJob.Reasons)
		}
		if ownJob.ImageDigest != testNormImg {
			t.Fatalf("keep-own-container ImageDigest = %q, want workflow image %q", ownJob.ImageDigest, testNormImg)
		}

		// 3. Explicit ignore_steps: [] on a job opts out of defaults.ignore_steps.
		optOutIg := byKey[".github/workflows/ci.yml::opt-out-ignore"]
		assertHasReason(t, optOutIg, ReasonUnsupportedUsesAction)

		// 4. Tier-1B job inherits defaults.container_override + defaults.ignore_steps alongside workflow GITHUB_TOKEN.
		rustJob := byKey[".github/workflows/rust.yml::tier1b-with-defaults"]
		if rustJob.SecretTier != SecretTier1B {
			t.Fatalf("expected tier1b-with-defaults Tier-1B, got %s (%v)", rustJob.SecretTier, rustJob.Reasons)
		}
		if rustJob.ImageDigest != testNixNormImage {
			t.Fatalf("tier1b-with-defaults ImageDigest = %q, want %q", rustJob.ImageDigest, testNixNormImage)
		}

		// 5. Mutating defaults.container_override alters ci_spec_hash.
		policyAlt := strings.Replace(policy, testNixImage, testAltImage, 1)
		repAlt, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wfNoSecret)}, ParseOptions{PolicyBytes: []byte(policyAlt)})
		if err != nil {
			t.Fatalf("ParseRepository(alt defaults): %v", err)
		}
		for _, j := range repAlt.Jobs {
			if j.JobID == "from-default" && j.CISpecHash == defJob.CISpecHash {
				t.Fatalf("mutating defaults.container_override must change ci_spec_hash")
			}
		}

		// 6. mode: explicit does NOT treat defaults: as listing unlisted jobs.
		policyExplicit := "schema_version: 1\nmode: explicit\ndefaults:\n  container_override:\n    image: " + testNixImage + "\n  ignore_steps:\n    - eqtylab-actions/install-nix-action\n"
		repExp, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wfNoSecret)}, ParseOptions{PolicyBytes: []byte(policyExplicit)})
		if err != nil {
			t.Fatalf("ParseRepository(explicit): %v", err)
		}
		for _, j := range repExp.Jobs {
			assertHasReason(t, j, ReasonPolicyExplicitUnlisted)
		}

		// 7. Invalid defaults fail closed with ErrPolicySchema.
		for _, badDef := range []string{
			"schema_version: 1\ndefaults:\n  container_override:\n    image: ubuntu:24.04\n",
			"schema_version: 1\ndefaults:\n  container_override:\n    image: " + testNixImage + "\n    options: --privileged\n",
			"schema_version: 1\ndefaults:\n  ignore_steps: [actions/*]\n",
			"schema_version: 1\ndefaults:\n  ignore_steps: [actions/checkout]\n",
		} {
			if _, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wfNoSecret)}, ParseOptions{PolicyBytes: []byte(badDef)}); !errors.Is(err, ErrPolicySchema) {
				t.Fatalf("expected ErrPolicySchema for invalid defaults %q, got %v", badDef, err)
			}
		}
	})

	t.Run("checkout_empty_ref_allowed_and_non_empty_ref_rejected", func(t *testing.T) {
		callee := `on:
  workflow_call:
    inputs:
      ref:
        type: string
        default: ""
jobs:
  check:
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/checkout@v7
        with:
          ref: ${{ inputs.ref }}
          Fetch-Depth: 1
      - run: echo ok
`
		caller := `on: pull_request
jobs:
  empty-default-ref:
    uses: ./.github/workflows/_checkout.yml
  non-empty-ref:
    uses: ./.github/workflows/_checkout.yml
    with:
      ref: main
  standalone-empty-ref:
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/checkout@v7
        with:
          ref: ""
      - run: echo ok
  standalone-whitespace-ref:
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/checkout@v7
        with:
          ref: " "
      - run: echo nope
  standalone-uppercase-ref:
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/checkout@v7
        with:
          Ref: main
      - run: echo nope
`
		rep, err := ParseRepository(map[string][]byte{
			".github/workflows/_checkout.yml": []byte(callee),
			".github/workflows/caller.yml":    []byte(caller),
		}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}
		byID := map[string]ParsedJob{}
		for _, j := range rep.Jobs {
			byID[j.JobID] = j
		}
		if byID["empty-default-ref/check"].SecretTier != SecretTier1A {
			t.Fatalf("expected empty-default-ref/check Tier-1A, got %+v", byID["empty-default-ref/check"])
		}
		if byID["standalone-empty-ref"].SecretTier != SecretTier1A {
			t.Fatalf("expected standalone-empty-ref Tier-1A, got %+v", byID["standalone-empty-ref"])
		}
		assertHasReason(t, byID["non-empty-ref/check"], ReasonNonDefaultCheckout)
		assertHasReason(t, byID["standalone-whitespace-ref"], ReasonNonDefaultCheckout)
		assertHasReason(t, byID["standalone-uppercase-ref"], ReasonNonDefaultCheckout)
	})

	t.Run("safe_passing_step_if_success_and_not_cancelled", func(t *testing.T) {
		wf := `on: pull_request
jobs:
  allow-not-cancelled:
    container: ` + testPinnedImg + `
    steps:
      - uses: actions/checkout@v4
      - run: echo step1
      - if: ${{ !cancelled() }}
        run: echo step2
      - if: '! cancelled()'
        run: echo step3
      - if: ${{ success() }}
        run: echo step4
  reject-cancelled:
    container: ` + testPinnedImg + `
    steps:
      - if: ${{ cancelled() }}
        run: echo nope
  reject-failure:
    container: ` + testPinnedImg + `
    steps:
      - if: ${{ failure() }}
        run: echo nope
  reject-always:
    container: ` + testPinnedImg + `
    steps:
      - if: ${{ always() }}
        run: echo nope
  reject-compound-not-cancelled:
    container: ` + testPinnedImg + `
    steps:
      - if: ${{ !cancelled() && github.ref == 'refs/heads/main' }}
        run: echo nope
`
		rep, err := ParseRepository(map[string][]byte{".github/workflows/ci.yml": []byte(wf)}, ParseOptions{})
		if err != nil {
			t.Fatalf("ParseRepository: %v", err)
		}
		byID := map[string]ParsedJob{}
		for _, j := range rep.Jobs {
			byID[j.JobID] = j
		}
		if byID["allow-not-cancelled"].SecretTier != SecretTier1A {
			t.Fatalf("expected allow-not-cancelled Tier-1A, got %+v", byID["allow-not-cancelled"])
		}
		assertHasReason(t, byID["reject-cancelled"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["reject-failure"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["reject-always"], ReasonDynamicExpressionUnsupported)
		assertHasReason(t, byID["reject-compound-not-cancelled"], ReasonDynamicExpressionUnsupported)
	})
}
