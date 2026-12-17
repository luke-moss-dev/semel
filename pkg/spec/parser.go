package spec

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

var (
	secretPureExprPattern = regexp.MustCompile(`(?i)^secrets\.([A-Za-z_][A-Za-z0-9_]*)$`)
	secretMentionPattern  = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_])secrets($|[^A-Za-z0-9_])`)
)

type parsedWorkflowDoc struct {
	Path            string
	Triggers        WorkflowTriggers
	Env             map[string]string
	DefaultShell    string
	DefaultWorkdir  string
	Jobs            map[string]map[string]any
	JobOrder        []string
	FatalErr        error
	SyntaxFailEntry bool
}

type runDefaults struct {
	Shell   string
	Workdir string
}

// ParseRepository parses base-branch GitHub Actions workflow files and an
// optional .semel/policy.yml into deterministic per-job canonical specs,
// RFC 8785 SHA-256 ci_spec_hash values, secret-tier classifications, Check Run
// names, and coverage summaries.
//
// On workflow YAML syntax errors, policy schema failures, or input limit
// violations, ParseRepository returns BOTH a fail-closed *ParseReport (marking
// affected jobs Hosted-Only with YAML_SYNTAX_ERROR or POLICY_SCHEMA_ERROR) AND
// a wrapped sentinel error (ErrYAMLSyntax, ErrPolicySchema, or ErrInputLimit).
func ParseRepository(workflows map[string][]byte, opts ParseOptions) (*ParseReport, error) {
	report := &ParseReport{
		SchemaVersion: SchemaVersionV1,
		PolicyMode:    PolicyModeAuto,
		FallbackMode:  FallbackModeNative,
		Registry:      DefaultRegistry,
		Jobs:          []ParsedJob{},
		Summary: CoverageSummary{
			ReasonCounts: map[string]int{},
		},
	}

	// Enforce repository workflow file count limit before parsing.
	if len(workflows) > MaxWorkflowFiles {
		report.Jobs = append(report.Jobs, ParsedJob{
			WorkflowPath: ".github/workflows",
			JobID:        "*",
			SecretTier:   SecretTierHostedOnly,
			Reasons:      []string{ReasonYAMLSyntaxError},
		})
		finalizeSummary(report)
		return report, fmt.Errorf("%w: workflow file count %d exceeds limit %d", ErrInputLimit, len(workflows), MaxWorkflowFiles)
	}

	// Sort raw workflow keys deterministically before normalizing so collisions
	// are always detected deterministically and fail closed without a random winner.
	rawPaths := make([]string, 0, len(workflows))
	for rawPath := range workflows {
		rawPaths = append(rawPaths, rawPath)
	}
	slices.Sort(rawPaths)

	normWorkflows := make(map[string][]byte, len(workflows))
	dupNormPaths := make(map[string]bool)
	wfPaths := make([]string, 0, len(workflows))
	var firstErr error
	for _, rawPath := range rawPaths {
		np := cleanPOSIXPath(rawPath)
		if _, seen := normWorkflows[np]; seen {
			dupNormPaths[np] = true
			if firstErr == nil {
				firstErr = fmt.Errorf("%w: duplicate normalized workflow path %q", ErrYAMLSyntax, np)
			}
			continue
		}
		normWorkflows[np] = workflows[rawPath]
		wfPaths = append(wfPaths, np)
	}
	slices.Sort(wfPaths)

	// Parse optional .semel/policy.yml.
	policy, policyErr := parsePolicyBytes(opts.PolicyBytes)
	if policyErr == nil {
		report.PolicyMode = policy.Mode
		report.FallbackMode = policy.FallbackMode
		report.Registry = policy.Registry
		report.DispatchWorkflow = policy.DispatchWorkflow
		report.ZeroServerAllowTrustFileOnly = policy.ZeroServerAllowTrustFileOnly
	} else {
		firstErr = policyErr
	}

	// Parse every workflow file AST.
	docs := make([]*parsedWorkflowDoc, 0, len(wfPaths))
	docsByPath := make(map[string]*parsedWorkflowDoc, len(wfPaths))
	wfCountByJobID := make(map[string]int)
	stemCountByJobID := make(map[string]map[string]int)

	for _, wfPath := range wfPaths {
		var doc *parsedWorkflowDoc
		if dupNormPaths[wfPath] {
			doc = &parsedWorkflowDoc{
				Path:            wfPath,
				Env:             map[string]string{},
				Jobs:            map[string]map[string]any{},
				FatalErr:        fmt.Errorf("%s: %w: duplicate normalized workflow path", wfPath, ErrYAMLSyntax),
				SyntaxFailEntry: true,
			}
		} else {
			doc = parseSingleWorkflow(wfPath, normWorkflows[wfPath])
		}
		docs = append(docs, doc)
		docsByPath[wfPath] = doc
		if doc.FatalErr != nil && firstErr == nil {
			firstErr = doc.FatalErr
		}
		if !doc.SyntaxFailEntry {
			stem := workflowStem(wfPath)
			for _, jobID := range doc.JobOrder {
				wfCountByJobID[jobID]++
				if stemCountByJobID[jobID] == nil {
					stemCountByJobID[jobID] = map[string]int{}
				}
				stemCountByJobID[jobID][stem]++
			}
		}
	}

	// Reject ambiguous bare <job_id> policy selectors that match colliding workflows.
	if policyErr == nil {
		if ambigErr := policy.checkAmbiguousSelectors(wfCountByJobID); ambigErr != nil {
			policyErr = ambigErr
			firstErr = ambigErr
		}
	}

	// If policy parsing or selector validation failed, fail closed on every job.
	if policyErr != nil {
		for _, doc := range docs {
			if doc.SyntaxFailEntry {
				report.Jobs = append(report.Jobs, ParsedJob{
					WorkflowPath: doc.Path,
					JobID:        "*",
					SecretTier:   SecretTierHostedOnly,
					Reasons:      []string{ReasonYAMLSyntaxError, ReasonPolicySchemaError},
				})
				continue
			}
			for _, jobID := range doc.JobOrder {
				report.Jobs = append(report.Jobs, ParsedJob{
					WorkflowPath: doc.Path,
					JobID:        jobID,
					Triggers:     doc.Triggers,
					SecretTier:   SecretTierHostedOnly,
					Reasons:      []string{ReasonPolicySchemaError},
				})
			}
		}
		if len(report.Jobs) == 0 {
			report.Jobs = append(report.Jobs, ParsedJob{
				WorkflowPath: PolicyFilePath,
				JobID:        "*",
				SecretTier:   SecretTierHostedOnly,
				Reasons:      []string{ReasonPolicySchemaError},
			})
		}
		finalizeSummary(report)
		return report, policyErr
	}

	// Check whether explicit policy.dispatch_workflow satisfies required Semel inputs.
	dispatchWorkflowReady := false
	if policy.DispatchWorkflow != "" {
		if dwf, ok := docsByPath[policy.DispatchWorkflow]; ok &&
			!dwf.SyntaxFailEntry &&
			dwf.Triggers.WorkflowDispatch != nil &&
			dwf.Triggers.WorkflowDispatch.Enabled &&
			dwf.Triggers.WorkflowDispatch.HasSemelInputs {
			dispatchWorkflowReady = true
		}
	}

	// Classify and hash every job across all parsed workflows.
	for _, doc := range docs {
		if doc.SyntaxFailEntry {
			report.Jobs = append(report.Jobs, ParsedJob{
				WorkflowPath: doc.Path,
				JobID:        "*",
				SecretTier:   SecretTierHostedOnly,
				Reasons:      []string{ReasonYAMLSyntaxError},
			})
			continue
		}

		// When policy.dispatch_workflow is explicitly configured, dispatch
		// readiness depends strictly on that workflow (do not fall back to the
		// originating workflow).
		var wfDispatchReady bool
		if policy.DispatchWorkflow != "" {
			wfDispatchReady = dispatchWorkflowReady
		} else {
			wfDispatchReady = doc.Triggers.WorkflowDispatch != nil &&
				doc.Triggers.WorkflowDispatch.Enabled &&
				doc.Triggers.WorkflowDispatch.HasSemelInputs
		}

		stem := workflowStem(doc.Path)
		for _, jobID := range doc.JobOrder {
			jobMap := doc.Jobs[jobID]
			collides := wfCountByJobID[jobID] > 1
			stemCollides := stemCountByJobID[jobID][stem] > 1
			parsedJobs, jobSyntaxErr := evaluateJob(doc, jobID, jobMap, policy, wfDispatchReady, collides, stemCollides)
			if jobSyntaxErr != nil && firstErr == nil {
				firstErr = jobSyntaxErr
			}
			report.Jobs = append(report.Jobs, parsedJobs...)
		}
	}

	finalizeSummary(report)
	return report, firstErr
}

func parseSingleWorkflow(wfPath string, raw []byte) *parsedWorkflowDoc {
	doc := &parsedWorkflowDoc{
		Path: wfPath,
		Env:  map[string]string{},
		Jobs: map[string]map[string]any{},
	}

	val, _, err := decodeBoundedYAML(raw)
	if err != nil {
		doc.FatalErr = fmt.Errorf("%s: %w", wfPath, err)
		doc.SyntaxFailEntry = true
		return doc
	}
	root, ok := val.(map[string]any)
	if !ok || root == nil {
		doc.FatalErr = fmt.Errorf("%s: %w: workflow root must be a YAML mapping", wfPath, ErrYAMLSyntax)
		doc.SyntaxFailEntry = true
		return doc
	}

	triggers, err := parseWorkflowTriggers(root)
	if err != nil {
		doc.FatalErr = fmt.Errorf("%s: %w: %v", wfPath, ErrYAMLSyntax, err)
		doc.SyntaxFailEntry = true
		return doc
	}
	doc.Triggers = triggers

	if envRaw, exists := root["env"]; exists && envRaw != nil {
		envMap, ok := parseStringEnvMap(envRaw)
		if !ok {
			doc.FatalErr = fmt.Errorf("%s: %w: workflow env must be a mapping of scalar values", wfPath, ErrYAMLSyntax)
			doc.SyntaxFailEntry = true
			return doc
		}
		doc.Env = envMap
	}

	wfDefaults, ok := parseRunDefaults(root["defaults"])
	if !ok {
		doc.FatalErr = fmt.Errorf("%s: %w: workflow defaults must be a mapping", wfPath, ErrYAMLSyntax)
		doc.SyntaxFailEntry = true
		return doc
	}
	doc.DefaultShell = wfDefaults.Shell
	doc.DefaultWorkdir = wfDefaults.Workdir

	jobsRaw, exists := root["jobs"]
	if !exists || jobsRaw == nil {
		return doc
	}
	jobsMap, ok := jobsRaw.(map[string]any)
	if !ok {
		doc.FatalErr = fmt.Errorf("%s: %w: workflow jobs must be a mapping", wfPath, ErrYAMLSyntax)
		doc.SyntaxFailEntry = true
		return doc
	}

	for jobID, rawJob := range jobsMap {
		jm, ok := rawJob.(map[string]any)
		if !ok || jm == nil {
			doc.FatalErr = fmt.Errorf("%s: %w: job %q must be a mapping", wfPath, ErrYAMLSyntax, jobID)
			doc.SyntaxFailEntry = true
			return doc
		}
		doc.Jobs[jobID] = jm
		doc.JobOrder = append(doc.JobOrder, jobID)
	}
	slices.Sort(doc.JobOrder)
	return doc
}

func evaluateJob(
	doc *parsedWorkflowDoc,
	jobID string,
	jobMap map[string]any,
	policy *parsedPolicy,
	wfDispatchReady bool,
	jobIDCollides bool,
	stemCollides bool,
) ([]ParsedJob, error) {
	baseReasons := newReasonSet()

	jobPol, hasPolicy := policy.lookupJob(doc.Path, jobID)
	if hasPolicy && jobPol.OptOut {
		baseReasons.add(ReasonPolicyOptOut)
	}
	if policy.Mode == PolicyModeExplicit && !hasPolicy {
		baseReasons.add(ReasonPolicyExplicitUnlisted)
	}
	if policy.FallbackMode == FallbackModeDispatch && !wfDispatchReady {
		baseReasons.add(ReasonDispatchContractMissing)
	}

	effectiveTier := SecretTier1A
	var egressPolicy *EgressPolicy
	declaredSecrets := map[string]struct{}{}
	if hasPolicy && jobPol.Tier == SecretTier1B {
		effectiveTier = SecretTier1B
		egressPolicy = jobPol.EgressPolicy
		if egressPolicy != nil {
			for _, sb := range egressPolicy.Secrets {
				declaredSecrets[sb.EnvKey] = struct{}{}
			}
		}
	}

	// Reusable workflow callers (`uses:` at job level).
	if usesRaw, exists := jobMap["uses"]; exists && usesRaw != nil {
		baseReasons.add(ReasonReusableWorkflowUnsupported)
		return []ParsedJob{
			{
				WorkflowPath: doc.Path,
				JobID:        jobID,
				Triggers:     doc.Triggers,
				SecretTier:   SecretTierHostedOnly,
				Reasons:      baseReasons.list(),
			},
		}, nil
	}

	// Job-level service containers (`services:`).
	if svcRaw, exists := jobMap["services"]; exists && svcRaw != nil {
		if svcMap, ok := svcRaw.(map[string]any); !ok || len(svcMap) > 0 {
			baseReasons.add(ReasonServicesUnsupported)
		}
	}

	// Job-level `if:` condition must be absent or static literal true.
	if ifRaw, exists := jobMap["if"]; exists && ifRaw != nil {
		validateConditionValue(ifRaw, baseReasons)
	}

	// Job-level `continue-on-error:` must be absent or literal false.
	if coeRaw, exists := jobMap["continue-on-error"]; exists && coeRaw != nil {
		validateContinueOnError(coeRaw, baseReasons)
	}

	// Static strategy.matrix expansion (if present).
	hasMatrix := false
	var matrixLegs []expandedMatrixLeg
	if stratRaw, exists := jobMap["strategy"]; exists && stratRaw != nil {
		stratMap, ok := stratRaw.(map[string]any)
		if !ok {
			baseReasons.add(ReasonDynamicMatrixUnsupported)
			return []ParsedJob{
				{
					WorkflowPath: doc.Path,
					JobID:        jobID,
					Triggers:     doc.Triggers,
					SecretTier:   SecretTierHostedOnly,
					Reasons:      baseReasons.list(),
				},
			}, nil
		}
		if matRaw, hasMat := stratMap["matrix"]; hasMat && matRaw != nil {
			hasMatrix = true
			legs, matReason := expandStaticMatrix(matRaw)
			if matReason != "" {
				baseReasons.add(matReason)
				return []ParsedJob{
					{
						WorkflowPath: doc.Path,
						JobID:        jobID,
						Triggers:     doc.Triggers,
						SecretTier:   SecretTierHostedOnly,
						Reasons:      baseReasons.list(),
					},
				}, nil
			}
			matrixLegs = legs
		}
	}

	if !hasMatrix {
		pj, syntaxErr := evaluateJobInstance(doc, jobID, jobMap, baseReasons, effectiveTier, egressPolicy, declaredSecrets, jobIDCollides, stemCollides, false, expandedMatrixLeg{})
		return []ParsedJob{pj}, syntaxErr
	}

	out := make([]ParsedJob, 0, len(matrixLegs))
	var firstSyntaxErr error
	for _, leg := range matrixLegs {
		pj, syntaxErr := evaluateJobInstance(doc, jobID, jobMap, baseReasons, effectiveTier, egressPolicy, declaredSecrets, jobIDCollides, stemCollides, true, leg)
		if syntaxErr != nil && firstSyntaxErr == nil {
			firstSyntaxErr = syntaxErr
		}
		out = append(out, pj)
	}
	return out, firstSyntaxErr
}

func evaluateJobInstance(
	doc *parsedWorkflowDoc,
	jobID string,
	jobMap map[string]any,
	baseReasons *reasonSet,
	effectiveTier SecretTier,
	egressPolicy *EgressPolicy,
	declaredSecrets map[string]struct{},
	jobIDCollides bool,
	stemCollides bool,
	hasMatrix bool,
	leg expandedMatrixLeg,
) (ParsedJob, error) {
	reasons := baseReasons.clone()
	var syntaxErr error
	recordSyntaxErr := func(detail string) {
		reasons.add(ReasonYAMLSyntaxError)
		if syntaxErr == nil {
			syntaxErr = fmt.Errorf("%s: job %q: %w: %s", doc.Path, jobID, ErrYAMLSyntax, detail)
		}
	}

	// 0. Validate runs-on for runtime expressions and secrets.
	if runsOnRaw, exists := jobMap["runs-on"]; exists && runsOnRaw != nil {
		validateRunsOn(runsOnRaw, hasMatrix, leg.Values, effectiveTier, declaredSecrets, reasons)
	}

	// 1. Container configuration and digest pinning.
	imageDigest, containerOptions, containerEnv := evaluateContainer(
		jobMap["container"],
		hasMatrix,
		leg.Values,
		effectiveTier,
		declaredSecrets,
		reasons,
		recordSyntaxErr,
	)

	// 2. Workflow-level env is checked WITHOUT job-level matrix substitution
	// before merging job-level env (which may use matrix expressions).
	wfEnv := processEnvMap(doc.Env, false, nil, true, effectiveTier, declaredSecrets, reasons)
	mergedEnv := make(map[string]string, len(wfEnv))
	maps.Copy(mergedEnv, wfEnv)

	if jobEnvRaw, exists := jobMap["env"]; exists && jobEnvRaw != nil {
		jobEnv, ok := parseStringEnvMap(jobEnvRaw)
		if !ok {
			recordSyntaxErr("job env must be a mapping of scalar values")
		} else {
			processedJobEnv := processEnvMap(jobEnv, hasMatrix, leg.Values, true, effectiveTier, declaredSecrets, reasons)
			maps.Copy(mergedEnv, processedJobEnv)
		}
	}

	// 3. Job-level defaults.run overrides.
	jobDefaults, ok := parseRunDefaults(jobMap["defaults"])
	if !ok {
		recordSyntaxErr("job defaults must be a mapping")
	}
	defaultShell := doc.DefaultShell
	if jobDefaults.Shell != "" {
		defaultShell = jobDefaults.Shell
	}
	defaultWorkdir := doc.DefaultWorkdir
	if jobDefaults.Workdir != "" {
		defaultWorkdir = jobDefaults.Workdir
	}

	// 4. Steps validation, leading default checkout stripping, and normalization.
	canonicalSteps := evaluateSteps(
		jobMap["steps"],
		defaultShell,
		defaultWorkdir,
		hasMatrix,
		leg.Values,
		effectiveTier,
		declaredSecrets,
		reasons,
		recordSyntaxErr,
	)

	// Final fail-closed invariant: never allow Tier-1A/Tier-1B without a verified pinned image digest.
	if imageDigest == "" && !reasons.has(ReasonContainerMissing) && !reasons.has(ReasonContainerUnpinned) {
		reasons.add(ReasonContainerMissing)
	}

	pj := ParsedJob{
		WorkflowPath: doc.Path,
		JobID:        jobID,
		Triggers:     doc.Triggers,
		ImageDigest:  imageDigest,
	}
	if hasMatrix {
		pj.MatrixLeg = leg.Values
		pj.MatrixLabel = leg.Label
	}

	// Any violation fails closed to Hosted-Only with empty CheckRunName and CISpecHash.
	if reasons.len() > 0 {
		pj.SecretTier = SecretTierHostedOnly
		pj.Reasons = reasons.list()
		return pj, syntaxErr
	}

	pj.SecretTier = effectiveTier
	pj.CheckRunName = buildCheckRunName(doc.Path, jobID, jobIDCollides, stemCollides, hasMatrix, leg.Label)
	if effectiveTier == SecretTier1B {
		pj.EgressPolicy = cloneEgressPolicy(egressPolicy)
	}

	// Build Canonical Object v1 and hash with RFC 8785 (JCS) + SHA-256.
	canonicalObj := buildCanonicalObjectV1(
		doc.Path,
		jobID,
		hasMatrix,
		leg.Values,
		imageDigest,
		containerOptions,
		containerEnv,
		mergedEnv,
		canonicalSteps,
		effectiveTier,
		pj.EgressPolicy,
	)

	canonicalJSON, err := MarshalJCS(canonicalObj)
	if err != nil {
		// Defensive fail-closed guard (unreachable for validated values).
		pj.SecretTier = SecretTierHostedOnly
		pj.CheckRunName = ""
		pj.EgressPolicy = nil
		pj.Reasons = []string{ReasonYAMLSyntaxError}
		return pj, fmt.Errorf("%s: job %q: %w: %v", doc.Path, jobID, ErrYAMLSyntax, err)
	}

	sum := sha256.Sum256(canonicalJSON)
	pj.CISpecHash = "sha256:" + hex.EncodeToString(sum[:])
	pj.CanonicalJSON = canonicalJSON
	return pj, syntaxErr
}

func validateRunsOn(
	raw any,
	hasMatrix bool,
	leg map[string]any,
	effectiveTier SecretTier,
	declaredSecrets map[string]struct{},
	reasons *reasonSet,
) {
	checkStr := func(s string) {
		sub, ok := substituteMatrixExpressions(s, leg, hasMatrix)
		if !ok {
			reasons.add(ReasonDynamicExpressionUnsupported)
			return
		}
		processStringExpressions(sub, false, effectiveTier, declaredSecrets, reasons)
	}

	switch v := raw.(type) {
	case string:
		checkStr(v)
	case []any:
		for _, item := range v {
			if s, ok := scalarToString(item); ok {
				checkStr(s)
			} else {
				reasons.add(ReasonDynamicExpressionUnsupported)
			}
		}
	case map[string]any:
		for _, val := range v {
			validateRunsOn(val, hasMatrix, leg, effectiveTier, declaredSecrets, reasons)
		}
	default:
		if s, ok := scalarToString(v); ok {
			checkStr(s)
		} else {
			reasons.add(ReasonDynamicExpressionUnsupported)
		}
	}
}

func evaluateContainer(
	raw any,
	hasMatrix bool,
	leg map[string]any,
	effectiveTier SecretTier,
	declaredSecrets map[string]struct{},
	reasons *reasonSet,
	recordSyntaxErr func(string),
) (imageDigest string, normOptions string, containerEnv map[string]string) {
	containerEnv = map[string]string{}
	if raw == nil {
		reasons.add(ReasonContainerMissing)
		return "", "", containerEnv
	}

	var rawImage string
	var rawOptions string

	switch c := raw.(type) {
	case string:
		if strings.TrimSpace(c) == "" {
			reasons.add(ReasonContainerMissing)
			return "", "", containerEnv
		}
		rawImage = c
	case map[string]any:
		if img, ok := scalarToString(c["image"]); ok && strings.TrimSpace(img) != "" {
			rawImage = img
		} else {
			reasons.add(ReasonContainerMissing)
		}

		if creds, exists := c["credentials"]; exists && creds != nil {
			reasons.add(ReasonContainerCredentialsUnsupported)
		}

		if ports, exists := c["ports"]; exists && ports != nil {
			if seq, ok := ports.([]any); !ok || len(seq) > 0 {
				reasons.add(ReasonContainerPortsUnsupported)
			}
		}

		if vols, exists := c["volumes"]; exists && vols != nil {
			inspectContainerVolumes(vols, reasons)
		}

		if optsVal, exists := c["options"]; exists && optsVal != nil {
			if s, ok := scalarToString(optsVal); ok {
				rawOptions = s
			} else {
				recordSyntaxErr("container.options must be a scalar string")
			}
		}

		if envRaw, exists := c["env"]; exists && envRaw != nil {
			if envMap, ok := parseStringEnvMap(envRaw); ok {
				containerEnv = processEnvMap(envMap, hasMatrix, leg, true, effectiveTier, declaredSecrets, reasons)
			} else {
				recordSyntaxErr("container.env must be a mapping of scalar values")
			}
		}
	default:
		reasons.add(ReasonContainerMissing)
		return "", "", containerEnv
	}

	if rawOptions != "" {
		subOpts, ok := substituteMatrixExpressions(rawOptions, leg, hasMatrix)
		if !ok {
			reasons.add(ReasonDynamicExpressionUnsupported)
		} else {
			subOpts = processStringExpressions(subOpts, false, effectiveTier, declaredSecrets, reasons)
			inspectContainerOptions(subOpts, reasons)
			normOptions = strings.Join(strings.Fields(subOpts), " ")
		}
	}

	if rawImage != "" {
		subImg, ok := substituteMatrixExpressions(rawImage, leg, hasMatrix)
		if !ok {
			reasons.add(ReasonDynamicExpressionUnsupported)
		} else {
			subImg = processStringExpressions(subImg, false, effectiveTier, declaredSecrets, reasons)
			if !strings.Contains(subImg, "${{") {
				norm, err := NormalizeImageDigest(subImg)
				if err != nil {
					reasons.add(ReasonContainerUnpinned)
				} else {
					imageDigest = norm
				}
			}
		}
	}

	return imageDigest, normOptions, containerEnv
}

func inspectContainerVolumes(vols any, reasons *reasonSet) {
	seq, ok := vols.([]any)
	if !ok {
		reasons.add(ReasonContainerHostVolume)
		return
	}
	if len(seq) == 0 {
		return
	}
	for _, item := range seq {
		s, _ := scalarToString(item)
		if strings.Contains(strings.ToLower(s), "docker.sock") {
			reasons.add(ReasonContainerDockerSock)
		} else {
			reasons.add(ReasonContainerHostVolume)
		}
	}
}

func inspectContainerOptions(opts string, reasons *reasonSet) {
	tokens := splitShellTokens(opts)
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		lower := strings.ToLower(tok)

		if strings.Contains(lower, "docker.sock") {
			reasons.add(ReasonContainerDockerSock)
		}

		// Split long flags of form --flag=value.
		flagName, flagVal, hasEq := strings.Cut(lower, "=")

		switch {
		// Volume / bind mounts and volumes-from.
		case tok == "-v" || flagName == "--volume" || flagName == "--mount" || flagName == "--volumes-from":
			if !hasEq && i+1 < len(tokens) {
				nextLower := strings.ToLower(tokens[i+1])
				if strings.Contains(nextLower, "docker.sock") {
					reasons.add(ReasonContainerDockerSock)
				} else {
					reasons.add(ReasonContainerHostVolume)
				}
				i++
			} else if !strings.Contains(lower, "docker.sock") {
				reasons.add(ReasonContainerHostVolume)
			}

		// Port publishing flags (-p, -P, --publish, --publish-all, attached -p8080:8080).
		case tok == "-p" || tok == "-P" || flagName == "--publish" || flagName == "--publish-all":
			reasons.add(ReasonContainerPortsUnsupported)
			if !hasEq && (tok == "-p" || flagName == "--publish") && i+1 < len(tokens) {
				i++
			}
		case strings.HasPrefix(tok, "-p") && len(tok) > 2:
			reasons.add(ReasonContainerPortsUnsupported)
		case strings.HasPrefix(tok, "-v") && len(tok) > 2:
			if !strings.Contains(lower, "docker.sock") {
				reasons.add(ReasonContainerHostVolume)
			}

		// Host-isolation / container-escape flags.
		case flagName == "--privileged" || flagName == "--device" || flagName == "--cap-add" ||
			flagName == "--security-opt" || flagName == "--env-file":
			if !hasEq && flagName != "--privileged" && i+1 < len(tokens) {
				nextLower := strings.ToLower(tokens[i+1])
				if strings.Contains(nextLower, "docker.sock") {
					reasons.add(ReasonContainerDockerSock)
				} else {
					reasons.add(ReasonContainerHostVolume)
				}
				i++
			} else if !strings.Contains(lower, "docker.sock") {
				reasons.add(ReasonContainerHostVolume)
			}

		// Host namespace sharing (--network=host, --net=host, --pid=host, --ipc=host).
		case flagName == "--network" || flagName == "--net" || flagName == "--pid" || flagName == "--ipc":
			val := flagVal
			if !hasEq && i+1 < len(tokens) {
				val = strings.ToLower(tokens[i+1])
				i++
			}
			if val == "host" || strings.HasPrefix(val, "host:") || strings.HasPrefix(val, "container:") {
				reasons.add(ReasonContainerHostVolume)
			}

		// Combined short flags (e.g., -Pv, -iP, -tv).
		case len(tok) > 2 && tok[0] == '-' && tok[1] != '-':
			for j := 1; j < len(tok); j++ {
				switch tok[j] {
				case 'v':
					if i+1 < len(tokens) && strings.Contains(strings.ToLower(tokens[i+1]), "docker.sock") {
						reasons.add(ReasonContainerDockerSock)
					} else if !strings.Contains(lower, "docker.sock") {
						reasons.add(ReasonContainerHostVolume)
					}
				case 'p', 'P':
					reasons.add(ReasonContainerPortsUnsupported)
				}
			}
		}
	}
}

func splitShellTokens(s string) []string {
	var tokens []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false

	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}

	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble && (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
			flush()
			continue
		}
		cur.WriteByte(c)
	}
	flush()
	return tokens
}

func evaluateSteps(
	stepsRaw any,
	defaultShell string,
	defaultWorkdir string,
	hasMatrix bool,
	leg map[string]any,
	effectiveTier SecretTier,
	declaredSecrets map[string]struct{},
	reasons *reasonSet,
	recordSyntaxErr func(string),
) []any {
	canonicalSteps := []any{}
	if stepsRaw == nil {
		return canonicalSteps
	}
	seq, ok := stepsRaw.([]any)
	if !ok {
		recordSyntaxErr("steps must be a YAML sequence")
		return canonicalSteps
	}

	seenRun := false
	checkoutCount := 0

	for idx, rawStep := range seq {
		stepMap, ok := rawStep.(map[string]any)
		if !ok || stepMap == nil {
			recordSyntaxErr(fmt.Sprintf("step %d must be a YAML mapping", idx))
			continue
		}

		// Step-level if: condition must be absent or static literal true.
		if ifRaw, exists := stepMap["if"]; exists && ifRaw != nil {
			validateConditionValue(ifRaw, reasons)
		}

		// Step-level continue-on-error must be absent or literal false.
		if coeRaw, exists := stepMap["continue-on-error"]; exists && coeRaw != nil {
			validateContinueOnError(coeRaw, reasons)
		}

		usesRaw, hasUses := stepMap["uses"]
		runRaw, hasRun := stepMap["run"]

		if hasUses && usesRaw != nil {
			usesStr, ok := scalarToString(usesRaw)
			if !ok || strings.TrimSpace(usesStr) == "" {
				reasons.add(ReasonUnsupportedUsesAction)
				continue
			}
			if hasRun && runRaw != nil {
				reasons.add(ReasonUnsupportedUsesAction)
				continue
			}
			usesSub, ok := substituteMatrixExpressions(usesStr, leg, hasMatrix)
			if !ok {
				reasons.add(ReasonDynamicExpressionUnsupported)
				continue
			}
			usesSub = processStringExpressions(usesSub, false, effectiveTier, declaredSecrets, reasons)
			usesTrim := strings.TrimSpace(usesSub)
			lowerUses := strings.ToLower(usesTrim)

			if strings.HasPrefix(lowerUses, "actions/cache@") || strings.HasPrefix(lowerUses, "actions/cache/") || lowerUses == "actions/cache" {
				reasons.add(ReasonActionsCacheUnsupported)
				continue
			}

			if strings.HasPrefix(lowerUses, "actions/checkout@") {
				checkoutCount++
				ref := strings.TrimSpace(usesTrim[len("actions/checkout@"):])
				if checkoutCount > 1 || seenRun || ref == "" {
					reasons.add(ReasonNonDefaultCheckout)
				}
				validateCheckoutWith(stepMap["with"], reasons)
				if stepEnvRaw, exists := stepMap["env"]; exists && stepEnvRaw != nil {
					if envMap, ok := parseStringEnvMap(stepEnvRaw); ok {
						processEnvMap(envMap, hasMatrix, leg, true, effectiveTier, declaredSecrets, reasons)
					} else {
						recordSyntaxErr(fmt.Sprintf("step %d env must be a mapping of scalar values", idx))
					}
				}
				// Leading default actions/checkout is stripped from hashed steps[].
				continue
			}

			reasons.add(ReasonUnsupportedUsesAction)
			continue
		}

		if hasRun && runRaw != nil {
			seenRun = true
			runStr, ok := scalarToString(runRaw)
			if !ok {
				recordSyntaxErr(fmt.Sprintf("step %d run must be a scalar string", idx))
				continue
			}

			// Normalize CRLF -> LF while preserving exact command bytes.
			runStr = strings.ReplaceAll(runStr, "\r\n", "\n")
			runSub, ok := substituteMatrixExpressions(runStr, leg, hasMatrix)
			if !ok {
				reasons.add(ReasonDynamicExpressionUnsupported)
			} else {
				runStr = processStringExpressions(runSub, true, effectiveTier, declaredSecrets, reasons)
			}

			shellStr := defaultShell
			if shRaw, exists := stepMap["shell"]; exists && shRaw != nil {
				if s, ok := scalarToString(shRaw); ok {
					shellStr = s
				} else {
					recordSyntaxErr(fmt.Sprintf("step %d shell must be a scalar string", idx))
				}
			}
			if shellStr == "" {
				shellStr = DefaultShell
			} else {
				shSub, ok := substituteMatrixExpressions(shellStr, leg, hasMatrix)
				if !ok {
					reasons.add(ReasonDynamicExpressionUnsupported)
				} else {
					shellStr = processStringExpressions(shSub, false, effectiveTier, declaredSecrets, reasons)
					if strings.TrimSpace(shellStr) == "" {
						shellStr = DefaultShell
					}
				}
			}

			workdirStr := defaultWorkdir
			if wdRaw, exists := stepMap["working-directory"]; exists && wdRaw != nil {
				if s, ok := scalarToString(wdRaw); ok {
					workdirStr = s
				} else {
					recordSyntaxErr(fmt.Sprintf("step %d working-directory must be a scalar string", idx))
				}
			}
			if workdirStr == "" {
				workdirStr = DefaultWorkingDirectory
			} else {
				wdSub, ok := substituteMatrixExpressions(workdirStr, leg, hasMatrix)
				if !ok {
					reasons.add(ReasonDynamicExpressionUnsupported)
				} else {
					workdirStr = processStringExpressions(wdSub, false, effectiveTier, declaredSecrets, reasons)
					workdirStr = normalizeWorkingDirectory(workdirStr)
				}
			}

			stepEnv := map[string]string{}
			if stepEnvRaw, exists := stepMap["env"]; exists && stepEnvRaw != nil {
				if parsed, ok := parseStringEnvMap(stepEnvRaw); ok {
					stepEnv = processEnvMap(parsed, hasMatrix, leg, true, effectiveTier, declaredSecrets, reasons)
				} else {
					recordSyntaxErr(fmt.Sprintf("step %d env must be a mapping of scalar values", idx))
				}
			}

			// Display `name` is intentionally omitted from the canonical step object.
			canonicalSteps = append(canonicalSteps, map[string]any{
				"shell":             shellStr,
				"working_directory": workdirStr,
				"env":               stepEnv,
				"run":               runStr,
			})
			continue
		}

		reasons.add(ReasonUnsupportedUsesAction)
	}

	return canonicalSteps
}

func validateCheckoutWith(withRaw any, reasons *reasonSet) {
	if withRaw == nil {
		return
	}
	withMap, ok := withRaw.(map[string]any)
	if !ok {
		reasons.add(ReasonNonDefaultCheckout)
		checkSecretsInValue(withRaw, reasons)
		return
	}
	for k, v := range withMap {
		checkSecretsInValue(v, reasons)
		if containsExpressionRecursive(v) {
			reasons.add(ReasonNonDefaultCheckout)
			continue
		}
		switch k {
		case "persist-credentials", "show-progress", "set-safe-directory":
			if !isBoolOrBoolString(v) {
				reasons.add(ReasonNonDefaultCheckout)
			}
		case "fetch-depth":
			if !isOneValue(v) {
				reasons.add(ReasonNonDefaultCheckout)
			}
		case "clean":
			if !isTrueValue(v) {
				reasons.add(ReasonNonDefaultCheckout)
			}
		default:
			reasons.add(ReasonNonDefaultCheckout)
		}
	}
}

func checkSecretsInValue(v any, reasons *reasonSet) {
	switch x := v.(type) {
	case string:
		if strings.Contains(x, "${{") && secretMentionPattern.MatchString(x) {
			reasons.add(ReasonUnconfiguredSecret)
		}
	case []any:
		for _, elem := range x {
			checkSecretsInValue(elem, reasons)
		}
	case map[string]any:
		for k, val := range x {
			if strings.Contains(k, "${{") && secretMentionPattern.MatchString(k) {
				reasons.add(ReasonUnconfiguredSecret)
			}
			checkSecretsInValue(val, reasons)
		}
	}
}

func isBoolOrBoolString(v any) bool {
	switch x := v.(type) {
	case bool:
		return true
	case string:
		return x == "true" || x == "false"
	default:
		return false
	}
}

func isTrueValue(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return x == "true"
	default:
		return false
	}
}

func isOneValue(v any) bool {
	switch x := v.(type) {
	case int:
		return x == 1
	case int64:
		return x == 1
	case uint64:
		return x == 1
	case float64:
		return x == 1
	case string:
		return x == "1"
	default:
		return false
	}
}

func validateConditionValue(v any, reasons *reasonSet) {
	if isStaticLiteralCondition(v) {
		return
	}
	if s, ok := v.(string); ok && secretMentionPattern.MatchString(s) {
		reasons.add(ReasonUnconfiguredSecret)
	}
	reasons.add(ReasonDynamicExpressionUnsupported)
}

func isStaticLiteralCondition(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		s := strings.TrimSpace(x)
		if strings.HasPrefix(s, "${{") && strings.HasSuffix(s, "}}") {
			s = strings.TrimSpace(s[3 : len(s)-2])
		}
		return strings.EqualFold(s, "true")
	default:
		return false
	}
}

func validateContinueOnError(v any, reasons *reasonSet) {
	if b, ok := v.(bool); ok && !b {
		return
	}
	checkSecretsInValue(v, reasons)
	reasons.add(ReasonDynamicExpressionUnsupported)
}

func processEnvMap(
	env map[string]string,
	hasMatrix bool,
	leg map[string]any,
	allowDeclaredSecrets bool,
	effectiveTier SecretTier,
	declaredSecrets map[string]struct{},
	reasons *reasonSet,
) map[string]string {
	out := make(map[string]string, len(env))
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, k := range keys {
		val := env[k]
		if strings.Contains(k, "${{") {
			reasons.add(ReasonDynamicExpressionUnsupported)
			if secretMentionPattern.MatchString(k) {
				reasons.add(ReasonUnconfiguredSecret)
			}
		}
		subVal, ok := substituteMatrixExpressions(val, leg, hasMatrix)
		if !ok {
			reasons.add(ReasonDynamicExpressionUnsupported)
			out[k] = val
			continue
		}
		out[k] = processStringExpressions(subVal, allowDeclaredSecrets, effectiveTier, declaredSecrets, reasons)
	}
	return out
}

// findExprClose locates the closing "}}" of a GitHub Actions "${{ ... }}"
// expression starting at from, skipping single-quoted string literals ('...'
// with '' escape sequences). Returns -1 if unclosed.
func findExprClose(s string, from int) int {
	inSingle := false
	for i := from; i < len(s); i++ {
		if inSingle {
			if s[i] == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++ // escaped single quote ''
					continue
				}
				inSingle = false
			}
			continue
		}
		if s[i] == '\'' {
			inSingle = true
			continue
		}
		if s[i] == '}' && i+1 < len(s) && s[i+1] == '}' {
			return i
		}
	}
	return -1
}

// processStringExpressions validates every remaining ${{ ... }} expression
// after static matrix substitution, normalizing whitespace inside declared
// Tier-1B ${{ secrets.<NAME> }} references and rejecting all undeclared secrets,
// unclosed expressions, or runtime expressions fail-closed.
func processStringExpressions(
	s string,
	allowDeclaredSecrets bool,
	effectiveTier SecretTier,
	declaredSecrets map[string]struct{},
	reasons *reasonSet,
) string {
	if !strings.Contains(s, "${{") {
		return s
	}

	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		start := strings.Index(s[i:], "${{")
		if start == -1 {
			b.WriteString(s[i:])
			break
		}
		start += i
		end := findExprClose(s, start+3)
		if end == -1 {
			// Fail closed on unclosed "${{" expression.
			reasons.add(ReasonDynamicExpressionUnsupported)
			if secretMentionPattern.MatchString(s[start+3:]) {
				reasons.add(ReasonUnconfiguredSecret)
			}
			b.WriteString(s[i:])
			break
		}

		b.WriteString(s[i:start])
		inner := strings.TrimSpace(s[start+3 : end])

		if m := secretPureExprPattern.FindStringSubmatch(inner); m != nil {
			secretName := m[1]
			_, declared := declaredSecrets[secretName]
			if effectiveTier == SecretTier1B && declared {
				if allowDeclaredSecrets {
					b.WriteString("${{ secrets.")
					b.WriteString(secretName)
					b.WriteString(" }}")
				} else {
					reasons.add(ReasonDynamicExpressionUnsupported)
					b.WriteString(s[start : end+2])
				}
			} else {
				reasons.add(ReasonUnconfiguredSecret)
				b.WriteString(s[start : end+2])
			}
		} else {
			if secretMentionPattern.MatchString(inner) {
				reasons.add(ReasonUnconfiguredSecret)
			}
			reasons.add(ReasonDynamicExpressionUnsupported)
			b.WriteString(s[start : end+2])
		}

		i = end + 2
	}
	return b.String()
}

func parseStringEnvMap(raw any) (map[string]string, bool) {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, false
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		s, ok := scalarToString(v)
		if !ok {
			return nil, false
		}
		out[k] = s
	}
	return out, true
}

func parseRunDefaults(raw any) (runDefaults, bool) {
	if raw == nil {
		return runDefaults{}, true
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return runDefaults{}, false
	}
	runRaw, exists := m["run"]
	if !exists || runRaw == nil {
		return runDefaults{}, true
	}
	rm, ok := runRaw.(map[string]any)
	if !ok {
		return runDefaults{}, false
	}
	var d runDefaults
	if sh, exists := rm["shell"]; exists && sh != nil {
		s, ok := scalarToString(sh)
		if !ok {
			return runDefaults{}, false
		}
		d.Shell = s
	}
	if wd, exists := rm["working-directory"]; exists && wd != nil {
		s, ok := scalarToString(wd)
		if !ok {
			return runDefaults{}, false
		}
		d.Workdir = s
	}
	return d, true
}

func normalizeWorkingDirectory(wd string) string {
	s := strings.ReplaceAll(strings.TrimSpace(wd), "\\", "/")
	if s == "" {
		return DefaultWorkingDirectory
	}
	cleaned := path.Clean(s)
	if cleaned == "" {
		return DefaultWorkingDirectory
	}
	return cleaned
}

func cleanPOSIXPath(p string) string {
	s := strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	s = strings.TrimPrefix(s, "./")
	return path.Clean(s)
}

func workflowStem(wfPath string) string {
	base := path.Base(wfPath)
	return strings.TrimSuffix(base, path.Ext(base))
}

func buildCheckRunName(wfPath, jobID string, collides, stemCollides, hasMatrix bool, matrixLabel string) string {
	var name string
	if collides {
		if stemCollides {
			name = "semel / " + path.Base(wfPath) + " / " + jobID
		} else {
			name = "semel / " + workflowStem(wfPath) + " / " + jobID
		}
	} else {
		name = "semel / " + jobID
	}
	if hasMatrix && matrixLabel != "" {
		name += " (" + matrixLabel + ")"
	}
	return name
}

func buildCanonicalObjectV1(
	wfPath string,
	jobID string,
	hasMatrix bool,
	matrixLeg map[string]any,
	imageDigest string,
	containerOptions string,
	containerEnv map[string]string,
	mergedEnv map[string]string,
	steps []any,
	secretTier SecretTier,
	egressPolicy *EgressPolicy,
) map[string]any {
	if containerEnv == nil {
		containerEnv = map[string]string{}
	}
	if mergedEnv == nil {
		mergedEnv = map[string]string{}
	}
	if steps == nil {
		steps = []any{}
	}

	var egressVal any
	if secretTier == SecretTier1B && egressPolicy != nil {
		dests := egressPolicy.AllowedDestinations
		if dests == nil {
			dests = []string{}
		}
		secretsArr := make([]any, 0, len(egressPolicy.Secrets))
		for _, sb := range egressPolicy.Secrets {
			secretsArr = append(secretsArr, map[string]any{
				"env_key":            sb.EnvKey,
				"provider":           sb.Provider,
				"target_destination": sb.TargetDestination,
				"protocol":           sb.Protocol,
			})
		}
		egressVal = map[string]any{
			"allowed_destinations": dests,
			"secrets":              secretsArr,
			"testcontainers":       egressPolicy.Testcontainers,
		}
	}

	obj := map[string]any{
		"schema_version": SchemaVersionV1,
		"workflow_path":  wfPath,
		"job_id":         jobID,
		"container": map[string]any{
			"image_digest": imageDigest,
			"options":      containerOptions,
			"env":          containerEnv,
		},
		"env":           mergedEnv,
		"steps":         steps,
		"secret_tier":   string(secretTier),
		"egress_policy": egressVal,
	}
	if hasMatrix {
		if matrixLeg == nil {
			matrixLeg = map[string]any{}
		}
		obj["matrix_leg"] = matrixLeg
	}
	return obj
}

func finalizeSummary(report *ParseReport) {
	summary := CoverageSummary{
		TotalJobs:    len(report.Jobs),
		ReasonCounts: map[string]int{},
	}
	for _, job := range report.Jobs {
		switch job.SecretTier {
		case SecretTier1A:
			summary.EligibleTier1A++
		case SecretTier1B:
			summary.EligibleTier1B++
		default:
			summary.HostedOnly++
		}
		for _, r := range job.Reasons {
			summary.ReasonCounts[r]++
		}
	}
	report.Summary = summary
}

type reasonSet struct {
	seen  map[string]struct{}
	order []string
}

func newReasonSet() *reasonSet {
	return &reasonSet{
		seen: map[string]struct{}{},
	}
}

func (r *reasonSet) add(code string) {
	if _, ok := r.seen[code]; ok {
		return
	}
	r.seen[code] = struct{}{}
	r.order = append(r.order, code)
}

func (r *reasonSet) has(code string) bool {
	_, ok := r.seen[code]
	return ok
}

func (r *reasonSet) clone() *reasonSet {
	cp := &reasonSet{
		seen:  make(map[string]struct{}, len(r.seen)),
		order: make([]string, len(r.order)),
	}
	maps.Copy(cp.seen, r.seen)
	copy(cp.order, r.order)
	return cp
}

func (r *reasonSet) len() int {
	return len(r.order)
}

func (r *reasonSet) list() []string {
	out := make([]string, len(r.order))
	copy(out, r.order)
	return out
}
