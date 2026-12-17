package spec

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	maxStaticExprLen       = 16384
	maxStaticExprTokens    = 1024
	maxStaticExprDepth     = 64
	maxExpandedJobsPerRepo = 4096
)

var (
	inputPureExprPattern    = regexp.MustCompile(`(?i)^inputs\.([A-Za-z0-9_-]+)$`)
	inputsRefMentionPattern = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_])inputs\.[A-Za-z0-9_-]+`)
	strictDecimalPattern    = regexp.MustCompile(`^[+-]?([0-9]+(\.[0-9]+)?|\.[0-9]+)([eE][+-]?[0-9]+)?$`)
)

// concreteJobUnit represents a single concrete job ready for policy lookup,
// validation, matrix expansion, and canonical spec hashing after top-level
// workflow discovery and static local reusable-workflow inlining.
type concreteJobUnit struct {
	WorkflowPath    string
	JobID           string
	Triggers        WorkflowTriggers
	JobCondition    string
	WorkflowEnv     map[string]string
	DefaultShell    string
	DefaultWorkdir  string
	JobMap          map[string]any
	CalleeChain     []calleeRef
	IsInlined       bool
	Inputs          map[string]any
	SecretRemap     map[string]string
	HasCallerMatrix bool
	CallerMatrixLeg expandedMatrixLeg
	PreFailReasons  []string
	SyntaxFailEntry bool
	FatalErr        error
}

type expandedCalleeUnit struct {
	unit     concreteJobUnit
	relJobID string
}

var forbiddenCallerJobKeys = []string{"steps", "env", "container", "runs-on", "defaults"}

// resolveLocalReusablePath validates that usesStr references a same-repository
// reusable workflow under ./.github/workflows/<filename>.y(a)ml and returns its
// normalized POSIX workflow path.
func resolveLocalReusablePath(usesStr string) (string, bool) {
	trimmed := strings.TrimSpace(usesStr)
	const prefix = "./.github/workflows/"
	if !strings.HasPrefix(trimmed, prefix) {
		return "", false
	}
	if strings.Contains(trimmed, "${{") || strings.ContainsAny(trimmed, "@\\") {
		return "", false
	}
	rest := strings.TrimPrefix(trimmed, prefix)
	if rest == "" || rest == "." || rest == ".." || strings.Contains(rest, "/") {
		return "", false
	}
	ext := strings.ToLower(path.Ext(rest))
	if ext != ".yml" && ext != ".yaml" {
		return "", false
	}
	norm, err := normalizeWorkflowPath(trimmed)
	if err != nil {
		return "", false
	}
	return norm, true
}

// expandWorkflowDocs executes Pass 2 over parsed workflow ASTs: it suppresses
// workflow_call-only template files from standalone emission and statically
// inlines local reusable-workflow callers up to MaxReusableWorkflowDepth.
func expandWorkflowDocs(docs []*parsedWorkflowDoc, docsByPath map[string]*parsedWorkflowDoc) []concreteJobUnit {
	units := make([]concreteJobUnit, 0, len(docs))
	totalEmitted := 0
	overflowed := false

	for _, doc := range docs {
		if doc.SyntaxFailEntry {
			units = append(units, concreteJobUnit{
				WorkflowPath:    doc.Path,
				JobID:           "*",
				SyntaxFailEntry: true,
				FatalErr:        doc.FatalErr,
			})
			totalEmitted++
			continue
		}

		// Callee-only workflow_call templates do not emit standalone jobs.
		if doc.isCalleeOnly() {
			continue
		}

		for _, jobID := range doc.JobOrder {
			if totalEmitted >= maxExpandedJobsPerRepo {
				if !overflowed {
					overflowed = true
					units = append(units, concreteJobUnit{
						WorkflowPath:   doc.Path,
						JobID:          jobID,
						Triggers:       doc.Triggers,
						PreFailReasons: []string{ReasonReusableWorkflowUnsupported},
					})
				}
				continue
			}

			jobMap := doc.Jobs[jobID]
			if usesRaw, hasUses := jobMap["uses"]; hasUses && usesRaw != nil {
				visited := map[string]bool{doc.Path: true}
				expanded := expandCallerJob(
					doc.Path,
					doc.Triggers,
					jobID,
					jobMap,
					docsByPath,
					0,
					visited,
					false,
					nil,
					nil,
					false,
					expandedMatrixLeg{},
					nil,
					"",
					&totalEmitted,
				)
				for _, item := range expanded {
					units = append(units, item.unit)
				}
				continue
			}

			totalEmitted++
			units = append(units, concreteJobUnit{
				WorkflowPath:   doc.Path,
				JobID:          jobID,
				Triggers:       doc.Triggers,
				WorkflowEnv:    doc.Env,
				DefaultShell:   doc.DefaultShell,
				DefaultWorkdir: doc.DefaultWorkdir,
				JobMap:         jobMap,
			})
		}
	}

	return units
}

func expandCallerJob(
	rootWFPath string,
	rootTriggers WorkflowTriggers,
	callerJobID string,
	callerJobMap map[string]any,
	docsByPath map[string]*parsedWorkflowDoc,
	depth int,
	visited map[string]bool,
	callerIsInlined bool,
	parentInputs map[string]any,
	parentSecretRemap map[string]string,
	hasOuterMatrix bool,
	outerMatrixLeg expandedMatrixLeg,
	inheritedReasons []string,
	inheritedJobCondition string,
	totalEmitted *int,
) []expandedCalleeUnit {
	failCaller := func(reasons *reasonSet, hasMatrix bool, leg expandedMatrixLeg) []expandedCalleeUnit {
		*totalEmitted++
		return []expandedCalleeUnit{
			{
				relJobID: callerJobID,
				unit: concreteJobUnit{
					WorkflowPath:    rootWFPath,
					JobID:           callerJobID,
					Triggers:        rootTriggers,
					HasCallerMatrix: hasMatrix,
					CallerMatrixLeg: leg,
					PreFailReasons:  reasons.list(),
				},
			},
		}
	}

	callerReasons := newReasonSet()
	for _, r := range inheritedReasons {
		callerReasons.add(r)
	}

	// Evaluate caller-level if: before expanding the callee.
	effectiveJobCondition := inheritedJobCondition
	if ifRaw, exists := callerJobMap["if"]; exists && ifRaw != nil {
		ifKind, condExpr, err := evaluateJobIf(ifRaw, callerIsInlined, parentInputs)
		if err != nil {
			if s, ok := ifRaw.(string); ok && secretMentionPattern.MatchString(s) {
				callerReasons.add(ReasonUnconfiguredSecret)
			}
			callerReasons.add(ReasonDynamicExpressionUnsupported)
		} else {
			switch ifKind {
			case jobIfStaticFalse:
				if callerIsInlined {
					// Statically false nested caller omits all callee jobs cleanly.
					return nil
				}
				callerReasons.add(ReasonDynamicExpressionUnsupported)
			case jobIfDeferredPR:
				effectiveJobCondition = combineJobConditions(effectiveJobCondition, condExpr)
			}
		}
	}

	// Reject service containers, non-false continue-on-error, or forbidden job
	// fields (steps/env/container/runs-on/defaults) on reusable caller jobs.
	if svcRaw, exists := callerJobMap["services"]; exists && svcRaw != nil {
		if svcMap, ok := svcRaw.(map[string]any); !ok || len(svcMap) > 0 {
			callerReasons.add(ReasonServicesUnsupported)
		}
	}
	if coeRaw, exists := callerJobMap["continue-on-error"]; exists && coeRaw != nil {
		validateContinueOnError(coeRaw, callerReasons)
	}
	for _, fk := range forbiddenCallerJobKeys {
		if rawVal, exists := callerJobMap[fk]; exists && rawVal != nil {
			checkSecretsInValue(rawVal, callerReasons)
			callerReasons.add(ReasonReusableWorkflowUnsupported)
		}
	}

	usesStr, ok := scalarToString(callerJobMap["uses"])
	if !ok || strings.TrimSpace(usesStr) == "" {
		callerReasons.add(ReasonReusableWorkflowUnsupported)
		return failCaller(callerReasons, hasOuterMatrix, outerMatrixLeg)
	}
	if strings.Contains(usesStr, "${{") {
		callerReasons.add(ReasonDynamicExpressionUnsupported)
		callerReasons.add(ReasonReusableWorkflowUnsupported)
		return failCaller(callerReasons, hasOuterMatrix, outerMatrixLeg)
	}

	calleePath, isLocal := resolveLocalReusablePath(usesStr)
	if !isLocal {
		callerReasons.add(ReasonReusableWorkflowUnsupported)
		return failCaller(callerReasons, hasOuterMatrix, outerMatrixLeg)
	}

	if depth >= MaxReusableWorkflowDepth {
		callerReasons.add(ReasonReusableWorkflowUnsupported)
		return failCaller(callerReasons, hasOuterMatrix, outerMatrixLeg)
	}
	if visited[calleePath] {
		callerReasons.add(ReasonReusableWorkflowUnsupported)
		return failCaller(callerReasons, hasOuterMatrix, outerMatrixLeg)
	}

	calleeDoc, exists := docsByPath[calleePath]
	if !exists {
		callerReasons.add(ReasonReusableWorkflowUnsupported)
		return failCaller(callerReasons, hasOuterMatrix, outerMatrixLeg)
	}
	if calleeDoc.SyntaxFailEntry {
		callerReasons.add(ReasonYAMLSyntaxError)
		callerReasons.add(ReasonReusableWorkflowUnsupported)
		return failCaller(callerReasons, hasOuterMatrix, outerMatrixLeg)
	}
	if calleeDoc.WorkflowCall == nil || !calleeDoc.WorkflowCall.Enabled || len(calleeDoc.JobOrder) == 0 {
		callerReasons.add(ReasonReusableWorkflowUnsupported)
		return failCaller(callerReasons, hasOuterMatrix, outerMatrixLeg)
	}

	// Handle caller-level strategy.matrix if declared. Only this caller's own
	// strategy.matrix substitutes into its own with: values; outer caller
	// matrices are carried solely for final MatrixLeg/CheckRunName metadata.
	if stratRaw, exists := callerJobMap["strategy"]; exists && stratRaw != nil {
		stratMap, ok := stratRaw.(map[string]any)
		if !ok {
			callerReasons.add(ReasonDynamicMatrixUnsupported)
			return failCaller(callerReasons, hasOuterMatrix, outerMatrixLeg)
		}
		if matRaw, hasMat := stratMap["matrix"]; hasMat && matRaw != nil {
			if hasOuterMatrix {
				callerReasons.add(ReasonDynamicMatrixUnsupported)
				return failCaller(callerReasons, hasOuterMatrix, outerMatrixLeg)
			}
			legs, matReason := expandStaticMatrix(matRaw)
			if matReason != "" {
				callerReasons.add(matReason)
				return failCaller(callerReasons, false, expandedMatrixLeg{})
			}
			var out []expandedCalleeUnit
			for _, leg := range legs {
				if *totalEmitted >= maxExpandedJobsPerRepo {
					overflowReasons := callerReasons.clone()
					overflowReasons.add(ReasonReusableWorkflowUnsupported)
					out = append(out, failCaller(overflowReasons, true, leg)...)
					break
				}
				out = append(out, expandCallerInstance(
					rootWFPath,
					rootTriggers,
					callerJobID,
					callerJobMap,
					calleePath,
					calleeDoc,
					docsByPath,
					depth,
					visited,
					callerIsInlined,
					parentInputs,
					parentSecretRemap,
					callerReasons.clone(),
					effectiveJobCondition,
					true,
					leg,
					true,
					leg,
					totalEmitted,
				)...)
			}
			return out
		}
	}

	return expandCallerInstance(
		rootWFPath,
		rootTriggers,
		callerJobID,
		callerJobMap,
		calleePath,
		calleeDoc,
		docsByPath,
		depth,
		visited,
		callerIsInlined,
		parentInputs,
		parentSecretRemap,
		callerReasons,
		effectiveJobCondition,
		false,
		expandedMatrixLeg{},
		hasOuterMatrix,
		outerMatrixLeg,
		totalEmitted,
	)
}

func expandCallerInstance(
	rootWFPath string,
	rootTriggers WorkflowTriggers,
	callerJobID string,
	callerJobMap map[string]any,
	calleePath string,
	calleeDoc *parsedWorkflowDoc,
	docsByPath map[string]*parsedWorkflowDoc,
	depth int,
	visited map[string]bool,
	callerIsInlined bool,
	parentInputs map[string]any,
	parentSecretRemap map[string]string,
	reasons *reasonSet,
	inheritedJobCondition string,
	hasOwnMatrix bool,
	ownMatrixLeg expandedMatrixLeg,
	hasCarriedMatrix bool,
	carriedMatrixLeg expandedMatrixLeg,
	totalEmitted *int,
) []expandedCalleeUnit {
	failInstance := func() []expandedCalleeUnit {
		*totalEmitted++
		return []expandedCalleeUnit{
			{
				relJobID: callerJobID,
				unit: concreteJobUnit{
					WorkflowPath:    rootWFPath,
					JobID:           callerJobID,
					Triggers:        rootTriggers,
					HasCallerMatrix: hasCarriedMatrix,
					CallerMatrixLeg: carriedMatrixLeg,
					PreFailReasons:  reasons.list(),
				},
			},
		}
	}

	resolvedInputs := resolveCallInputs(
		calleeDoc.WorkflowCall,
		callerJobMap["with"],
		callerIsInlined,
		parentInputs,
		hasOwnMatrix,
		ownMatrixLeg.Values,
		reasons,
	)

	nextSecretRemap := resolveCallerSecrets(
		callerJobMap["secrets"],
		parentSecretRemap,
		reasons,
	)

	if reasons.len() > 0 {
		return failInstance()
	}

	nextVisited := make(map[string]bool, len(visited)+1)
	maps.Copy(nextVisited, visited)
	nextVisited[calleePath] = true

	// Pre-evaluate callee job-level if: conditions and transitively omit any
	// sibling callee job whose needs: references an omitted job.
	omitted := make(map[string]bool, len(calleeDoc.JobOrder))
	ifFailed := make(map[string]bool, len(calleeDoc.JobOrder))
	ifSecret := make(map[string]bool, len(calleeDoc.JobOrder))
	hasEvaluatedIf := make(map[string]bool, len(calleeDoc.JobOrder))
	deferredCond := make(map[string]string, len(calleeDoc.JobOrder))

	for _, calleeJobID := range calleeDoc.JobOrder {
		calleeJob := calleeDoc.Jobs[calleeJobID]
		if ifRaw, exists := calleeJob["if"]; exists && ifRaw != nil {
			ifKind, condExpr, err := evaluateJobIf(ifRaw, true, resolvedInputs)
			if err != nil {
				ifFailed[calleeJobID] = true
				if s, ok := ifRaw.(string); ok && secretMentionPattern.MatchString(s) {
					ifSecret[calleeJobID] = true
				}
			} else {
				switch ifKind {
				case jobIfStaticFalse:
					omitted[strings.ToLower(calleeJobID)] = true
				case jobIfStaticTrue:
					hasEvaluatedIf[calleeJobID] = true
				case jobIfDeferredPR:
					hasEvaluatedIf[calleeJobID] = true
					deferredCond[calleeJobID] = condExpr
				}
			}
		}
	}

	// Fixpoint propagation: if a sibling job (whose own if: did not fail)
	// depends via needs: on an omitted job, omit it transitively as GitHub
	// Actions skips dependent jobs when a prerequisite is skipped.
	for changed := true; changed; {
		changed = false
		for _, calleeJobID := range calleeDoc.JobOrder {
			lowerID := strings.ToLower(calleeJobID)
			if omitted[lowerID] || ifFailed[calleeJobID] {
				continue
			}
			calleeJob := calleeDoc.Jobs[calleeJobID]
			for _, dep := range extractJobNeeds(calleeJob["needs"]) {
				if omitted[strings.ToLower(dep)] {
					omitted[lowerID] = true
					changed = true
					break
				}
			}
		}
	}

	var out []expandedCalleeUnit
	for _, calleeJobID := range calleeDoc.JobOrder {
		if omitted[strings.ToLower(calleeJobID)] {
			continue
		}
		if *totalEmitted >= maxExpandedJobsPerRepo {
			reasons.add(ReasonReusableWorkflowUnsupported)
			return append(out, failInstance()...)
		}

		calleeJob := calleeDoc.Jobs[calleeJobID]
		combinedID := callerJobID + "/" + calleeJobID

		jobReasons := newReasonSet()
		if ifFailed[calleeJobID] {
			if ifSecret[calleeJobID] {
				jobReasons.add(ReasonUnconfiguredSecret)
			}
			jobReasons.add(ReasonDynamicExpressionUnsupported)
		}

		var effectiveJobMap map[string]any
		if hasEvaluatedIf[calleeJobID] || ifFailed[calleeJobID] {
			effectiveJobMap = cloneJobMapWithoutIf(calleeJob)
		} else {
			effectiveJobMap = calleeJob
		}
		combinedCond := combineJobConditions(inheritedJobCondition, deferredCond[calleeJobID])

		// Nested local reusable workflow call inside callee.
		if nestedUses, hasNestedUses := effectiveJobMap["uses"]; hasNestedUses && nestedUses != nil {
			nested := expandCallerJob(
				rootWFPath,
				rootTriggers,
				calleeJobID,
				effectiveJobMap,
				docsByPath,
				depth+1,
				nextVisited,
				true,
				resolvedInputs,
				nextSecretRemap,
				hasCarriedMatrix,
				carriedMatrixLeg,
				jobReasons.list(),
				combinedCond,
				totalEmitted,
			)
			for _, item := range nested {
				item.unit.JobID = callerJobID + "/" + item.relJobID
				item.unit.CalleeChain = append([]calleeRef{{WorkflowPath: calleePath, JobID: item.relJobID}}, item.unit.CalleeChain...)
				item.relJobID = callerJobID + "/" + item.relJobID
				out = append(out, item)
			}
			continue
		}

		*totalEmitted++
		out = append(out, expandedCalleeUnit{
			relJobID: combinedID,
			unit: concreteJobUnit{
				WorkflowPath:    rootWFPath,
				JobID:           combinedID,
				Triggers:        rootTriggers,
				JobCondition:    combinedCond,
				WorkflowEnv:     calleeDoc.Env,
				DefaultShell:    calleeDoc.DefaultShell,
				DefaultWorkdir:  calleeDoc.DefaultWorkdir,
				JobMap:          effectiveJobMap,
				CalleeChain:     []calleeRef{{WorkflowPath: calleePath, JobID: calleeJobID}},
				IsInlined:       true,
				Inputs:          resolvedInputs,
				SecretRemap:     nextSecretRemap,
				HasCallerMatrix: hasCarriedMatrix,
				CallerMatrixLeg: carriedMatrixLeg,
				PreFailReasons:  jobReasons.list(),
			},
		})
	}

	return out
}

func extractJobNeeds(raw any) []string {
	if raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case string:
		if strings.TrimSpace(v) != "" {
			return []string{strings.TrimSpace(v)}
		}
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}
	return nil
}

func cloneJobMapWithoutIf(jobMap map[string]any) map[string]any {
	cp := make(map[string]any, len(jobMap))
	for k, v := range jobMap {
		if k == "if" {
			continue
		}
		cp[k] = v
	}
	return cp
}

func defaultOmittedInputValue(inputType string) any {
	switch inputType {
	case "boolean":
		return false
	case "number":
		return int64(0)
	default:
		return ""
	}
}

func coerceWorkflowCallInputValue(val any, inputType string) (any, bool) {
	switch inputType {
	case "":
		if _, ok := scalarToString(val); !ok {
			return nil, false
		}
		return val, true
	case "string":
		s, ok := scalarToString(val)
		if !ok {
			return nil, false
		}
		return s, true
	case "boolean":
		switch x := val.(type) {
		case bool:
			return x, true
		case string:
			trimmed := strings.TrimSpace(x)
			if strings.EqualFold(trimmed, "true") {
				return true, true
			}
			if strings.EqualFold(trimmed, "false") {
				return false, true
			}
			return nil, false
		default:
			return nil, false
		}
	case "number":
		switch x := val.(type) {
		case int:
			return int64(x), true
		case int64:
			return x, true
		case uint64:
			return x, true
		case float64:
			if math.IsNaN(x) || math.IsInf(x, 0) {
				return nil, false
			}
			return x, true
		case string:
			trimmed := strings.TrimSpace(x)
			if !strictDecimalPattern.MatchString(trimmed) {
				return nil, false
			}
			f, err := strconv.ParseFloat(trimmed, 64)
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				return nil, false
			}
			return f, true
		default:
			return nil, false
		}
	default:
		return nil, false
	}
}

func resolveCallInputs(
	wc *workflowCallTrigger,
	withRaw any,
	callerIsInlined bool,
	parentInputs map[string]any,
	hasOwnMatrix bool,
	ownMatrixLeg map[string]any,
	reasons *reasonSet,
) map[string]any {
	resolved := make(map[string]any)
	declaredByLower := make(map[string]workflowCallInput)

	// Populate callee input defaults and typed zero values for omitted optional inputs.
	if wc != nil {
		inputNames := make([]string, 0, len(wc.Inputs))
		for name := range wc.Inputs {
			inputNames = append(inputNames, name)
		}
		slices.Sort(inputNames)
		for _, name := range inputNames {
			inp := wc.Inputs[name]
			lowerName := strings.ToLower(name)
			declaredByLower[lowerName] = inp
			if inp.HasDefault {
				if s, ok := inp.Default.(string); ok && strings.Contains(s, "${{") {
					if secretMentionPattern.MatchString(s) {
						reasons.add(ReasonUnconfiguredSecret)
					}
					reasons.add(ReasonDynamicExpressionUnsupported)
					continue
				}
				coerced, ok := coerceWorkflowCallInputValue(inp.Default, inp.Type)
				if !ok {
					reasons.add(ReasonReusableWorkflowUnsupported)
					continue
				}
				resolved[lowerName] = coerced
			} else if !inp.Required {
				resolved[lowerName] = defaultOmittedInputValue(inp.Type)
			}
		}
	}

	supplied := make(map[string]bool)
	seenWithLower := make(map[string]bool)
	if withRaw != nil {
		withMap, ok := withRaw.(map[string]any)
		if !ok {
			reasons.add(ReasonDynamicExpressionUnsupported)
			return resolved
		}
		keys := make([]string, 0, len(withMap))
		for k := range withMap {
			keys = append(keys, k)
		}
		slices.Sort(keys)

		for _, k := range keys {
			if strings.Contains(k, "${{") {
				if secretMentionPattern.MatchString(k) {
					reasons.add(ReasonUnconfiguredSecret)
				}
				reasons.add(ReasonDynamicExpressionUnsupported)
				continue
			}

			lowerK := strings.ToLower(k)
			if seenWithLower[lowerK] {
				reasons.add(ReasonReusableWorkflowUnsupported)
				continue
			}
			seenWithLower[lowerK] = true

			inp, declared := declaredByLower[lowerK]
			if !declared {
				checkSecretsInValue(withMap[k], reasons)
				reasons.add(ReasonReusableWorkflowUnsupported)
				continue
			}

			val := withMap[k]
			if s, isStr := val.(string); isStr {
				resolvedVal, ok := resolveWithStringValue(s, callerIsInlined, parentInputs, hasOwnMatrix, ownMatrixLeg)
				if !ok {
					if secretMentionPattern.MatchString(s) {
						reasons.add(ReasonUnconfiguredSecret)
					}
					reasons.add(ReasonDynamicExpressionUnsupported)
					continue
				}
				val = resolvedVal
			} else if val != nil {
				if _, scalarOK := scalarToString(val); !scalarOK {
					checkSecretsInValue(val, reasons)
					reasons.add(ReasonDynamicExpressionUnsupported)
					continue
				}
			}

			if val == nil {
				if inp.Required {
					reasons.add(ReasonReusableWorkflowUnsupported)
				}
				continue
			}

			coerced, ok := coerceWorkflowCallInputValue(val, inp.Type)
			if !ok {
				reasons.add(ReasonReusableWorkflowUnsupported)
				continue
			}
			resolved[lowerK] = coerced
			supplied[lowerK] = true
		}
	}

	// Verify all required callee inputs without defaults were supplied with non-nil values.
	if wc != nil {
		for name, inp := range wc.Inputs {
			if inp.Required && !inp.HasDefault && !supplied[strings.ToLower(name)] {
				reasons.add(ReasonReusableWorkflowUnsupported)
			}
		}
	}

	return resolved
}

// resolveWithStringValue substitutes parent inputs.* and this caller's own
// matrix.* in a caller `with:` string value in a single pass. When the entire
// untrimmed value is a single pure `${{ inputs.<name> }}` or `${{ matrix.<key> }}`
// expression, its typed scalar value (bool, number, nil, string) is preserved.
func resolveWithStringValue(
	s string,
	callerIsInlined bool,
	parentInputs map[string]any,
	hasOwnMatrix bool,
	ownMatrixLeg map[string]any,
) (any, bool) {
	if strings.HasPrefix(s, "${{") && strings.HasSuffix(s, "}}") {
		if closeIdx := findExprClose(s, 3); closeIdx == len(s)-2 {
			inner := strings.TrimSpace(s[3:closeIdx])
			if callerIsInlined {
				if m := inputPureExprPattern.FindStringSubmatch(inner); m != nil {
					v, found := lookupResolvedInput(parentInputs, m[1])
					if !found {
						return nil, false
					}
					if _, scalarOK := scalarToString(v); !scalarOK {
						return nil, false
					}
					return v, true
				}
				if inputsRefMentionPattern.MatchString(inner) {
					v, err := evalStaticExprString(inner, parentInputs)
					if err != nil {
						return nil, false
					}
					if _, scalarOK := scalarToString(v); !scalarOK {
						return nil, false
					}
					return v, true
				}
			}
			if hasOwnMatrix && matrixExprPattern.MatchString(inner) {
				parts := strings.Split(inner, ".")[1:]
				v, found := resolveMatrixPath(ownMatrixLeg, parts)
				if !found {
					return "", true
				}
				if _, scalarOK := scalarToString(v); !scalarOK {
					return nil, false
				}
				return v, true
			}
			return nil, false
		}
	}

	res, ok, hasUnresolved := resolveInputOrMatrixOnce(s, callerIsInlined, parentInputs, hasOwnMatrix, ownMatrixLeg)
	if !ok || hasUnresolved {
		return nil, false
	}
	return res, true
}

func resolveCallerSecrets(
	secretsRaw any,
	parentSecretRemap map[string]string,
	reasons *reasonSet,
) map[string]string {
	if secretsRaw == nil {
		// Caller omitted secrets: callee receives no caller secrets.
		return map[string]string{}
	}

	switch v := secretsRaw.(type) {
	case string:
		if strings.EqualFold(strings.TrimSpace(v), "inherit") {
			// Pass-through preserves parent mapping (nil for top-level callers).
			return parentSecretRemap
		}
		if secretMentionPattern.MatchString(v) {
			reasons.add(ReasonUnconfiguredSecret)
		}
		reasons.add(ReasonDynamicExpressionUnsupported)
		return map[string]string{}

	case map[string]any:
		remap := make(map[string]string, len(v))
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)

		for _, k := range keys {
			if strings.Contains(k, "${{") {
				reasons.add(ReasonDynamicExpressionUnsupported)
				continue
			}
			rawVal := v[k]
			s, ok := rawVal.(string)
			if !ok {
				reasons.add(ReasonDynamicExpressionUnsupported)
				continue
			}
			trimmed := strings.TrimSpace(s)
			if !strings.HasPrefix(trimmed, "${{") || !strings.HasSuffix(trimmed, "}}") {
				reasons.add(ReasonDynamicExpressionUnsupported)
				continue
			}
			closeIdx := findExprClose(trimmed, 3)
			if closeIdx != len(trimmed)-2 {
				reasons.add(ReasonDynamicExpressionUnsupported)
				continue
			}
			inner := strings.TrimSpace(trimmed[3:closeIdx])
			m := secretPureExprPattern.FindStringSubmatch(inner)
			if m == nil {
				if secretMentionPattern.MatchString(inner) {
					reasons.add(ReasonUnconfiguredSecret)
				}
				reasons.add(ReasonDynamicExpressionUnsupported)
				continue
			}
			targetSecret := m[1]
			if parentSecretRemap != nil {
				if mapped, ok := lookupSecretRemap(parentSecretRemap, targetSecret); ok {
					targetSecret = mapped
				} else {
					// Referenced secret was not forwarded by an outer explicit secrets map.
					continue
				}
			}
			remap[strings.ToLower(k)] = targetSecret
		}
		return remap

	default:
		reasons.add(ReasonDynamicExpressionUnsupported)
		return map[string]string{}
	}
}

func lookupSecretRemap(remap map[string]string, name string) (string, bool) {
	if remap == nil {
		return "", false
	}
	v, ok := remap[strings.ToLower(name)]
	return v, ok
}

func lookupResolvedInput(inputs map[string]any, name string) (any, bool) {
	if inputs == nil {
		return nil, false
	}
	if v, ok := inputs[strings.ToLower(name)]; ok {
		return v, true
	}
	if v, ok := inputs[name]; ok {
		return v, true
	}
	// Fallback for direct unit-test maps with mixed-case keys.
	keys := make([]string, 0, len(inputs))
	for k := range inputs {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if strings.EqualFold(k, name) {
			return inputs[k], true
		}
	}
	return nil, false
}

// resolveInputOrMatrixOnce scans `${{ ... }}` spans in s ONCE left-to-right,
// substituting static inputs.* (when isInlined) and matrix.* (when hasMatrix)
// without re-scanning substituted output. Returns ok=false on non-scalar or
// unclosed expressions, and hasOtherExpr=true if any unresolved or non-static
// `${{ ... }}` span remained in the original string.
func resolveInputOrMatrixOnce(
	s string,
	isInlined bool,
	inputs map[string]any,
	hasMatrix bool,
	leg map[string]any,
) (resolved string, ok bool, hasOtherExpr bool) {
	if !strings.Contains(s, "${{") {
		return s, true, false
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
			return s, false, true
		}

		b.WriteString(s[i:start])
		inner := strings.TrimSpace(s[start+3 : end])

		if isInlined {
			if m := inputPureExprPattern.FindStringSubmatch(inner); m != nil {
				val, found := lookupResolvedInput(inputs, m[1])
				if !found {
					hasOtherExpr = true
					b.WriteString(s[start : end+2])
				} else if str, scalarOK := scalarToString(val); scalarOK {
					b.WriteString(str)
				} else {
					return s, false, true
				}
				i = end + 2
				continue
			}
			if inputsRefMentionPattern.MatchString(inner) {
				val, err := evalStaticExprString(inner, inputs)
				if err != nil {
					hasOtherExpr = true
					b.WriteString(s[start : end+2])
				} else if str, scalarOK := scalarToString(val); scalarOK {
					b.WriteString(str)
				} else {
					return s, false, true
				}
				i = end + 2
				continue
			}
		}

		if hasMatrix && matrixExprPattern.MatchString(inner) {
			parts := strings.Split(inner, ".")[1:]
			val, found := resolveMatrixPath(leg, parts)
			if found {
				str, scalarOK := scalarToString(val)
				if !scalarOK {
					return s, false, true
				}
				b.WriteString(str)
			}
			i = end + 2
			continue
		}

		hasOtherExpr = true
		b.WriteString(s[start : end+2])
		i = end + 2
	}
	return b.String(), true, hasOtherExpr
}

// resolveTemplateString scans `${{ ... }}` spans in the original string s ONCE
// left-to-right and resolves each span as static inputs.*, matrix.*, or
// declared Tier-1B secrets.* (applying secretRemap when non-nil) without ever
// re-scanning substituted literal text.
func resolveTemplateString(
	s string,
	isInlined bool,
	inputs map[string]any,
	hasMatrix bool,
	leg map[string]any,
	allowDeclaredSecrets bool,
	effectiveTier SecretTier,
	declaredSecrets map[string]struct{},
	secretRemap map[string]string,
	reasons *reasonSet,
) (string, bool) {
	if !strings.Contains(s, "${{") {
		return s, false
	}

	var b strings.Builder
	b.Grow(len(s))
	hadUnresolved := false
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
			hadUnresolved = true
			reasons.add(ReasonDynamicExpressionUnsupported)
			if secretMentionPattern.MatchString(s[start+3:]) {
				reasons.add(ReasonUnconfiguredSecret)
			}
			b.WriteString(s[i:])
			break
		}

		b.WriteString(s[i:start])
		inner := strings.TrimSpace(s[start+3 : end])

		// 1. Static inputs.* expression (only inside inlined callees).
		if isInlined {
			if m := inputPureExprPattern.FindStringSubmatch(inner); m != nil {
				val, found := lookupResolvedInput(inputs, m[1])
				if !found {
					hadUnresolved = true
					reasons.add(ReasonDynamicExpressionUnsupported)
					b.WriteString(s[start : end+2])
				} else if str, scalarOK := scalarToString(val); scalarOK {
					b.WriteString(str)
				} else {
					hadUnresolved = true
					reasons.add(ReasonDynamicExpressionUnsupported)
					b.WriteString(s[start : end+2])
				}
				i = end + 2
				continue
			}
			if inputsRefMentionPattern.MatchString(inner) {
				val, err := evalStaticExprString(inner, inputs)
				if err != nil {
					hadUnresolved = true
					if secretMentionPattern.MatchString(inner) {
						reasons.add(ReasonUnconfiguredSecret)
					}
					reasons.add(ReasonDynamicExpressionUnsupported)
					b.WriteString(s[start : end+2])
				} else if str, scalarOK := scalarToString(val); scalarOK {
					b.WriteString(str)
				} else {
					hadUnresolved = true
					reasons.add(ReasonDynamicExpressionUnsupported)
					b.WriteString(s[start : end+2])
				}
				i = end + 2
				continue
			}
		}

		// 2. Static matrix.* expression (only for this job's own strategy.matrix).
		if hasMatrix && matrixExprPattern.MatchString(inner) {
			parts := strings.Split(inner, ".")[1:]
			val, found := resolveMatrixPath(leg, parts)
			if !found {
				// Absent optional include-only key evaluates to empty string in GitHub Actions.
			} else if str, scalarOK := scalarToString(val); scalarOK {
				b.WriteString(str)
			} else {
				hadUnresolved = true
				reasons.add(ReasonDynamicExpressionUnsupported)
				b.WriteString(s[start : end+2])
			}
			i = end + 2
			continue
		}

		// 3. Declared Tier-1B secrets.<NAME> (with optional explicit caller remap).
		if m := secretPureExprPattern.FindStringSubmatch(inner); m != nil {
			secretName := m[1]
			passed := true
			if secretRemap != nil {
				mapped, ok := lookupSecretRemap(secretRemap, secretName)
				if !ok {
					passed = false
				} else {
					secretName = mapped
				}
			}
			_, declared := declaredSecrets[secretName]
			if passed && effectiveTier == SecretTier1B && declared {
				if allowDeclaredSecrets {
					b.WriteString("${{ secrets.")
					b.WriteString(secretName)
					b.WriteString(" }}")
				} else {
					hadUnresolved = true
					reasons.add(ReasonDynamicExpressionUnsupported)
					b.WriteString(s[start : end+2])
				}
			} else {
				hadUnresolved = true
				reasons.add(ReasonUnconfiguredSecret)
				b.WriteString(s[start : end+2])
			}
			i = end + 2
			continue
		}

		// 4. Any other runtime or unsupported expression fails closed.
		hadUnresolved = true
		if secretMentionPattern.MatchString(inner) {
			reasons.add(ReasonUnconfiguredSecret)
		}
		reasons.add(ReasonDynamicExpressionUnsupported)
		b.WriteString(s[start : end+2])
		i = end + 2
	}
	return b.String(), hadUnresolved
}

// matchesIgnoredStep reports whether a resolved uses: reference has a valid
// <owner>/<repo>[/<subpath>]@<ref> shape (no whitespace, traversal, empty
// segments, or backslashes) matching any policy ignore_steps prefix on a
// path-segment boundary.
func matchesIgnoredStep(usesStr string, ignoreSteps []string) bool {
	if len(ignoreSteps) == 0 {
		return false
	}
	trimmed := strings.TrimSpace(usesStr)
	if trimmed == "" || strings.HasPrefix(trimmed, "./") || strings.HasPrefix(strings.ToLower(trimmed), "docker://") {
		return false
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return false
	}
	actionPath, ref, hasAt := strings.Cut(trimmed, "@")
	if !hasAt || ref == "" || strings.Contains(ref, "@") {
		return false
	}
	normPath, err := normalizeIgnoreStepPrefix(actionPath)
	if err != nil {
		return false
	}
	for _, prefix := range ignoreSteps {
		if normPath == prefix || strings.HasPrefix(normPath, prefix+"/") {
			return true
		}
	}
	return false
}

// isPureCacheAction reports whether a resolved uses: reference names one of the
// recognized built-in pure-cache actions with a non-empty @ref.
func isPureCacheAction(usesStr string) bool {
	trimmed := strings.TrimSpace(usesStr)
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return false
	}
	actionPath, ref, hasAt := strings.Cut(trimmed, "@")
	if !hasAt || ref == "" || strings.Contains(ref, "@") {
		return false
	}
	switch strings.ToLower(actionPath) {
	case "actions/cache", "actions/cache/restore", "actions/cache/save", "swatinem/rust-cache":
		return true
	default:
		return false
	}
}

// isCacheLikeAction catches malformed or unrecognized actions/cache* and
// swatinem/rust-cache* references so they report ACTIONS_CACHE_UNSUPPORTED.
func isCacheLikeAction(usesStr string) bool {
	lower := strings.ToLower(strings.TrimSpace(usesStr))
	return lower == "actions/cache" ||
		strings.HasPrefix(lower, "actions/cache@") ||
		strings.HasPrefix(lower, "actions/cache/") ||
		lower == "swatinem/rust-cache" ||
		strings.HasPrefix(lower, "swatinem/rust-cache@") ||
		strings.HasPrefix(lower, "swatinem/rust-cache/")
}

func validatePureCacheStep(
	stepIdx int,
	withRaw any,
	envRaw any,
	isInlined bool,
	inputs map[string]any,
	hasMatrix bool,
	leg map[string]any,
	reasons *reasonSet,
	recordSyntaxErr func(string),
) {
	checkSecretsInValue(withRaw, reasons)
	checkSecretsInValue(envRaw, reasons)

	if envRaw != nil {
		if _, ok := parseStringEnvMap(envRaw); !ok {
			recordSyntaxErr(fmt.Sprintf("step %d env must be a mapping of scalar values", stepIdx))
		}
	}

	if withRaw == nil {
		return
	}
	withMap, ok := withRaw.(map[string]any)
	if !ok {
		reasons.add(ReasonActionsCacheUnsupported)
		return
	}

	keys := make([]string, 0, len(withMap))
	for k := range withMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, k := range keys {
		lowerK := strings.ToLower(k)
		if lowerK != "fail-on-cache-miss" && lowerK != "lookup-only" {
			continue
		}
		rawVal := withMap[k]
		if rawVal == nil {
			continue
		}
		val := rawVal
		if s, isStr := val.(string); isStr {
			resolved, ok, hasOther := resolveInputOrMatrixOnce(s, isInlined, inputs, hasMatrix, leg)
			if !ok || hasOther {
				reasons.add(ReasonActionsCacheUnsupported)
				continue
			}
			val = resolved
		}
		if !isStaticFalseValue(val) {
			reasons.add(ReasonActionsCacheUnsupported)
		}
	}
}

func isStaticFalseValue(v any) bool {
	switch x := v.(type) {
	case bool:
		return !x
	case string:
		return strings.EqualFold(strings.TrimSpace(x), "false")
	default:
		return false
	}
}

// --- Bounded Recursive-Descent Static `if:` Evaluator ---

type exprTokKind uint8

const (
	exprTokEOF exprTokKind = iota
	exprTokOr
	exprTokAnd
	exprTokEq
	exprTokNeq
	exprTokNot
	exprTokLParen
	exprTokRParen
	exprTokComma
	exprTokBool
	exprTokNull
	exprTokNumber
	exprTokString
	exprTokInput
	exprTokGitHubRef
	exprTokFunc
)

type exprToken struct {
	kind   exprTokKind
	strVal string
	numVal float64
	boolV  bool
}

// containsUnquotedExprDelimiter reports whether s contains "${{" or "}}" outside
// single-quoted string literals (honoring '' escapes).
func containsUnquotedExprDelimiter(s string) bool {
	inSingle := false
	for i := 0; i < len(s); i++ {
		if inSingle {
			if s[i] == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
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
		if s[i] == '$' && i+2 < len(s) && s[i+1] == '{' && s[i+2] == '{' {
			return true
		}
		if s[i] == '}' && i+1 < len(s) && s[i+1] == '}' {
			return true
		}
	}
	return false
}

func unwrapIfExpression(v string) (string, error) {
	s := strings.TrimSpace(v)
	if s == "" {
		return "", errors.New("empty if expression")
	}
	if len(s) > maxStaticExprLen {
		return "", errors.New("if expression exceeds maximum length")
	}
	if strings.HasPrefix(s, "${{") {
		closeIdx := findExprClose(s, 3)
		if closeIdx != len(s)-2 {
			return "", errors.New("if expression must be a single ${{ ... }} wrapper")
		}
		s = strings.TrimSpace(s[3:closeIdx])
		if s == "" || containsUnquotedExprDelimiter(s) {
			return "", errors.New("invalid nested or empty ${{ }} expression")
		}
	} else if containsUnquotedExprDelimiter(s) {
		return "", errors.New("partial ${{ }} delimiters in if expression")
	}
	return s, nil
}

// isSafePassingStepCondition reports whether a step-level `if:` value is one
// of the standalone passing-run status checks (`success()` or `!cancelled()`,
// optionally wrapped in `${{ ... }}`) that are always true on any non-cancelled
// zero-exit run.
func isSafePassingStepCondition(raw any) bool {
	s, ok := raw.(string)
	if !ok {
		return false
	}
	unwrapped, err := unwrapIfExpression(s)
	if err != nil {
		return false
	}
	// Collapse spaces/tabs for exact standalone check without permitting operators.
	compact := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(unwrapped, " ", ""), "\t", ""))
	return compact == "success()" || compact == "!cancelled()"
}

// evaluateStaticIf evaluates a GitHub Actions step `if:` value strictly within
// the static literal + inputs.<name> expression grammar. Returns an error on
// any runtime context, function call, unknown input, or syntax error.
func evaluateStaticIf(raw any, inputs map[string]any) (bool, error) {
	if raw == nil {
		return true, nil
	}
	switch v := raw.(type) {
	case bool:
		return v, nil
	case int:
		return v != 0, nil
	case int64:
		return v != 0, nil
	case uint64:
		return v != 0, nil
	case float64:
		return v != 0 && !math.IsNaN(v), nil
	case string:
		s, err := unwrapIfExpression(v)
		if err != nil {
			return false, err
		}
		val, err := evalStaticExprString(s, inputs)
		if err != nil {
			return false, err
		}
		return ghaTruthy(val), nil
	default:
		return false, fmt.Errorf("unsupported if condition type %T", raw)
	}
}

type jobIfResultKind uint8

const (
	jobIfStaticTrue jobIfResultKind = iota
	jobIfStaticFalse
	jobIfDeferredPR
)

// evaluateJobIf evaluates a job-level `if:` expression. Pure static conditions
// fold immediately; safe PR branch-ref conditions referencing only
// github.head_ref, github.base_ref, github.ref_name (and optional static
// inputs.* plus startsWith/endsWith/contains) normalize into a canonical
// JobCondition string evaluated at PR gate time via MatchesJobCondition.
func evaluateJobIf(raw any, isInlined bool, inputs map[string]any) (jobIfResultKind, string, error) {
	if raw == nil {
		return jobIfStaticTrue, "", nil
	}
	switch v := raw.(type) {
	case bool:
		if v {
			return jobIfStaticTrue, "", nil
		}
		return jobIfStaticFalse, "", nil
	case int:
		if v != 0 {
			return jobIfStaticTrue, "", nil
		}
		return jobIfStaticFalse, "", nil
	case int64:
		if v != 0 {
			return jobIfStaticTrue, "", nil
		}
		return jobIfStaticFalse, "", nil
	case uint64:
		if v != 0 {
			return jobIfStaticTrue, "", nil
		}
		return jobIfStaticFalse, "", nil
	case float64:
		if v != 0 && !math.IsNaN(v) {
			return jobIfStaticTrue, "", nil
		}
		return jobIfStaticFalse, "", nil
	case string:
		s, err := unwrapIfExpression(v)
		if err != nil {
			return jobIfStaticFalse, "", err
		}
		node, err := parseExprString(s, true)
		if err != nil {
			return jobIfStaticFalse, "", err
		}
		if isInlined {
			if err := validateStaticExprInputs(node, inputs); err != nil {
				return jobIfStaticFalse, "", err
			}
		} else if exprContainsInputs(node) {
			return jobIfStaticFalse, "", errors.New("inputs context is not available on non-inlined jobs")
		}
		inlined := inlineExprInputs(node, inputs)
		if exprContainsGitHubRef(inlined) {
			return jobIfDeferredPR, canonicalFormatExpr(inlined), nil
		}
		if !isInlined && !isStaticLiteralCondition(raw) {
			return jobIfStaticFalse, "", errors.New("non-inlined job condition without PR ref context must be static literal true")
		}
		if ghaTruthy(evalExprNode(inlined, nil, nil)) {
			return jobIfStaticTrue, "", nil
		}
		return jobIfStaticFalse, "", nil
	default:
		return jobIfStaticFalse, "", fmt.Errorf("unsupported if condition type %T", raw)
	}
}

// MatchesJobCondition evaluates a canonical job-level PR branch-ref condition
// (from ParsedJob.JobCondition) against pull-request branch metadata. An empty
// condition matches unconditionally.
func MatchesJobCondition(condition string, pr PRRefContext) (bool, error) {
	trimmed := strings.TrimSpace(condition)
	if trimmed == "" {
		return true, nil
	}
	s, err := unwrapIfExpression(trimmed)
	if err != nil {
		return false, err
	}
	node, err := parseExprString(s, true)
	if err != nil {
		return false, err
	}
	if exprContainsInputs(node) {
		return false, errors.New("job condition contains unresolved inputs reference")
	}
	return ghaTruthy(evalExprNode(node, nil, &pr)), nil
}

func combineJobConditions(outer, inner string) string {
	outer = strings.TrimSpace(outer)
	inner = strings.TrimSpace(inner)
	if outer == "" {
		return inner
	}
	if inner == "" {
		return outer
	}
	combined := "(" + outer + ") && (" + inner + ")"
	if node, err := parseExprString(combined, true); err == nil {
		return canonicalFormatExpr(node)
	}
	return combined
}

func parseExprString(expr string, allowJobPRCond bool) (*staticExprNode, error) {
	if len(expr) > maxStaticExprLen {
		return nil, errors.New("static expression exceeds maximum length")
	}
	toks, err := lexExpr(expr, allowJobPRCond)
	if err != nil {
		return nil, err
	}
	p := &staticExprParser{toks: toks}
	node, err := p.parseOr(0)
	if err != nil {
		return nil, err
	}
	if p.peek().kind != exprTokEOF {
		return nil, fmt.Errorf("unexpected trailing token in expression")
	}
	return node, nil
}

func evalStaticExprString(expr string, inputs map[string]any) (any, error) {
	node, err := parseExprString(expr, false)
	if err != nil {
		return nil, err
	}
	// Verify every referenced input exists before evaluating so short-circuiting
	// can never mask an undeclared input or non-static branch.
	if err := validateStaticExprInputs(node, inputs); err != nil {
		return nil, err
	}
	return evalExprNode(node, inputs, nil), nil
}

func lexExpr(s string, allowJobPRCond bool) ([]exprToken, error) {
	var toks []exprToken
	i := 0
	for i < len(s) {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}
		if len(toks) >= maxStaticExprTokens {
			return nil, errors.New("expression exceeds maximum token count")
		}

		switch c {
		case '(':
			toks = append(toks, exprToken{kind: exprTokLParen})
			i++
		case ')':
			toks = append(toks, exprToken{kind: exprTokRParen})
			i++
		case ',':
			if !allowJobPRCond {
				return nil, fmt.Errorf("unsupported character %q in static expression", c)
			}
			toks = append(toks, exprToken{kind: exprTokComma})
			i++
		case '|':
			if i+1 < len(s) && s[i+1] == '|' {
				toks = append(toks, exprToken{kind: exprTokOr})
				i += 2
			} else {
				return nil, errors.New("unexpected single '|'")
			}
		case '&':
			if i+1 < len(s) && s[i+1] == '&' {
				toks = append(toks, exprToken{kind: exprTokAnd})
				i += 2
			} else {
				return nil, errors.New("unexpected single '&'")
			}
		case '=':
			if i+1 < len(s) && s[i+1] == '=' {
				toks = append(toks, exprToken{kind: exprTokEq})
				i += 2
			} else {
				return nil, errors.New("unexpected single '='")
			}
		case '!':
			if i+1 < len(s) && s[i+1] == '=' {
				toks = append(toks, exprToken{kind: exprTokNeq})
				i += 2
			} else {
				toks = append(toks, exprToken{kind: exprTokNot})
				i++
			}
		case '\'':
			str, nextIdx, err := lexSingleQuotedString(s, i)
			if err != nil {
				return nil, err
			}
			toks = append(toks, exprToken{kind: exprTokString, strVal: str})
			i = nextIdx
		default:
			if isDigit(c) || (c == '-' && i+1 < len(s) && isDigit(s[i+1])) {
				num, nextIdx, err := lexNumberLiteral(s, i)
				if err != nil {
					return nil, err
				}
				toks = append(toks, exprToken{kind: exprTokNumber, numVal: num})
				i = nextIdx
			} else if isIdentStart(c) {
				tok, nextIdx, err := lexIdentOrInput(s, i, allowJobPRCond)
				if err != nil {
					return nil, err
				}
				toks = append(toks, tok)
				i = nextIdx
			} else {
				return nil, fmt.Errorf("unsupported character %q in static expression", c)
			}
		}
	}
	toks = append(toks, exprToken{kind: exprTokEOF})
	return toks, nil
}

func lexSingleQuotedString(s string, start int) (string, int, error) {
	var b strings.Builder
	for i := start + 1; i < len(s); i++ {
		if s[i] == '\'' {
			if i+1 < len(s) && s[i+1] == '\'' {
				b.WriteByte('\'')
				i++
				continue
			}
			return b.String(), i + 1, nil
		}
		b.WriteByte(s[i])
	}
	return "", start, errors.New("unterminated single-quoted string literal")
}

func lexNumberLiteral(s string, start int) (float64, int, error) {
	i := start
	if s[i] == '-' {
		i++
	}
	if i >= len(s) || !isDigit(s[i]) {
		return 0, start, errors.New("invalid number literal")
	}
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	if i < len(s) && s[i] == '.' {
		i++
		if i >= len(s) || !isDigit(s[i]) {
			return 0, start, errors.New("invalid fractional number literal")
		}
		for i < len(s) && isDigit(s[i]) {
			i++
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		if i >= len(s) || !isDigit(s[i]) {
			return 0, start, errors.New("invalid scientific notation number literal")
		}
		for i < len(s) && isDigit(s[i]) {
			i++
		}
	}
	// Reject immediately trailing identifier characters (e.g. "123abc").
	if i < len(s) && isIdentCont(s[i]) {
		return 0, start, errors.New("invalid trailing characters on number literal")
	}
	num, err := strconv.ParseFloat(s[start:i], 64)
	if err != nil || math.IsNaN(num) || math.IsInf(num, 0) {
		return 0, start, errors.New("out-of-range or non-finite number literal")
	}
	return num, i, nil
}

func lexIdentOrInput(s string, start int, allowJobPRCond bool) (exprToken, int, error) {
	i := start
	for i < len(s) && isIdentCont(s[i]) {
		i++
	}
	word := s[start:i]
	lower := strings.ToLower(word)

	if i < len(s) && s[i] == '.' {
		if lower == "github" && allowJobPRCond {
			i++ // consume '.'
			propStart := i
			for i < len(s) && isIdentCont(s[i]) {
				i++
			}
			if i == propStart {
				return exprToken{}, start, errors.New("missing property name after 'github.'")
			}
			if i < len(s) && (s[i] == '.' || s[i] == '[' || s[i] == '(') {
				return exprToken{}, start, errors.New("nested property access or call on github is not supported")
			}
			propLower := strings.ToLower(s[propStart:i])
			switch propLower {
			case "head_ref", "ref_name", "base_ref":
				return exprToken{kind: exprTokGitHubRef, strVal: "github." + propLower}, i, nil
			default:
				return exprToken{}, start, fmt.Errorf("unsupported github property %q in job condition", s[propStart:i])
			}
		}
		if lower != "inputs" {
			return exprToken{}, start, fmt.Errorf("unsupported context %q in static expression", word)
		}
		i++ // consume '.'
		nameStart := i
		for i < len(s) && isInputNameChar(s[i]) {
			i++
		}
		if i == nameStart {
			return exprToken{}, start, errors.New("missing input name after 'inputs.'")
		}
		if i < len(s) && (s[i] == '.' || s[i] == '[' || s[i] == '(') {
			return exprToken{}, start, errors.New("nested property access or call on inputs is not supported")
		}
		return exprToken{kind: exprTokInput, strVal: s[nameStart:i]}, i, nil
	}

	if allowJobPRCond {
		switch lower {
		case "startswith":
			return exprToken{kind: exprTokFunc, strVal: "startsWith"}, i, nil
		case "endswith":
			return exprToken{kind: exprTokFunc, strVal: "endsWith"}, i, nil
		case "contains":
			return exprToken{kind: exprTokFunc, strVal: "contains"}, i, nil
		}
	}

	switch lower {
	case "true":
		return exprToken{kind: exprTokBool, boolV: true}, i, nil
	case "false":
		return exprToken{kind: exprTokBool, boolV: false}, i, nil
	case "null":
		return exprToken{kind: exprTokNull}, i, nil
	default:
		return exprToken{}, start, fmt.Errorf("unsupported identifier %q in static expression", word)
	}
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isIdentCont(c byte) bool {
	return isIdentStart(c) || isDigit(c)
}

func isInputNameChar(c byte) bool {
	return isIdentCont(c) || c == '-'
}

type staticExprKind uint8

const (
	nodeLiteral staticExprKind = iota
	nodeInput
	nodeGitHubRef
	nodeFuncCall
	nodeNot
	nodeEq
	nodeNeq
	nodeAnd
	nodeOr
)

type staticExprNode struct {
	kind  staticExprKind
	val   any
	name  string
	left  *staticExprNode
	right *staticExprNode
}

type staticExprParser struct {
	toks []exprToken
	pos  int
}

func (p *staticExprParser) peek() exprToken {
	if p.pos >= len(p.toks) {
		return exprToken{kind: exprTokEOF}
	}
	return p.toks[p.pos]
}

func (p *staticExprParser) next() exprToken {
	tok := p.peek()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return tok
}

func (p *staticExprParser) parseOr(depth int) (*staticExprNode, error) {
	if depth > maxStaticExprDepth {
		return nil, errors.New("expression nesting depth exceeded")
	}
	left, err := p.parseAnd(depth + 1)
	if err != nil {
		return nil, err
	}
	for p.peek().kind == exprTokOr {
		p.next()
		right, err := p.parseAnd(depth + 1)
		if err != nil {
			return nil, err
		}
		left = &staticExprNode{kind: nodeOr, left: left, right: right}
	}
	return left, nil
}

func (p *staticExprParser) parseAnd(depth int) (*staticExprNode, error) {
	if depth > maxStaticExprDepth {
		return nil, errors.New("expression nesting depth exceeded")
	}
	left, err := p.parseEq(depth + 1)
	if err != nil {
		return nil, err
	}
	for p.peek().kind == exprTokAnd {
		p.next()
		right, err := p.parseEq(depth + 1)
		if err != nil {
			return nil, err
		}
		left = &staticExprNode{kind: nodeAnd, left: left, right: right}
	}
	return left, nil
}

func (p *staticExprParser) parseEq(depth int) (*staticExprNode, error) {
	if depth > maxStaticExprDepth {
		return nil, errors.New("expression nesting depth exceeded")
	}
	left, err := p.parseUnary(depth + 1)
	if err != nil {
		return nil, err
	}
	for p.peek().kind == exprTokEq || p.peek().kind == exprTokNeq {
		op := p.next()
		right, err := p.parseUnary(depth + 1)
		if err != nil {
			return nil, err
		}
		kind := nodeEq
		if op.kind == exprTokNeq {
			kind = nodeNeq
		}
		left = &staticExprNode{kind: kind, left: left, right: right}
	}
	return left, nil
}

func (p *staticExprParser) parseUnary(depth int) (*staticExprNode, error) {
	if depth > maxStaticExprDepth {
		return nil, errors.New("expression nesting depth exceeded")
	}
	if p.peek().kind == exprTokNot {
		p.next()
		operand, err := p.parseUnary(depth + 1)
		if err != nil {
			return nil, err
		}
		return &staticExprNode{kind: nodeNot, left: operand}, nil
	}
	return p.parsePrimary(depth + 1)
}

func (p *staticExprParser) parsePrimary(depth int) (*staticExprNode, error) {
	if depth > maxStaticExprDepth {
		return nil, errors.New("expression nesting depth exceeded")
	}
	tok := p.next()
	switch tok.kind {
	case exprTokLParen:
		inner, err := p.parseOr(depth + 1)
		if err != nil {
			return nil, err
		}
		if p.peek().kind != exprTokRParen {
			return nil, errors.New("missing closing ')' in expression")
		}
		p.next()
		return inner, nil
	case exprTokBool:
		return &staticExprNode{kind: nodeLiteral, val: tok.boolV}, nil
	case exprTokNull:
		return &staticExprNode{kind: nodeLiteral, val: nil}, nil
	case exprTokNumber:
		return &staticExprNode{kind: nodeLiteral, val: tok.numVal}, nil
	case exprTokString:
		return &staticExprNode{kind: nodeLiteral, val: tok.strVal}, nil
	case exprTokInput:
		return &staticExprNode{kind: nodeInput, name: tok.strVal}, nil
	case exprTokGitHubRef:
		return &staticExprNode{kind: nodeGitHubRef, name: tok.strVal}, nil
	case exprTokFunc:
		if p.peek().kind != exprTokLParen {
			return nil, fmt.Errorf("expected '(' after function %q", tok.strVal)
		}
		p.next()
		arg1, err := p.parseOr(depth + 1)
		if err != nil {
			return nil, err
		}
		if p.peek().kind != exprTokComma {
			return nil, fmt.Errorf("function %q expects two arguments separated by ','", tok.strVal)
		}
		p.next()
		arg2, err := p.parseOr(depth + 1)
		if err != nil {
			return nil, err
		}
		if p.peek().kind != exprTokRParen {
			return nil, fmt.Errorf("missing closing ')' for function %q", tok.strVal)
		}
		p.next()
		return &staticExprNode{kind: nodeFuncCall, name: tok.strVal, left: arg1, right: arg2}, nil
	default:
		return nil, errors.New("unexpected token in expression")
	}
}

func validateStaticExprInputs(n *staticExprNode, inputs map[string]any) error {
	if n == nil {
		return nil
	}
	if n.kind == nodeInput {
		if _, found := lookupResolvedInput(inputs, n.name); !found {
			return fmt.Errorf("unresolved input %q", n.name)
		}
		return nil
	}
	if err := validateStaticExprInputs(n.left, inputs); err != nil {
		return err
	}
	return validateStaticExprInputs(n.right, inputs)
}

func exprContainsInputs(n *staticExprNode) bool {
	if n == nil {
		return false
	}
	if n.kind == nodeInput {
		return true
	}
	return exprContainsInputs(n.left) || exprContainsInputs(n.right)
}

func exprContainsGitHubRef(n *staticExprNode) bool {
	if n == nil {
		return false
	}
	if n.kind == nodeGitHubRef {
		return true
	}
	return exprContainsGitHubRef(n.left) || exprContainsGitHubRef(n.right)
}

func inlineExprInputs(n *staticExprNode, inputs map[string]any) *staticExprNode {
	if n == nil {
		return nil
	}
	if n.kind == nodeInput {
		val, _ := lookupResolvedInput(inputs, n.name)
		return &staticExprNode{kind: nodeLiteral, val: normalizeGHAValue(val)}
	}
	return &staticExprNode{
		kind:  n.kind,
		val:   n.val,
		name:  n.name,
		left:  inlineExprInputs(n.left, inputs),
		right: inlineExprInputs(n.right, inputs),
	}
}

func exprPrecedence(kind staticExprKind) int {
	switch kind {
	case nodeOr:
		return 1
	case nodeAnd:
		return 2
	case nodeEq, nodeNeq:
		return 3
	case nodeNot:
		return 4
	default:
		return 5
	}
}

func canonicalFormatExpr(n *staticExprNode) string {
	if n == nil {
		return "null"
	}
	wrap := func(child *staticExprNode, parentPrec int, isRight bool) string {
		s := canonicalFormatExpr(child)
		cp := exprPrecedence(child.kind)
		if cp < parentPrec || (isRight && cp == parentPrec && (child.kind == nodeEq || child.kind == nodeNeq)) {
			return "(" + s + ")"
		}
		return s
	}
	switch n.kind {
	case nodeLiteral:
		switch x := normalizeGHAValue(n.val).(type) {
		case nil:
			return "null"
		case bool:
			if x {
				return "true"
			}
			return "false"
		case float64:
			return strconv.FormatFloat(x, 'g', -1, 64)
		case string:
			return "'" + strings.ReplaceAll(x, "'", "''") + "'"
		default:
			return "null"
		}
	case nodeGitHubRef:
		return n.name
	case nodeFuncCall:
		return n.name + "(" + canonicalFormatExpr(n.left) + ", " + canonicalFormatExpr(n.right) + ")"
	case nodeNot:
		if exprPrecedence(n.left.kind) < exprPrecedence(nodeNot) {
			return "!(" + canonicalFormatExpr(n.left) + ")"
		}
		return "!" + canonicalFormatExpr(n.left)
	case nodeEq:
		return wrap(n.left, 3, false) + " == " + wrap(n.right, 3, true)
	case nodeNeq:
		return wrap(n.left, 3, false) + " != " + wrap(n.right, 3, true)
	case nodeAnd:
		return wrap(n.left, 2, false) + " && " + wrap(n.right, 2, true)
	case nodeOr:
		return wrap(n.left, 1, false) + " || " + wrap(n.right, 1, true)
	default:
		return "null"
	}
}

func evalExprNode(n *staticExprNode, inputs map[string]any, pr *PRRefContext) any {
	switch n.kind {
	case nodeLiteral:
		return n.val
	case nodeInput:
		val, _ := lookupResolvedInput(inputs, n.name)
		return normalizeGHAValue(val)
	case nodeGitHubRef:
		if pr == nil {
			return ""
		}
		switch n.name {
		case "github.head_ref":
			return pr.HeadRef
		case "github.base_ref":
			return pr.BaseRef
		case "github.ref_name":
			return pr.RefName
		default:
			return ""
		}
	case nodeFuncCall:
		a := strings.ToLower(ghaToString(evalExprNode(n.left, inputs, pr)))
		b := strings.ToLower(ghaToString(evalExprNode(n.right, inputs, pr)))
		switch n.name {
		case "startsWith":
			return strings.HasPrefix(a, b)
		case "endsWith":
			return strings.HasSuffix(a, b)
		case "contains":
			return strings.Contains(a, b)
		default:
			return false
		}
	case nodeNot:
		return !ghaTruthy(evalExprNode(n.left, inputs, pr))
	case nodeEq:
		return ghaEqual(evalExprNode(n.left, inputs, pr), evalExprNode(n.right, inputs, pr))
	case nodeNeq:
		return !ghaEqual(evalExprNode(n.left, inputs, pr), evalExprNode(n.right, inputs, pr))
	case nodeAnd:
		lv := evalExprNode(n.left, inputs, pr)
		if !ghaTruthy(lv) {
			return lv
		}
		return evalExprNode(n.right, inputs, pr)
	case nodeOr:
		lv := evalExprNode(n.left, inputs, pr)
		if ghaTruthy(lv) {
			return lv
		}
		return evalExprNode(n.right, inputs, pr)
	default:
		return nil
	}
}

func ghaToString(v any) string {
	switch x := normalizeGHAValue(v).(type) {
	case nil:
		return ""
	case bool:
		if x {
			return "true"
		}
		return "false"
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	case string:
		return x
	default:
		return ""
	}
}

func normalizeGHAValue(v any) any {
	switch x := v.(type) {
	case nil, bool, float64, string:
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case uint64:
		return float64(x)
	default:
		return nil
	}
}

func ghaTruthy(v any) bool {
	switch x := normalizeGHAValue(v).(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0 && !math.IsNaN(x)
	case string:
		return len(x) > 0
	default:
		return false
	}
}

func ghaToNumber(v any) float64 {
	switch x := normalizeGHAValue(v).(type) {
	case nil:
		return 0
	case bool:
		if x {
			return 1
		}
		return 0
	case float64:
		return x
	case string:
		trimmed := strings.TrimSpace(x)
		if trimmed == "" {
			return 0
		}
		if !strictDecimalPattern.MatchString(trimmed) {
			return math.NaN()
		}
		f, err := strconv.ParseFloat(trimmed, 64)
		if err != nil || math.IsInf(f, 0) {
			return math.NaN()
		}
		return f
	default:
		return math.NaN()
	}
}

func ghaEqual(a, b any) bool {
	na := normalizeGHAValue(a)
	nb := normalizeGHAValue(b)
	switch xa := na.(type) {
	case nil:
		if nb == nil {
			return true
		}
	case bool:
		if xb, ok := nb.(bool); ok {
			return xa == xb
		}
	case float64:
		if xb, ok := nb.(float64); ok {
			return xa == xb
		}
	case string:
		if xb, ok := nb.(string); ok {
			return strings.EqualFold(xa, xb)
		}
	}
	return ghaToNumber(na) == ghaToNumber(nb)
}
