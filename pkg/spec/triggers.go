package spec

import (
	"fmt"
	"slices"
	"strings"
)

const maxGlobRuneLen = 4096

var defaultPRTypes = []string{"opened", "synchronize", "reopened"}

// parseWorkflowTriggers extracts pull_request and workflow_dispatch trigger
// configurations from a workflow root mapping's "on" field.
func parseWorkflowTriggers(root map[string]any) (WorkflowTriggers, error) {
	var triggers WorkflowTriggers
	onVal, exists := root["on"]
	if !exists || onVal == nil {
		return triggers, nil
	}

	switch v := onVal.(type) {
	case string:
		enableSimpleTrigger(&triggers, v)
	case []any:
		for i, item := range v {
			s, ok := item.(string)
			if !ok {
				return WorkflowTriggers{}, fmt.Errorf("on[%d] must be a string trigger name", i)
			}
			enableSimpleTrigger(&triggers, s)
		}
	case map[string]any:
		if prRaw, ok := v["pull_request"]; ok {
			pr, err := parsePRTrigger(prRaw)
			if err != nil {
				return WorkflowTriggers{}, err
			}
			triggers.PullRequest = pr
		}
		if wdRaw, ok := v["workflow_dispatch"]; ok {
			wd, err := parseDispatchTrigger(wdRaw)
			if err != nil {
				return WorkflowTriggers{}, err
			}
			triggers.WorkflowDispatch = wd
		}
	default:
		return WorkflowTriggers{}, fmt.Errorf("on trigger must be a string, sequence of strings, or mapping")
	}

	return triggers, nil
}

func enableSimpleTrigger(t *WorkflowTriggers, name string) {
	switch name {
	case "pull_request":
		t.PullRequest = &PullRequestTrigger{
			Enabled: true,
			Types:   slices.Clone(defaultPRTypes),
		}
	case "workflow_dispatch":
		t.WorkflowDispatch = &DispatchTrigger{
			Enabled: true,
		}
	}
}

func parsePRTrigger(raw any) (*PullRequestTrigger, error) {
	pr := &PullRequestTrigger{
		Enabled: true,
	}
	if raw == nil {
		pr.Types = slices.Clone(defaultPRTypes)
		return pr, nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("on.pull_request must be null or a mapping")
	}

	var err error
	if pr.Branches, err = stringListField(m, "branches"); err != nil {
		return nil, err
	}
	if pr.BranchesIgnore, err = stringListField(m, "branches-ignore"); err != nil {
		return nil, err
	}
	if pr.Paths, err = stringListField(m, "paths"); err != nil {
		return nil, err
	}
	if pr.PathsIgnore, err = stringListField(m, "paths-ignore"); err != nil {
		return nil, err
	}
	if pr.Types, err = stringListField(m, "types"); err != nil {
		return nil, err
	}
	if len(pr.Types) == 0 {
		pr.Types = slices.Clone(defaultPRTypes)
	}
	return pr, nil
}

func parseDispatchTrigger(raw any) (*DispatchTrigger, error) {
	dt := &DispatchTrigger{
		Enabled: true,
	}
	if raw == nil {
		return dt, nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("on.workflow_dispatch must be null or a mapping")
	}
	inputsRaw, exists := m["inputs"]
	if !exists || inputsRaw == nil {
		return dt, nil
	}
	inputsMap, ok := inputsRaw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("on.workflow_dispatch.inputs must be a mapping")
	}
	if len(inputsMap) == 0 {
		return dt, nil
	}
	inputs := make([]string, 0, len(inputsMap))
	inputSet := make(map[string]struct{}, len(inputsMap))
	for k := range inputsMap {
		inputs = append(inputs, k)
		inputSet[k] = struct{}{}
	}
	slices.Sort(inputs)
	dt.Inputs = inputs

	hasAll := true
	for _, req := range RequiredDispatchInputs {
		if _, ok := inputSet[req]; !ok {
			hasAll = false
			break
		}
	}
	dt.HasSemelInputs = hasAll
	return dt, nil
}

func stringListField(m map[string]any, key string) ([]string, error) {
	raw, exists := m[key]
	if !exists || raw == nil {
		return nil, nil
	}
	switch v := raw.(type) {
	case string:
		return []string{v}, nil
	case []any:
		out := make([]string, 0, len(v))
		for i, item := range v {
			s, ok := scalarToString(item)
			if !ok {
				return nil, fmt.Errorf("on.pull_request.%s[%d] must be a scalar string", key, i)
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("on.pull_request.%s must be a string or sequence of strings", key)
	}
}

// MatchesPRContext evaluates whether a workflow's pull_request trigger matches
// the given base branch ref, PR action type, and list of changed POSIX file
// paths.
func MatchesPRContext(triggers WorkflowTriggers, baseRef, prAction string, changedFiles []string) bool {
	pr := triggers.PullRequest
	if pr == nil || !pr.Enabled {
		return false
	}

	if prAction != "" {
		effectiveTypes := pr.Types
		if len(effectiveTypes) == 0 {
			effectiveTypes = defaultPRTypes
		}
		if !slices.Contains(effectiveTypes, prAction) {
			return false
		}
	}

	normRef := strings.TrimPrefix(strings.TrimSpace(baseRef), "refs/heads/")
	if len(pr.Branches) > 0 {
		if !matchesFilterPatterns(normRef, pr.Branches) {
			return false
		}
	}
	if len(pr.BranchesIgnore) > 0 {
		if matchesFilterPatterns(normRef, pr.BranchesIgnore) {
			return false
		}
	}

	if len(pr.Paths) > 0 {
		anyMatched := false
		for _, f := range changedFiles {
			nf := normalizeFilterTargetPath(f)
			if matchesFilterPatterns(nf, pr.Paths) {
				anyMatched = true
				break
			}
		}
		if !anyMatched {
			return false
		}
	} else if len(pr.PathsIgnore) > 0 && len(changedFiles) > 0 {
		anyUnignored := false
		for _, f := range changedFiles {
			nf := normalizeFilterTargetPath(f)
			if !matchesFilterPatterns(nf, pr.PathsIgnore) {
				anyUnignored = true
				break
			}
		}
		if !anyUnignored {
			return false
		}
	}

	return true
}

func normalizeFilterTargetPath(p string) string {
	s := strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	s = strings.TrimPrefix(s, "./")
	s = strings.TrimPrefix(s, "/")
	return s
}

// matchesFilterPatterns evaluates an ordered list of GitHub Actions glob
// patterns with "!" negation support.
func matchesFilterPatterns(target string, patterns []string) bool {
	matched := false
	for _, rawPat := range patterns {
		if rawPat == "" {
			continue
		}
		if strings.HasPrefix(rawPat, "!") {
			negPat := rawPat[1:]
			if matchActionsGlob(negPat, target) {
				matched = false
			}
		} else {
			if matchActionsGlob(rawPat, target) {
				matched = true
			}
		}
	}
	return matched
}

type globTokKind uint8

const (
	globTokLit globTokKind = iota
	globTokAny1
	globTokStar
	globTokGlobstar
	globTokGlobstarSlash
	globTokClass
)

type globCharRange struct {
	lo, hi rune
}

type globToken struct {
	kind   globTokKind
	lit    rune
	negate bool
	ranges []globCharRange
}

func (g globToken) matchesClass(ch rune) bool {
	if ch == '/' {
		return false
	}
	inClass := false
	for _, r := range g.ranges {
		if ch >= r.lo && ch <= r.hi {
			inClass = true
			break
		}
	}
	if g.negate {
		return !inClass
	}
	return inClass
}

func tokenizeActionsGlob(p []rune) []globToken {
	toks := make([]globToken, 0, len(p))
	for i := 0; i < len(p); {
		switch p[i] {
		case '*':
			if i+1 < len(p) && p[i+1] == '*' {
				atBoundary := i == 0 || p[i-1] == '/'
				j := i + 2
				for j < len(p) && p[j] == '*' {
					j++
				}
				if atBoundary && j < len(p) && p[j] == '/' {
					toks = append(toks, globToken{kind: globTokGlobstarSlash})
					i = j + 1
				} else {
					toks = append(toks, globToken{kind: globTokGlobstar})
					i = j
				}
			} else {
				toks = append(toks, globToken{kind: globTokStar})
				i++
			}
		case '?':
			toks = append(toks, globToken{kind: globTokAny1})
			i++
		case '\\':
			if i+1 < len(p) {
				toks = append(toks, globToken{kind: globTokLit, lit: p[i+1]})
				i += 2
			} else {
				toks = append(toks, globToken{kind: globTokLit, lit: '\\'})
				i++
			}
		case '[':
			tok, endIdx, ok := parseGlobCharClass(p, i)
			if ok {
				toks = append(toks, tok)
				i = endIdx + 1
			} else {
				toks = append(toks, globToken{kind: globTokLit, lit: '['})
				i++
			}
		default:
			toks = append(toks, globToken{kind: globTokLit, lit: p[i]})
			i++
		}
	}
	return toks
}

func parseGlobCharClass(p []rune, start int) (globToken, int, bool) {
	i := start + 1
	if i >= len(p) {
		return globToken{}, start, false
	}
	tok := globToken{kind: globTokClass}
	if p[i] == '!' || p[i] == '^' {
		tok.negate = true
		i++
	}
	first := true
	for i < len(p) {
		if p[i] == ']' && !first {
			return tok, i, true
		}
		first = false
		lo := p[i]
		if i+2 < len(p) && p[i+1] == '-' && p[i+2] != ']' {
			tok.ranges = append(tok.ranges, globCharRange{lo: lo, hi: p[i+2]})
			i += 3
		} else {
			tok.ranges = append(tok.ranges, globCharRange{lo: lo, hi: lo})
			i++
		}
	}
	return globToken{}, start, false
}

// matchActionsGlob performs bounded iterative O(len(pattern)*len(target)) time,
// O(len(target)) space GitHub Actions glob matching with zero recursion.
func matchActionsGlob(pattern, target string) bool {
	p := []rune(pattern)
	t := []rune(target)
	if len(p) > maxGlobRuneLen || len(t) > maxGlobRuneLen {
		return false
	}

	toks := tokenizeActionsGlob(p)
	tLen := len(t)
	next := make([]bool, tLen+1)
	curr := make([]bool, tLen+1)
	next[tLen] = true

	for ti := len(toks) - 1; ti >= 0; ti-- {
		tok := toks[ti]
		clear(curr)
		switch tok.kind {
		case globTokLit:
			for j := tLen - 1; j >= 0; j-- {
				curr[j] = t[j] == tok.lit && next[j+1]
			}
		case globTokAny1:
			for j := tLen - 1; j >= 0; j-- {
				curr[j] = t[j] != '/' && next[j+1]
			}
		case globTokClass:
			for j := tLen - 1; j >= 0; j-- {
				curr[j] = tok.matchesClass(t[j]) && next[j+1]
			}
		case globTokStar:
			curr[tLen] = next[tLen]
			for j := tLen - 1; j >= 0; j-- {
				curr[j] = next[j] || (t[j] != '/' && curr[j+1])
			}
		case globTokGlobstar:
			curr[tLen] = next[tLen]
			for j := tLen - 1; j >= 0; j-- {
				curr[j] = next[j] || curr[j+1]
			}
		case globTokGlobstarSlash:
			// "**/" may match zero directories only at a path-segment boundary
			// (start of target or immediately after '/'), or consume characters
			// up to a subsequent segment boundary.
			if tLen == 0 || t[tLen-1] == '/' {
				curr[tLen] = next[tLen]
			}
			for j := tLen - 1; j >= 0; j-- {
				atBoundary := j == 0 || t[j-1] == '/'
				curr[j] = (atBoundary && next[j]) || curr[j+1]
			}
		}
		next, curr = curr, next
	}

	return next[0]
}
