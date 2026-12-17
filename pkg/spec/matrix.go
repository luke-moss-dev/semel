package spec

import (
	"regexp"
	"slices"
	"strings"
)

const maxRawMatrixCartesianIterations = 65536

var matrixExprPattern = regexp.MustCompile(`^matrix(\.[A-Za-z0-9_-]+)+$`)

type expandedMatrixLeg struct {
	Values map[string]any
	Label  string
}

// expandStaticMatrix deterministically expands a static literal strategy.matrix
// mapping up to MaxMatrixLegsPerJob legs. Returns a contract Hosted-Only reason
// code on dynamic expressions, unsupported structures, or combinatorial limits.
func expandStaticMatrix(matrixVal any) ([]expandedMatrixLeg, string) {
	if containsExpressionRecursive(matrixVal) {
		return nil, ReasonDynamicMatrixUnsupported
	}
	m, ok := matrixVal.(map[string]any)
	if !ok || len(m) == 0 {
		return nil, ReasonDynamicMatrixUnsupported
	}

	var excludeList []map[string]any
	if rawExcl, exists := m["exclude"]; exists && rawExcl != nil {
		var ok bool
		excludeList, ok = parseMatrixObjectList(rawExcl)
		if !ok {
			return nil, ReasonDynamicMatrixUnsupported
		}
	}

	var includeList []map[string]any
	if rawIncl, exists := m["include"]; exists && rawIncl != nil {
		var ok bool
		includeList, ok = parseMatrixObjectList(rawIncl)
		if !ok {
			return nil, ReasonDynamicMatrixUnsupported
		}
	}

	baseKeys := make([]string, 0, len(m))
	baseDimSet := make(map[string]struct{}, len(m))
	for k := range m {
		if k == "include" || k == "exclude" {
			continue
		}
		baseKeys = append(baseKeys, k)
		baseDimSet[k] = struct{}{}
	}
	slices.Sort(baseKeys)

	dims := make([][]any, 0, len(baseKeys))
	for _, k := range baseKeys {
		seq, ok := m[k].([]any)
		if !ok || len(seq) == 0 {
			return nil, ReasonDynamicMatrixUnsupported
		}
		dims = append(dims, seq)
	}

	var legs []map[string]any
	if len(dims) > 0 {
		// Short-circuit immediately when there are no excludes and the product exceeds 256.
		if len(excludeList) == 0 {
			prod := 1
			for _, d := range dims {
				if len(d) > MaxMatrixLegsPerJob || prod > MaxMatrixLegsPerJob/len(d) {
					return nil, ReasonMatrixLimitExceeded
				}
				prod *= len(d)
			}
		}

		// Stream Cartesian product while applying excludes to bound memory and CPU.
		indices := make([]int, len(dims))
		iterations := 0
		for {
			iterations++
			if iterations > maxRawMatrixCartesianIterations {
				return nil, ReasonMatrixLimitExceeded
			}

			leg := make(map[string]any, len(baseKeys))
			for i, k := range baseKeys {
				leg[k] = deepCloneValue(dims[i][indices[i]])
			}

			if !matchesAnyExclude(leg, excludeList) {
				if len(legs) >= MaxMatrixLegsPerJob {
					return nil, ReasonMatrixLimitExceeded
				}
				legs = append(legs, leg)
			}

			// Advance odometer from right to left so declared value order is preserved.
			pos := len(dims) - 1
			for pos >= 0 {
				indices[pos]++
				if indices[pos] < len(dims[pos]) {
					break
				}
				indices[pos] = 0
				pos--
			}
			if pos < 0 {
				break
			}
		}
	}

	// Apply include entries: when base dimensions exist, augment every existing
	// base leg matching on all shared base-dimension keys (vacuously matching all
	// base legs when an include entry shares 0 base keys); otherwise append as a
	// new leg.
	baseLegCount := len(legs)
	for _, inc := range includeList {
		sharedBaseKeys := make([]string, 0, len(inc))
		for k := range inc {
			if _, isBase := baseDimSet[k]; isBase {
				sharedBaseKeys = append(sharedBaseKeys, k)
			}
		}

		matchedExisting := false
		if len(baseKeys) > 0 && baseLegCount > 0 {
			for i := 0; i < baseLegCount; i++ {
				if legMatchesAllKeys(legs[i], inc, sharedBaseKeys) {
					matchedExisting = true
					for k, v := range inc {
						if _, isBase := baseDimSet[k]; !isBase {
							legs[i][k] = deepCloneValue(v)
						}
					}
				}
			}
		}

		if !matchedExisting {
			if len(legs) >= MaxMatrixLegsPerJob {
				return nil, ReasonMatrixLimitExceeded
			}
			newLeg := make(map[string]any, len(inc))
			for k, v := range inc {
				newLeg[k] = deepCloneValue(v)
			}
			legs = append(legs, newLeg)
		}
	}

	if len(legs) == 0 {
		return nil, ReasonDynamicMatrixUnsupported
	}
	if len(legs) > MaxMatrixLegsPerJob {
		return nil, ReasonMatrixLimitExceeded
	}

	out := make([]expandedMatrixLeg, 0, len(legs))
	seenLabels := make(map[string]struct{}, len(legs))
	for _, leg := range legs {
		label := formatMatrixLabel(leg)
		if _, dup := seenLabels[label]; dup {
			return nil, ReasonDynamicMatrixUnsupported
		}
		seenLabels[label] = struct{}{}
		out = append(out, expandedMatrixLeg{
			Values: leg,
			Label:  label,
		})
	}
	return out, ""
}

func deepCloneValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		cp := make(map[string]any, len(x))
		for k, val := range x {
			cp[k] = deepCloneValue(val)
		}
		return cp
	case []any:
		cp := make([]any, len(x))
		for i, elem := range x {
			cp[i] = deepCloneValue(elem)
		}
		return cp
	default:
		return v
	}
}

func parseMatrixObjectList(raw any) ([]map[string]any, bool) {
	seq, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	out := make([]map[string]any, 0, len(seq))
	for _, item := range seq {
		obj, ok := item.(map[string]any)
		if !ok || len(obj) == 0 {
			return nil, false
		}
		out = append(out, obj)
	}
	return out, true
}

func matchesAnyExclude(leg map[string]any, excludes []map[string]any) bool {
	for _, ex := range excludes {
		allMatch := true
		for k, ev := range ex {
			lv, exists := leg[k]
			if !exists || !jsonValuesEqual(lv, ev) {
				allMatch = false
				break
			}
		}
		if allMatch {
			return true
		}
	}
	return false
}

func legMatchesAllKeys(leg map[string]any, inc map[string]any, keys []string) bool {
	for _, k := range keys {
		lv, exists := leg[k]
		if !exists || !jsonValuesEqual(lv, inc[k]) {
			return false
		}
	}
	return true
}

func formatMatrixLabel(leg map[string]any) string {
	keys := make([]string, 0, len(leg))
	for k := range leg {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+formatMatrixValue(leg[k]))
	}
	return strings.Join(parts, ", ")
}

func formatMatrixValue(v any) string {
	if s, ok := scalarToString(v); ok {
		return s
	}
	b, err := MarshalJCS(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func containsExpressionRecursive(v any) bool {
	switch x := v.(type) {
	case string:
		return strings.Contains(x, "${{")
	case []any:
		for _, elem := range x {
			if containsExpressionRecursive(elem) {
				return true
			}
		}
	case map[string]any:
		for k, val := range x {
			if strings.Contains(k, "${{") || containsExpressionRecursive(val) {
				return true
			}
		}
	}
	return false
}

// substituteMatrixExpressions replaces pure ${{ matrix.<key>[.<subkey>...] }}
// expressions with their string values from leg. Returns ok=false if a matrix
// lookup resolves to a non-scalar container value. Other ${{ ... }} expressions
// are preserved untouched for subsequent secret/runtime validation.
func substituteMatrixExpressions(s string, leg map[string]any, hasMatrix bool) (string, bool) {
	if !hasMatrix || !strings.Contains(s, "${{") {
		return s, true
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
			b.WriteString(s[i:])
			break
		}

		b.WriteString(s[i:start])
		expr := strings.TrimSpace(s[start+3 : end])
		if matrixExprPattern.MatchString(expr) {
			parts := strings.Split(expr, ".")[1:]
			val, found := resolveMatrixPath(leg, parts)
			if !found {
				// Absent optional include-only key evaluates to empty string in GitHub Actions.
			} else if str, ok := scalarToString(val); ok {
				b.WriteString(str)
			} else {
				return s, false
			}
		} else {
			// Preserve non-matrix expression verbatim for secret/runtime checking.
			b.WriteString(s[start : end+2])
		}
		i = end + 2
	}
	return b.String(), true
}

func resolveMatrixPath(leg map[string]any, parts []string) (any, bool) {
	var cur any = leg
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[p]
		if !exists {
			return nil, false
		}
		cur = next
	}
	return cur, true
}
