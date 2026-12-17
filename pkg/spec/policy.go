package spec

import (
	"bytes"
	"cmp"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
)

//go:embed schemas/policy.v1.schema.json
var policyV1SchemaBytes []byte

var (
	policySchemaOnce sync.Once
	policySchema     *jsonschema.Schema
	policySchemaErr  error
)

func getPolicySchema() (*jsonschema.Schema, error) {
	policySchemaOnce.Do(func() {
		policySchema, policySchemaErr = compileEmbeddedSchema(
			"https://semel.dev/schemas/policy/v1.schema.json",
			policyV1SchemaBytes,
		)
	})
	return policySchema, policySchemaErr
}

func compileEmbeddedSchema(url string, raw []byte) (*jsonschema.Schema, error) {
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("unmarshal embedded schema %s: %w", url, err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource(url, doc); err != nil {
		return nil, fmt.Errorf("add schema resource %s: %w", url, err)
	}
	compiled, err := c.Compile(url)
	if err != nil {
		return nil, fmt.Errorf("compile schema %s: %w", url, err)
	}
	return compiled, nil
}

// decodeBoundedYAML decodes a single YAML 1.2 document into an AST and converts
// it to a JSON-compatible Go value while enforcing byte size, nesting depth,
// alias-cycle, expanded-node-count, and duplicate-key guards.
func decodeBoundedYAML(raw []byte) (any, *yaml.Node, error) {
	if len(raw) > MaxFileBytes {
		return nil, nil, fmt.Errorf("%w: YAML file size %d bytes exceeds limit %d", ErrInputLimit, len(raw), MaxFileBytes)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("%w: %v", ErrYAMLSyntax, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != nil {
		if !errors.Is(err, io.EOF) {
			return nil, nil, fmt.Errorf("%w: trailing document syntax error: %v", ErrYAMLSyntax, err)
		}
	} else {
		return nil, nil, fmt.Errorf("%w: multi-document YAML is not supported", ErrYAMLSyntax)
	}

	if doc.Kind == 0 || (doc.Kind == yaml.DocumentNode && len(doc.Content) == 0) {
		return nil, nil, nil
	}
	root := &doc
	if root.Kind == yaml.DocumentNode {
		root = root.Content[0]
	}

	expanded := 0
	activeAliases := make(map[*yaml.Node]bool)
	val, err := nodeToJSONValue(root, 0, &expanded, activeAliases)
	if err != nil {
		return nil, nil, err
	}
	return val, root, nil
}

func nodeToJSONValue(n *yaml.Node, depth int, expanded *int, activeAliases map[*yaml.Node]bool) (any, error) {
	if n == nil {
		return nil, nil
	}
	if depth > MaxYAMLDepth {
		return nil, fmt.Errorf("%w: YAML nesting depth exceeds maximum %d", ErrYAMLSyntax, MaxYAMLDepth)
	}
	*expanded++
	if *expanded > MaxExpandedYAMLNodes {
		return nil, fmt.Errorf("%w: expanded YAML node count exceeds maximum %d", ErrYAMLSyntax, MaxExpandedYAMLNodes)
	}

	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return nil, nil
		}
		return nodeToJSONValue(n.Content[0], depth, expanded, activeAliases)

	case yaml.AliasNode:
		if n.Alias == nil {
			return nil, fmt.Errorf("%w: unresolved YAML alias %q", ErrYAMLSyntax, n.Value)
		}
		if activeAliases[n.Alias] {
			return nil, fmt.Errorf("%w: YAML alias cycle detected", ErrYAMLSyntax)
		}
		activeAliases[n.Alias] = true
		defer delete(activeAliases, n.Alias)
		return nodeToJSONValue(n.Alias, depth+1, expanded, activeAliases)

	case yaml.MappingNode:
		if len(n.Content)%2 != 0 {
			return nil, fmt.Errorf("%w: malformed YAML mapping node", ErrYAMLSyntax)
		}
		out := make(map[string]any, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			kn := n.Content[i]
			vn := n.Content[i+1]
			keyStr, err := mappingKeyString(kn, depth+1, expanded, activeAliases)
			if err != nil {
				return nil, err
			}
			if _, dup := out[keyStr]; dup {
				return nil, fmt.Errorf("%w: duplicate mapping key %q at line %d", ErrYAMLSyntax, keyStr, kn.Line)
			}
			val, err := nodeToJSONValue(vn, depth+1, expanded, activeAliases)
			if err != nil {
				return nil, err
			}
			out[keyStr] = val
		}
		return out, nil

	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, elem := range n.Content {
			val, err := nodeToJSONValue(elem, depth+1, expanded, activeAliases)
			if err != nil {
				return nil, err
			}
			out = append(out, val)
		}
		return out, nil

	case yaml.ScalarNode:
		return scalarNodeToValue(n)

	default:
		return nil, fmt.Errorf("%w: unsupported YAML node kind %d", ErrYAMLSyntax, n.Kind)
	}
}

func mappingKeyString(kn *yaml.Node, depth int, expanded *int, activeAliases map[*yaml.Node]bool) (string, error) {
	if kn == nil {
		return "", fmt.Errorf("%w: nil YAML mapping key", ErrYAMLSyntax)
	}
	if depth > MaxYAMLDepth {
		return "", fmt.Errorf("%w: YAML nesting depth exceeds maximum %d", ErrYAMLSyntax, MaxYAMLDepth)
	}
	*expanded++
	if *expanded > MaxExpandedYAMLNodes {
		return "", fmt.Errorf("%w: expanded YAML node count exceeds maximum %d", ErrYAMLSyntax, MaxExpandedYAMLNodes)
	}
	if kn.Kind == yaml.AliasNode {
		if kn.Alias == nil {
			return "", fmt.Errorf("%w: unresolved YAML alias key", ErrYAMLSyntax)
		}
		if activeAliases[kn.Alias] {
			return "", fmt.Errorf("%w: YAML alias cycle detected in mapping key", ErrYAMLSyntax)
		}
		activeAliases[kn.Alias] = true
		defer delete(activeAliases, kn.Alias)
		return mappingKeyString(kn.Alias, depth+1, expanded, activeAliases)
	}
	if kn.Kind != yaml.ScalarNode {
		return "", fmt.Errorf("%w: non-scalar YAML mapping key at line %d", ErrYAMLSyntax, kn.Line)
	}
	if kn.Tag == "!!null" {
		return "", fmt.Errorf("%w: null YAML mapping key at line %d", ErrYAMLSyntax, kn.Line)
	}
	if kn.Tag == "!!merge" {
		return "", fmt.Errorf("%w: YAML merge key (<<) is not supported at line %d", ErrYAMLSyntax, kn.Line)
	}
	return kn.Value, nil
}

func scalarNodeToValue(n *yaml.Node) (any, error) {
	// Reject explicit non-string tags even on quoted scalars before returning.
	if n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		if n.Tag != "" && n.Tag != "!!str" {
			return nil, fmt.Errorf("%w: unsupported YAML scalar tag %q at line %d", ErrYAMLSyntax, n.Tag, n.Line)
		}
		return n.Value, nil
	}
	switch n.Tag {
	case "!!null":
		return nil, nil
	case "!!bool":
		switch strings.ToLower(n.Value) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		default:
			return nil, fmt.Errorf("%w: invalid boolean scalar %q at line %d", ErrYAMLSyntax, n.Value, n.Line)
		}
	case "!!int":
		var i64 int64
		if err := n.Decode(&i64); err == nil {
			return i64, nil
		}
		var u64 uint64
		if err := n.Decode(&u64); err == nil {
			return u64, nil
		}
		return nil, fmt.Errorf("%w: invalid integer scalar %q at line %d", ErrYAMLSyntax, n.Value, n.Line)
	case "!!float":
		var f float64
		if err := n.Decode(&f); err != nil {
			return nil, fmt.Errorf("%w: invalid float scalar %q at line %d", ErrYAMLSyntax, n.Value, n.Line)
		}
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("%w: non-finite float scalar %q at line %d", ErrYAMLSyntax, n.Value, n.Line)
		}
		return f, nil
	case "!!timestamp":
		// Preserve ISO-8601 / RFC 3339 timestamps as strings for JSON Schema date-time validation.
		return n.Value, nil
	case "!!str", "":
		return n.Value, nil
	default:
		// Reject unknown explicit YAML tags (e.g. !!binary, custom tags) fail-closed.
		return nil, fmt.Errorf("%w: unsupported YAML scalar tag %q at line %d", ErrYAMLSyntax, n.Tag, n.Line)
	}
}

type parsedPolicy struct {
	SchemaVersion                int
	Mode                         PolicyMode
	FallbackMode                 FallbackMode
	DispatchWorkflow             string
	Registry                     string
	ZeroServerAllowTrustFileOnly bool
	Jobs                         map[string]jobPolicy
}

type jobPolicy struct {
	OptOut       bool
	Tier         SecretTier
	EgressPolicy *EgressPolicy
}

func defaultParsedPolicy() *parsedPolicy {
	return &parsedPolicy{
		SchemaVersion: 1,
		Mode:          PolicyModeAuto,
		FallbackMode:  FallbackModeNative,
		Registry:      DefaultRegistry,
		Jobs:          map[string]jobPolicy{},
	}
}

func parsePolicyBytes(raw []byte) (*parsedPolicy, error) {
	// Nil PolicyBytes means no .semel/policy.yml exists; non-nil empty []byte{}
	// means a 0-byte policy file exists and must fail closed on schema_version.
	if raw == nil {
		return defaultParsedPolicy(), nil
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty policy file missing required schema_version", ErrPolicySchema)
	}

	val, _, err := decodeBoundedYAML(raw)
	if err != nil {
		if errors.Is(err, ErrInputLimit) {
			return nil, fmt.Errorf("%w: policy file: %v", ErrInputLimit, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrPolicySchema, err)
	}
	if val == nil {
		return nil, fmt.Errorf("%w: empty policy file missing required schema_version", ErrPolicySchema)
	}

	schema, err := getPolicySchema()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicySchema, err)
	}
	if err := schema.Validate(val); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicySchema, err)
	}

	obj, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: policy root must be a YAML mapping", ErrPolicySchema)
	}

	pol := defaultParsedPolicy()
	if v, ok := obj["mode"].(string); ok && v != "" {
		pol.Mode = PolicyMode(v)
	}
	if v, ok := obj["fallback_mode"].(string); ok && v != "" {
		pol.FallbackMode = FallbackMode(v)
	}
	if v, ok := obj["dispatch_workflow"].(string); ok && v != "" {
		norm, err := normalizeWorkflowPath(v)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid dispatch_workflow %q: %v", ErrPolicySchema, v, err)
		}
		pol.DispatchWorkflow = norm
	}
	if v, ok := obj["registry"].(string); ok && v != "" {
		if !validateRegistryHostPort(v) {
			return nil, fmt.Errorf("%w: invalid registry host/port %q", ErrPolicySchema, v)
		}
		pol.Registry = v
	}
	if v, ok := obj["zero_server_allow_trust_file_only_revocation"].(bool); ok {
		pol.ZeroServerAllowTrustFileOnly = v
	}

	if jobsRaw, ok := obj["jobs"].(map[string]any); ok {
		for selector, rawJP := range jobsRaw {
			normSelector, err := normalizeJobSelector(selector)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid job selector %q: %v", ErrPolicySchema, selector, err)
			}
			jpMap, ok := rawJP.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%w: job policy %q must be a mapping", ErrPolicySchema, selector)
			}
			jp := jobPolicy{
				Tier: SecretTier1A,
			}
			if b, ok := jpMap["opt_out"].(bool); ok {
				jp.OptOut = b
			}
			if t, ok := jpMap["tier"].(string); ok && t != "" {
				jp.Tier = SecretTier(t)
			}
			if epRaw, exists := jpMap["egress_policy"]; exists && epRaw != nil {
				if jp.Tier != SecretTier1B {
					return nil, fmt.Errorf("%w: job %q declares egress_policy without tier: Tier-1B", ErrPolicySchema, selector)
				}
				epMap, ok := epRaw.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("%w: job %q egress_policy must be a mapping", ErrPolicySchema, selector)
				}
				ep := normalizeEgressPolicy(epMap)
				jp.EgressPolicy = ep
			}
			if jp.Tier == SecretTier1B && jp.EgressPolicy == nil {
				return nil, fmt.Errorf("%w: job %q with tier Tier-1B requires egress_policy", ErrPolicySchema, selector)
			}
			if _, dup := pol.Jobs[normSelector]; dup {
				return nil, fmt.Errorf("%w: duplicate normalized job selector %q", ErrPolicySchema, normSelector)
			}
			pol.Jobs[normSelector] = jp
		}
	}

	return pol, nil
}

func normalizeEgressPolicy(m map[string]any) *EgressPolicy {
	ep := &EgressPolicy{
		AllowedDestinations: []string{},
		Secrets:             []SecretBinding{},
	}
	if rawDests, ok := m["allowed_destinations"].([]any); ok {
		for _, d := range rawDests {
			if s, ok := d.(string); ok {
				ep.AllowedDestinations = append(ep.AllowedDestinations, s)
			}
		}
	}
	slices.Sort(ep.AllowedDestinations)

	if rawSecrets, ok := m["secrets"].([]any); ok {
		for _, item := range rawSecrets {
			sm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			sb := SecretBinding{}
			if v, ok := sm["env_key"].(string); ok {
				sb.EnvKey = v
			}
			if v, ok := sm["provider"].(string); ok {
				sb.Provider = v
			}
			if v, ok := sm["target_destination"].(string); ok {
				sb.TargetDestination = v
			}
			if v, ok := sm["protocol"].(string); ok {
				sb.Protocol = v
			}
			ep.Secrets = append(ep.Secrets, sb)
		}
	}
	slices.SortFunc(ep.Secrets, func(a, b SecretBinding) int {
		if c := cmp.Compare(a.EnvKey, b.EnvKey); c != 0 {
			return c
		}
		if c := cmp.Compare(a.TargetDestination, b.TargetDestination); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Protocol, b.Protocol); c != 0 {
			return c
		}
		return cmp.Compare(a.Provider, b.Provider)
	})

	if tc, ok := m["testcontainers"].(bool); ok {
		ep.Testcontainers = tc
	}
	return ep
}

func cloneEgressPolicy(ep *EgressPolicy) *EgressPolicy {
	if ep == nil {
		return nil
	}
	cp := &EgressPolicy{
		AllowedDestinations: make([]string, len(ep.AllowedDestinations)),
		Secrets:             make([]SecretBinding, len(ep.Secrets)),
		Testcontainers:      ep.Testcontainers,
	}
	copy(cp.AllowedDestinations, ep.AllowedDestinations)
	copy(cp.Secrets, ep.Secrets)
	return cp
}

func normalizeJobSelector(sel string) (string, error) {
	if strings.TrimSpace(sel) == "" {
		return "", errors.New("selector cannot be empty")
	}
	if strings.Contains(sel, "::") {
		parts := strings.Split(sel, "::")
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return "", errors.New("qualified selector must be <workflow_path>::<job_id>")
		}
		normWF, err := normalizeWorkflowPath(parts[0])
		if err != nil {
			return "", err
		}
		return normWF + "::" + parts[1], nil
	}
	return sel, nil
}

func normalizeWorkflowPath(p string) (string, error) {
	cleaned := strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	cleaned = strings.TrimPrefix(cleaned, "./")
	cleaned = path.Clean(cleaned)
	if cleaned == "" || cleaned == "." || strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") {
		return "", fmt.Errorf("workflow path %q must be a clean relative POSIX path", p)
	}
	if !strings.HasPrefix(cleaned, ".github/workflows/") {
		return "", fmt.Errorf("workflow path %q must be under .github/workflows/", p)
	}
	ext := strings.ToLower(path.Ext(cleaned))
	if ext != ".yml" && ext != ".yaml" {
		return "", fmt.Errorf("workflow path %q must end with .yml or .yaml", p)
	}
	if strings.Contains(strings.TrimPrefix(cleaned, ".github/workflows/"), "/") {
		return "", fmt.Errorf("workflow path %q must be a direct child of .github/workflows/", p)
	}
	return cleaned, nil
}

func (p *parsedPolicy) checkAmbiguousSelectors(wfCountByJobID map[string]int) error {
	if p == nil || len(p.Jobs) == 0 {
		return nil
	}
	selectors := make([]string, 0, len(p.Jobs))
	for sel := range p.Jobs {
		selectors = append(selectors, sel)
	}
	slices.Sort(selectors)
	for _, sel := range selectors {
		if strings.Contains(sel, "::") {
			continue
		}
		if wfCountByJobID[sel] > 1 {
			return fmt.Errorf("%w: bare job selector %q is ambiguous across multiple workflows; qualify with <workflow_path>::%s", ErrPolicySchema, sel, sel)
		}
	}
	return nil
}

func (p *parsedPolicy) lookupJob(wfPath, jobID string) (jobPolicy, bool) {
	if p == nil || len(p.Jobs) == 0 {
		return jobPolicy{}, false
	}
	if jp, ok := p.Jobs[wfPath+"::"+jobID]; ok {
		return jp, true
	}
	if jp, ok := p.Jobs[jobID]; ok {
		return jp, true
	}
	return jobPolicy{}, false
}

// scalarToString converts a JSON-compatible scalar value to its canonical string
// form for workflow env maps and matrix label interpolation.
func scalarToString(v any) (string, bool) {
	switch x := v.(type) {
	case nil:
		return "", true
	case string:
		return x, true
	case bool:
		return strconv.FormatBool(x), true
	case int:
		return strconv.Itoa(x), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case uint64:
		return strconv.FormatUint(x, 10), true
	case float64:
		var buf bytes.Buffer
		if err := writeJCSFloat(&buf, x); err != nil {
			return "", false
		}
		return buf.String(), true
	default:
		return "", false
	}
}
