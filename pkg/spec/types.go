// Package spec parses base-branch GitHub Actions workflow files and optional
// repository policy files into deterministic canonical CI job specifications,
// RFC 8785 (JCS) SHA-256 hashes, secret-tier classifications, and readiness
// diagnostics.
package spec

import "errors"

// Canonical specification format, limits, and defaults.
const (
	SchemaVersionV1          = "1"
	MaxWorkflowFiles         = 64
	MaxFileBytes             = 524288 // 512 KiB per YAML file
	MaxMatrixLegsPerJob      = 256
	MaxReusableWorkflowDepth = 4
	MaxYAMLDepth             = 64
	MaxExpandedYAMLNodes     = 10000
	DefaultRegistry          = "ghcr.io"
	DefaultShell             = "default"
	DefaultWorkingDirectory  = "."
	PolicyFilePath           = ".semel/policy.yml"
	TrustRootsFilePath       = ".semel/trust-roots.yml"
)

// SecretTier classifies whether a job can run locally without secrets, with
// proxy-brokered secrets, or must remain on hosted GitHub Actions.
type SecretTier string

const (
	SecretTier1A         SecretTier = "Tier-1A"
	SecretTier1B         SecretTier = "Tier-1B"
	SecretTierHostedOnly SecretTier = "Hosted-Only"
)

// FallbackMode controls how PR gates execute hosted fallback runs.
type FallbackMode string

const (
	FallbackModeNative   FallbackMode = "native"
	FallbackModeDispatch FallbackMode = "dispatch"
)

// PolicyMode controls whether eligible Tier-1A jobs are auto-discovered or
// require explicit listing in .semel/policy.yml.
type PolicyMode string

const (
	PolicyModeAuto     PolicyMode = "auto"
	PolicyModeExplicit PolicyMode = "explicit"
)

// Hosted-Only diagnostic reason codes and PR gate rollup category.
const (
	ReasonUnsupportedStepFallback         = "UNSUPPORTED_STEP_FALLBACK"
	ReasonContainerMissing                = "CONTAINER_MISSING"
	ReasonContainerUnpinned               = "CONTAINER_UNPINNED"
	ReasonContainerDockerSock             = "CONTAINER_DOCKER_SOCK"
	ReasonContainerHostVolume             = "CONTAINER_HOST_VOLUME"
	ReasonContainerPortsUnsupported       = "CONTAINER_PORTS_UNSUPPORTED"
	ReasonContainerCredentialsUnsupported = "CONTAINER_CREDENTIALS_UNSUPPORTED"
	ReasonUnsupportedUsesAction           = "UNSUPPORTED_USES_ACTION"
	ReasonActionsCacheUnsupported         = "ACTIONS_CACHE_UNSUPPORTED"
	ReasonReusableWorkflowUnsupported     = "REUSABLE_WORKFLOW_UNSUPPORTED"
	ReasonServicesUnsupported             = "SERVICES_UNSUPPORTED"
	ReasonDynamicMatrixUnsupported        = "DYNAMIC_MATRIX_UNSUPPORTED"
	ReasonMatrixLimitExceeded             = "MATRIX_LIMIT_EXCEEDED"
	ReasonDynamicExpressionUnsupported    = "DYNAMIC_EXPRESSION_UNSUPPORTED"
	ReasonNonDefaultCheckout              = "NON_DEFAULT_CHECKOUT"
	ReasonUnconfiguredSecret              = "UNCONFIGURED_SECRET"
	ReasonPolicyOptOut                    = "POLICY_OPT_OUT"
	ReasonPolicyExplicitUnlisted          = "POLICY_EXPLICIT_UNLISTED"
	ReasonDispatchContractMissing         = "DISPATCH_CONTRACT_MISSING"
	ReasonYAMLSyntaxError                 = "YAML_SYNTAX_ERROR"
	ReasonPolicySchemaError               = "POLICY_SCHEMA_ERROR"
)

// Required workflow_dispatch input names when fallback_mode is dispatch.
var RequiredDispatchInputs = []string{
	"pr_head_sha",
	"job_id",
	"matrix_leg",
	"ci_spec_hash",
	"run_nonce",
}

// Sentinel errors returned alongside fail-closed ParseReports so PR gates fail
// closed while CLI commands map exact exit-2 error codes via errors.Is.
var (
	ErrYAMLSyntax      = errors.New("yaml syntax or structural safety error")
	ErrPolicySchema    = errors.New("repository policy schema validation failed")
	ErrInputLimit      = errors.New("repository specification input limit exceeded")
	ErrInvalidImageRef = errors.New("invalid or unpinned container image reference")
)

// ParseOptions configures repository workflow and policy parsing.
type ParseOptions struct {
	PolicyBytes []byte // optional .semel/policy.yml bytes from base branch
}

// WorkflowTriggers captures parsed on: pull_request and workflow_dispatch filters.
type WorkflowTriggers struct {
	PullRequest      *PullRequestTrigger `json:"pull_request,omitempty"`
	WorkflowDispatch *DispatchTrigger    `json:"workflow_dispatch,omitempty"`
}

// PullRequestTrigger describes a workflow's pull_request trigger filters.
type PullRequestTrigger struct {
	Enabled        bool     `json:"enabled"`
	Branches       []string `json:"branches,omitempty"`
	BranchesIgnore []string `json:"branches_ignore,omitempty"`
	Paths          []string `json:"paths,omitempty"`
	PathsIgnore    []string `json:"paths_ignore,omitempty"`
	Types          []string `json:"types,omitempty"`
}

// DispatchTrigger describes a workflow's workflow_dispatch inputs and whether
// all five Semel dispatch inputs are declared.
type DispatchTrigger struct {
	Enabled        bool     `json:"enabled"`
	Inputs         []string `json:"inputs,omitempty"`
	HasSemelInputs bool     `json:"has_semel_inputs"`
}

// EgressPolicy declares sorted allowed network destinations and brokered secret
// bindings for a Tier-1B job.
type EgressPolicy struct {
	AllowedDestinations []string        `json:"allowed_destinations"`
	Secrets             []SecretBinding `json:"secrets"`
	Testcontainers      bool            `json:"testcontainers"`
}

// SecretBinding maps a declared secret placeholder to its external credential
// provider, allowed destination, and injection protocol.
type SecretBinding struct {
	EnvKey            string `json:"env_key"`
	Provider          string `json:"provider"`
	TargetDestination string `json:"target_destination"`
	Protocol          string `json:"protocol"`
}

// ParseReport is the deterministic output of ParseRepository across all
// base-branch workflows and optional policy rules.
type ParseReport struct {
	SchemaVersion                string          `json:"schema_version"`
	PolicyMode                   PolicyMode      `json:"policy_mode"`
	FallbackMode                 FallbackMode    `json:"fallback_mode"`
	Registry                     string          `json:"registry"`
	DispatchWorkflow             string          `json:"dispatch_workflow,omitempty"`
	ZeroServerAllowTrustFileOnly bool            `json:"zero_server_allow_trust_file_only_revocation"`
	Jobs                         []ParsedJob     `json:"jobs"`
	Summary                      CoverageSummary `json:"summary"`
}

// ParsedJob captures the classification, Check Run name, and canonical spec
// hash for one workflow job (or one expanded static matrix leg).
type ParsedJob struct {
	WorkflowPath  string           `json:"workflow_path"`
	JobID         string           `json:"job_id"`
	Triggers      WorkflowTriggers `json:"triggers"`
	JobCondition  string           `json:"job_condition,omitempty"`
	MatrixLeg     map[string]any   `json:"matrix_leg,omitempty"`
	MatrixLabel   string           `json:"matrix_label,omitempty"`
	CheckRunName  string           `json:"check_run_name,omitempty"`
	SecretTier    SecretTier       `json:"secret_tier"`
	CISpecHash    string           `json:"ci_spec_hash,omitempty"`
	ImageDigest   string           `json:"image_digest,omitempty"`
	EgressPolicy  *EgressPolicy    `json:"egress_policy,omitempty"`
	Reasons       []string         `json:"reasons,omitempty"`
	CanonicalJSON []byte           `json:"-"`
}

// PRRefContext supplies pull-request branch reference metadata for evaluating
// safe job-level branch-ref conditions (github.head_ref, github.base_ref,
// github.ref_name) at PR gate time.
type PRRefContext struct {
	HeadRef string
	BaseRef string
	RefName string
}

// CoverageSummary summarizes eligible versus Hosted-Only jobs and reason counts.
type CoverageSummary struct {
	TotalJobs      int            `json:"total_jobs"`
	EligibleTier1A int            `json:"eligible_tier_1a"`
	EligibleTier1B int            `json:"eligible_tier_1b"`
	HostedOnly     int            `json:"hosted_only"`
	ReasonCounts   map[string]int `json:"reason_counts"`
}

// TrustRootsStatus reports the readiness state of base-branch .semel/trust-roots.yml.
type TrustRootsStatus string

const (
	TrustRootsStatusReady   TrustRootsStatus = "ready"
	TrustRootsStatusEmpty   TrustRootsStatus = "empty"
	TrustRootsStatusMissing TrustRootsStatus = "missing"
	TrustRootsStatusInvalid TrustRootsStatus = "invalid"
)

// TrustRootsReadiness summarizes schema and duplicate-entry checks for the
// optional base-branch hardware device trust file.
type TrustRootsReadiness struct {
	Status         TrustRootsStatus `json:"status"`
	Path           string           `json:"path"`
	Organization   string           `json:"organization,omitempty"`
	TotalDevices   int              `json:"total_devices"`
	ActiveDevices  int              `json:"active_devices"`
	RevokedDevices int              `json:"revoked_devices"`
	Error          string           `json:"error,omitempty"`
}
