use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionDecision {
    Allow = 0,
    Confirm = 1,
    Deny = 2,
}

impl From<PolicyDecisionKind> for ExecutionDecision {
    fn from(value: PolicyDecisionKind) -> Self {
        match value {
            PolicyDecisionKind::Allow => Self::Allow,
            PolicyDecisionKind::Confirm => Self::Confirm,
            PolicyDecisionKind::Deny => Self::Deny,
        }
    }
}

impl From<ExecutionDecision> for PolicyDecisionKind {
    fn from(value: ExecutionDecision) -> Self {
        match value {
            ExecutionDecision::Allow => Self::Allow,
            ExecutionDecision::Confirm => Self::Confirm,
            ExecutionDecision::Deny => Self::Deny,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementLevel {
    HostMandatory,
    #[default]
    Mandatory,
    Advisory,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionResult {
    pub request_id: ExecutionRequestId,
    pub decision: ExecutionDecision,
    pub executed: bool,
    pub outcome_code: String,
    pub coverage_at_eval: ExecutionCoverage,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionContext {
    pub host_app_id: HostApplicationId,
    #[serde(default)]
    pub host_capabilities: Vec<String>,
    pub origin: ExecutionOrigin,
    #[serde(default)]
    pub scopes: Vec<ScopeRef>,
    #[serde(default)]
    pub active_scope: Option<ScopeRef>,
    pub scope_target_digest: ScopeTargetDigest,
    pub policy_epoch: u64,
    #[serde(default)]
    pub snapshot: Option<HostContextSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionRequest {
    pub request_id: ExecutionRequestId,
    pub hook: ExecutionHookKind,
    pub action: ExecutionAction,
    pub session_id: ExecutionSessionId,
    pub actor: ExecutionActor,
    pub identity: ExecutionIdentity,
    pub context: ExecutionContext,
    #[serde(default)]
    pub targets: Vec<ExecutionTarget>,
    #[serde(default)]
    pub resources: Vec<ExecutionResource>,
    #[serde(default)]
    pub required_capability: Option<ExecutionCapability>,
    pub payload_hash: String,
    pub payload_bytes: usize,
    #[serde(default)]
    pub preview: Option<String>,
    pub coverage_domain: CoverageDomain,
    pub observed_coverage: ExecutionCoverage,
    pub policy_hash: String,
    pub any_protected: bool,
    #[serde(default)]
    pub shell_capable_preexec: bool,
    #[serde(default)]
    pub is_protection_downgrade: bool,
    #[serde(default)]
    pub legacy_policy_request: Option<PolicyEvaluationRequest>,
}

impl ExecutionRequest {
    pub fn hash_payload(bytes: &[u8]) -> String {
        sha256_hex(bytes)
    }

    pub fn has_host_capability(&self, cap: &str) -> bool {
        self.context.host_capabilities.iter().any(|c| c == cap)
    }

    pub fn has_scope_kind(&self, kind: &ScopeKind) -> bool {
        self.context.scopes.iter().any(|s| &s.kind == kind)
            || self
                .context
                .active_scope
                .as_ref()
                .is_some_and(|s| &s.kind == kind)
    }
}

/// Request parameters for `execution/evaluate` (RPC v1.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionEvaluateParams {
    pub request: ExecutionRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// Verdict returned by a v1.1 policy plugin or host `execution/evaluate` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionVerdictResult {
    pub decision: ExecutionDecision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_at_eval: Option<ExecutionCoverage>,
}

impl ExecutionVerdictResult {
    pub fn allow() -> Self {
        Self {
            decision: ExecutionDecision::Allow,
            reason: None,
            code: None,
            coverage_at_eval: None,
        }
    }

    pub fn confirm(reason: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            decision: ExecutionDecision::Confirm,
            reason: Some(reason.into()),
            code: Some(code.into()),
            coverage_at_eval: None,
        }
    }

    pub fn deny(reason: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            decision: ExecutionDecision::Deny,
            reason: Some(reason.into()),
            code: Some(code.into()),
            coverage_at_eval: None,
        }
    }

    pub fn with_coverage(mut self, coverage: ExecutionCoverage) -> Self {
        self.coverage_at_eval = Some(coverage);
        self
    }
}

/// Request parameters for `agent/register` (RPC v1.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRegisterParams {
    pub adapter_id: String,
    pub agent_name: String,
    pub agent_version: String,
    #[serde(default)]
    pub supported_hooks: Vec<ExecutionHookKind>,
    pub reported_coverage: ExecutionCoverage,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub os_pid: Option<u32>,
    #[serde(default)]
    pub executable_path: Option<String>,
}

/// Response returned by `agent/register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRegisterResult {
    pub registered: bool,
    pub adapter_id: String,
    pub host_app_id: String,
    pub coverage: ExecutionCoverage,
}

/// Session lifecycle action for `agent/session`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentSessionAction {
    Start,
    Update,
    Close,
}

/// Request parameters for `agent/session` (RPC v1.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSessionParams {
    pub session_id: ExecutionSessionId,
    pub adapter_id: String,
    pub action: AgentSessionAction,
    pub primary_scope: ScopeRef,
    #[serde(default)]
    pub scopes: Vec<ScopeRef>,
    pub identity: ExecutionIdentity,
    #[serde(default)]
    pub coverage: SessionCoverageSnapshot,
}

/// Response returned by `agent/session`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSessionResult {
    pub ok: bool,
    pub session_id: ExecutionSessionId,
    pub aggregate_coverage: ExecutionCoverage,
}

/// Request parameters for `agent/observe` (RPC v1.1 post-hoc telemetry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentObserveParams {
    pub session_id: ExecutionSessionId,
    pub adapter_id: String,
    pub hook: ExecutionHookKind,
    pub action: ExecutionAction,
    pub summary: String,
    pub outcome_code: String,
    pub duration_ms: u64,
    pub coverage: ExecutionCoverage,
}

/// Response returned by `agent/observe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentObserveResult {
    pub recorded: bool,
}

/// Request parameters for `agent/authorize` (RPC v1.1 pre-execution authorization).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAuthorizeParams {
    pub request: ExecutionRequest,
    #[serde(default)]
    pub require_human_confirm: bool,
}

/// Response returned by `agent/authorize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAuthorizeResult {
    pub decision: ExecutionDecision,
    pub authorized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_id: Option<AuthorizationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub coverage: ExecutionCoverage,
}

/// Request parameters for `agent/tool_call` (RPC v1.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentToolCallParams {
    pub session_id: ExecutionSessionId,
    pub adapter_id: String,
    pub tool_name: String,
    pub arguments_preview: String,
    pub payload_hash: String,
    pub payload_bytes: usize,
    #[serde(default)]
    pub targets: Vec<ExecutionTarget>,
    #[serde(default)]
    pub resources: Vec<ExecutionResource>,
    pub coverage: ExecutionCoverage,
}

/// Response returned by `agent/tool_call`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentToolCallResult {
    pub decision: ExecutionDecision,
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub coverage: ExecutionCoverage,
}

/// Request parameters for `execution/coverage` (query or report coverage state).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionCoverageParams {
    #[serde(default)]
    pub session_id: Option<ExecutionSessionId>,
    #[serde(default)]
    pub adapter_id: Option<String>,
    #[serde(default)]
    pub domain: Option<CoverageDomain>,
    #[serde(default)]
    pub coverage: Option<ExecutionCoverage>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Response returned by `execution/coverage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionCoverageResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<ExecutionSessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SessionCoverageSnapshot>,
    pub aggregate_coverage: ExecutionCoverage,
}
