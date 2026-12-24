use super::*;

/// Deterministic decision ordering: `Deny > Confirm > Allow`.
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

/// Enforcement level of an `ExecutionPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementLevel {
    /// Host-enforced invariant that cannot be overridden or weakened by config or plugins.
    HostMandatory,
    /// Fail-closed enforcement on timeout, crash, or coverage deficit.
    #[default]
    Mandatory,
    /// Capped at `Confirm`; plugin/coverage failures warn without blocking.
    Advisory,
}

/// Policy rule binding a scope, enforcement tier, and minimum acceptable coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPolicy {
    pub policy_id: PolicyId,
    pub scope: ExecutionScope,
    pub enforcement: EnforcementLevel,
    #[serde(default)]
    pub minimum_coverage: Option<ExecutionCoverage>,
    pub policy_hash: String,
}

impl ExecutionPolicy {
    pub fn new(
        policy_id: impl Into<PolicyId>,
        scope: ExecutionScope,
        enforcement: EnforcementLevel,
        minimum_coverage: Option<ExecutionCoverage>,
    ) -> Self {
        let policy_id = policy_id.into();
        let policy_hash = Self::compute_hash(&policy_id, &scope, enforcement, minimum_coverage);
        Self {
            policy_id,
            scope,
            enforcement,
            minimum_coverage,
            policy_hash,
        }
    }

    pub fn compute_hash(
        policy_id: &PolicyId,
        scope: &ExecutionScope,
        enforcement: EnforcementLevel,
        minimum_coverage: Option<ExecutionCoverage>,
    ) -> String {
        let payload = format!(
            "{}|{:?}|{:?}|{:?}",
            policy_id.as_str(),
            scope,
            enforcement,
            minimum_coverage
        );
        sha256_hex(payload.as_bytes())
    }
}

/// Immutable execution outcome emitted to `AfterAction` hooks and `AuditLog`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionResult {
    pub request_id: ExecutionRequestId,
    pub decision: ExecutionDecision,
    pub executed: bool,
    pub outcome_code: String,
    pub coverage_at_eval: ExecutionCoverage,
    pub duration_ms: u64,
}

/// Host-agnostic execution context attached to an `ExecutionRequest`.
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

/// Metadata describing an active mediated session across Edda or any other host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionSession {
    pub session_id: ExecutionSessionId,
    pub host_app_id: HostApplicationId,
    pub primary_scope: ScopeRef,
    pub identity: ExecutionIdentity,
    pub coverage: SessionCoverageSnapshot,
    pub policy: ExecutionPolicy,
    pub protection: EffectiveProtection,
}

/// Structured, host-agnostic execution request evaluated by `ExecutionCoordinator`.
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

    /// Returns a Secret-Shield-redacted copy safe for external RPC or audit output.
    pub fn sanitized_for_external(&self) -> Self {
        let mut copy = self.clone();
        if let Some(preview) = &mut copy.preview {
            *preview = redact_secrets(preview).0;
        }
        for res in &mut copy.resources {
            res.uri_or_id = redact_secrets(&res.uri_or_id).0;
        }
        if let Some(legacy) = &mut copy.legacy_policy_request {
            if let Some(scan) = &mut legacy.paste_scan {
                if scan.truncated_preview || scan.truncated_scan {
                    scan.preview.clear();
                } else {
                    scan.preview = redact_secrets(&scan.preview).0;
                }
            }
            if let Some(cmd) = &mut legacy.command_preview {
                *cmd = redact_secrets(cmd).0;
            }
        }
        copy
    }
}
