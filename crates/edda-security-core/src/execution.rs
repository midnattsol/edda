//! Host-agnostic Execution Security API: 19 execution hooks, honest `ExecutionCoverage`
//! and `CoverageRegistry`, `ExecutionCoordinator` with zero-allocation atomic fast paths,
//! and single-use, non-deserializable `HumanAuthorizationToken`.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::identity::{ActorId, ExecutionActor, ExecutionIdentity};
use crate::policy::{
    PolicyDecisionKind, PolicyEnforcement, PolicyEvaluationRequest, PolicyHookKind,
    PolicyPluginVerdict, PolicyPrecedenceResolver, PolicyScopeLevel, PolicyVerdictReason,
    ScopedPolicyRule,
};
use crate::protection::{EffectiveProtection, ScopeTargetDigest, sha256_hex};
use crate::redact::redact_secrets;
use crate::scopes::{HostApplicationId, HostContextSnapshot, ScopeRef};

/// Unique identifier for an execution evaluation request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ExecutionRequestId(pub u64);

impl ExecutionRequestId {
    pub fn next() -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        Self(NEXT_ID.fetch_add(1, Ordering::Relaxed))
    }
}

impl fmt::Display for ExecutionRequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "req:{}", self.0)
    }
}

/// Stable identifier for an execution session across hosts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ExecutionSessionId(pub String);

impl ExecutionSessionId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ExecutionSessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for ExecutionSessionId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for ExecutionSessionId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// Unique identifier for a host-controlled `HumanAuthorizationToken`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AuthorizationId(pub u64);

impl AuthorizationId {
    pub fn next() -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        Self(NEXT_ID.fetch_add(1, Ordering::Relaxed))
    }
}

impl fmt::Display for AuthorizationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "auth:{}", self.0)
    }
}

/// Stable identifier for a policy rule or policy set.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PolicyId(pub String);

impl PolicyId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PolicyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for PolicyId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

/// High-level action classification evaluated by the security core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionAction {
    Paste,
    Broadcast,
    AgentWrite,
    ExternalWrite,
    CloseSession,
    ProtectionChange,
    ShellCommand,
    ProcessSpawn,
    ToolCall,
    AgentAction,
    NetworkRequest,
    FileRead,
    FileWrite,
    FileDelete,
    SecretAccess,
    PrivilegeChange,
    PolicyChange,
    AdapterActivation,
}

/// All 19 execution hooks (7 preserved + 11 new pre-hooks + 1 post-hoc `AfterAction`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionHookKind {
    BeforePaste,
    BeforeBroadcast,
    BeforeAgentWrite,
    BeforeExternalWrite,
    BeforeClose,
    BeforeProtectionChange,
    BeforeCommand,
    BeforeProcessSpawn,
    BeforeToolCall,
    BeforeAgentAction,
    BeforeNetworkRequest,
    BeforeFileRead,
    BeforeFileWrite,
    BeforeFileDelete,
    BeforeSecretAccess,
    BeforePrivilegeChange,
    BeforePolicyChange,
    BeforeAdapterActivation,
    AfterAction,
}

impl ExecutionHookKind {
    pub const ALL: [Self; 19] = [
        Self::BeforePaste,
        Self::BeforeBroadcast,
        Self::BeforeAgentWrite,
        Self::BeforeExternalWrite,
        Self::BeforeClose,
        Self::BeforeProtectionChange,
        Self::BeforeCommand,
        Self::BeforeProcessSpawn,
        Self::BeforeToolCall,
        Self::BeforeAgentAction,
        Self::BeforeNetworkRequest,
        Self::BeforeFileRead,
        Self::BeforeFileWrite,
        Self::BeforeFileDelete,
        Self::BeforeSecretAccess,
        Self::BeforePrivilegeChange,
        Self::BeforePolicyChange,
        Self::BeforeAdapterActivation,
        Self::AfterAction,
    ];

    /// Bitmask bit for lock-free `AtomicUsize` interest checks (`0..19` fits in 32-bit and 64-bit `usize`).
    pub const fn bit(self) -> usize {
        1usize << (self as usize)
    }

    pub const fn is_post_hoc(self) -> bool {
        matches!(self, Self::AfterAction)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BeforePaste => "before_paste",
            Self::BeforeBroadcast => "before_broadcast",
            Self::BeforeAgentWrite => "before_agent_write",
            Self::BeforeExternalWrite => "before_external_write",
            Self::BeforeClose => "before_close",
            Self::BeforeProtectionChange => "before_protection_change",
            Self::BeforeCommand => "before_command",
            Self::BeforeProcessSpawn => "before_process_spawn",
            Self::BeforeToolCall => "before_tool_call",
            Self::BeforeAgentAction => "before_agent_action",
            Self::BeforeNetworkRequest => "before_network_request",
            Self::BeforeFileRead => "before_file_read",
            Self::BeforeFileWrite => "before_file_write",
            Self::BeforeFileDelete => "before_file_delete",
            Self::BeforeSecretAccess => "before_secret_access",
            Self::BeforePrivilegeChange => "before_privilege_change",
            Self::BeforePolicyChange => "before_policy_change",
            Self::BeforeAdapterActivation => "before_adapter_activation",
            Self::AfterAction => "after_action",
        }
    }

    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw.trim() {
            "before_paste" => Some(Self::BeforePaste),
            "before_broadcast" => Some(Self::BeforeBroadcast),
            "before_agent_write" => Some(Self::BeforeAgentWrite),
            "before_external_write" => Some(Self::BeforeExternalWrite),
            "before_close" => Some(Self::BeforeClose),
            "before_protection_change" => Some(Self::BeforeProtectionChange),
            "before_command" => Some(Self::BeforeCommand),
            "before_process_spawn" => Some(Self::BeforeProcessSpawn),
            "before_tool_call" => Some(Self::BeforeToolCall),
            "before_agent_action" => Some(Self::BeforeAgentAction),
            "before_network_request" => Some(Self::BeforeNetworkRequest),
            "before_file_read" => Some(Self::BeforeFileRead),
            "before_file_write" => Some(Self::BeforeFileWrite),
            "before_file_delete" => Some(Self::BeforeFileDelete),
            "before_secret_access" => Some(Self::BeforeSecretAccess),
            "before_privilege_change" => Some(Self::BeforePrivilegeChange),
            "before_policy_change" => Some(Self::BeforePolicyChange),
            "before_adapter_activation" => Some(Self::BeforeAdapterActivation),
            "after_action" => Some(Self::AfterAction),
            _ => None,
        }
    }

    pub const fn to_legacy_policy_hook(self) -> Option<PolicyHookKind> {
        match self {
            Self::BeforePaste => Some(PolicyHookKind::BeforePaste),
            Self::BeforeBroadcast => Some(PolicyHookKind::BeforeBroadcast),
            Self::BeforeAgentWrite => Some(PolicyHookKind::BeforeAgentWrite),
            Self::BeforeExternalWrite => Some(PolicyHookKind::BeforeExternalWrite),
            Self::BeforeClose => Some(PolicyHookKind::BeforeClose),
            Self::BeforeProtectionChange => Some(PolicyHookKind::BeforeProtectionChange),
            Self::BeforeCommand => Some(PolicyHookKind::BeforeCommand),
            _ => None,
        }
    }
}

impl From<PolicyHookKind> for ExecutionHookKind {
    fn from(value: PolicyHookKind) -> Self {
        match value {
            PolicyHookKind::BeforePaste => Self::BeforePaste,
            PolicyHookKind::BeforeBroadcast => Self::BeforeBroadcast,
            PolicyHookKind::BeforeAgentWrite => Self::BeforeAgentWrite,
            PolicyHookKind::BeforeExternalWrite => Self::BeforeExternalWrite,
            PolicyHookKind::BeforeClose => Self::BeforeClose,
            PolicyHookKind::BeforeProtectionChange => Self::BeforeProtectionChange,
            PolicyHookKind::BeforeCommand => Self::BeforeCommand,
        }
    }
}

impl fmt::Display for ExecutionHookKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Target affected by an `ExecutionRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExecutionTarget {
    Scope {
        scope: ScopeRef,
        protection: EffectiveProtection,
    },
    Pane {
        window_id: u64,
        tab_id: u64,
        pane_id: u64,
        protection: EffectiveProtection,
    },
    FilePath {
        path: String,
        #[serde(default)]
        resolved: Option<String>,
    },
    NetworkEndpoint {
        host: String,
        port: u16,
        scheme: String,
    },
    Process {
        pid: u32,
        program: String,
    },
    SecretRef {
        ref_id: String,
        scope: ScopeRef,
    },
    Adapter {
        adapter_id: String,
    },
    Policy {
        policy_id: PolicyId,
    },
}

/// Normalized kind of resource referenced in an execution request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    File,
    Directory,
    NetworkEndpoint,
    SecretRef,
    Process,
    Scope,
    Tool,
    Policy,
    Adapter,
    Custom(String),
}

/// Sensitivity classification of an execution resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensitivityTier {
    Public = 0,
    Internal = 1,
    Confidential = 2,
    Protected = 3,
    Restricted = 4,
}

/// Normalized resource descriptor with secrets stripped before IPC or audit emission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionResource {
    pub kind: ResourceKind,
    pub uri_or_id: String,
    pub scope: ScopeRef,
    pub sensitivity: SensitivityTier,
}

impl ExecutionResource {
    /// Creates an `ExecutionResource` while redacting any accidental embedded credentials.
    pub fn sanitized(
        kind: ResourceKind,
        uri_or_id: &str,
        scope: ScopeRef,
        sensitivity: SensitivityTier,
    ) -> Self {
        Self {
            kind,
            uri_or_id: redact_secrets(uri_or_id).0,
            scope,
            sensitivity,
        }
    }
}

/// Origin surface that submitted an execution request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionOrigin {
    InteractiveUi,
    HeadlessHost,
    ControlSocket,
    McpStdio,
    PluginRpc,
    AgentHook,
    ProcessMonitor,
    Daemon,
}

/// Scope level to which a policy or capability applies.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum ExecutionScope {
    Global,
    Application(String),
    Workspace(String),
    Profile(String),
    Group(String),
    Tab(String),
    Session(ExecutionSessionId),
    Agent(String),
    Terminal(String),
    Process(u32),
    Adapter(String),
}

impl ExecutionScope {
    pub const fn scope_level(&self) -> PolicyScopeLevel {
        match self {
            Self::Global => PolicyScopeLevel::Global,
            Self::Application(_) => PolicyScopeLevel::Application,
            Self::Workspace(_) => PolicyScopeLevel::Workspace,
            Self::Profile(_) => PolicyScopeLevel::Profile,
            Self::Group(_) => PolicyScopeLevel::Group,
            Self::Tab(_) => PolicyScopeLevel::Tab,
            Self::Session(_) => PolicyScopeLevel::Session,
            Self::Agent(_) | Self::Terminal(_) | Self::Process(_) => PolicyScopeLevel::ActorKind,
            Self::Adapter(_) => PolicyScopeLevel::Adapter,
        }
    }
}

/// Default-deny typed execution capability required to perform a mediated action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionCapability {
    ReadScope,
    WriteScope,
    SpawnProcess,
    InvokeTool,
    AccessFile,
    AccessNetwork,
    BrokerSecretRef,
    ManagePolicy,
    RegisterAdapter,
}

/// Honest security coverage tier reported by hosts, adapters, and runtime backends.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionCoverage {
    #[default]
    Unknown,
    Unsupported,
    Unavailable,
    Degraded,
    Observed,
    Cooperative,
    Enforced,
}

impl ExecutionCoverage {
    pub const fn strength_rank(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Unsupported => 1,
            Self::Unavailable => 2,
            Self::Degraded => 3,
            Self::Observed => 4,
            Self::Cooperative => 5,
            Self::Enforced => 6,
        }
    }

    pub const fn satisfies(self, minimum: Self) -> bool {
        self.strength_rank() >= minimum.strength_rank()
    }

    pub const fn is_downgrade(from: Self, to: Self) -> bool {
        to.strength_rank() < from.strength_rank()
    }

    pub const fn can_block_pre_exec(self) -> bool {
        matches!(self, Self::Enforced | Self::Cooperative)
    }

    pub const fn is_os_enforced(self) -> bool {
        matches!(self, Self::Enforced)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Unsupported => "unsupported",
            Self::Unavailable => "unavailable",
            Self::Degraded => "degraded",
            Self::Observed => "observed",
            Self::Cooperative => "cooperative",
            Self::Enforced => "enforced",
        }
    }
}

impl fmt::Display for ExecutionCoverage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Six security mediation domains tracked per `ExecutionSession`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageDomain {
    CommandExec,
    ToolCall,
    FileSystem,
    Network,
    ProcessTree,
    CredentialAccess,
}

impl CoverageDomain {
    pub const ALL: [Self; 6] = [
        Self::CommandExec,
        Self::ToolCall,
        Self::FileSystem,
        Self::Network,
        Self::ProcessTree,
        Self::CredentialAccess,
    ];
}

/// Recorded transition when a domain's `ExecutionCoverage` changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageTransition {
    pub domain: CoverageDomain,
    pub previous: ExecutionCoverage,
    pub current: ExecutionCoverage,
    pub is_downgrade: bool,
    pub reason: String,
}

/// Coverage change event emitted by `CoverageRegistry` on state transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageChangeEvent {
    pub session_id: ExecutionSessionId,
    pub transition: CoverageTransition,
}

/// Per-session coverage matrix across all six mediation domains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SessionCoverageSnapshot {
    pub domains: BTreeMap<CoverageDomain, ExecutionCoverage>,
}

impl SessionCoverageSnapshot {
    pub fn with_uniform(coverage: ExecutionCoverage) -> Self {
        let mut domains = BTreeMap::new();
        for d in CoverageDomain::ALL {
            domains.insert(d, coverage);
        }
        Self { domains }
    }

    pub fn get(&self, domain: CoverageDomain) -> ExecutionCoverage {
        self.domains
            .get(&domain)
            .copied()
            .unwrap_or(ExecutionCoverage::Unknown)
    }

    /// Updates coverage for `domain`, returning `Some(CoverageTransition)` when the tier changes.
    pub fn update(
        &mut self,
        domain: CoverageDomain,
        new_coverage: ExecutionCoverage,
        reason: impl Into<String>,
    ) -> Option<CoverageTransition> {
        let previous = self.get(domain);
        self.domains.insert(domain, new_coverage);
        if previous == new_coverage {
            return None;
        }
        Some(CoverageTransition {
            domain,
            previous,
            current: new_coverage,
            is_downgrade: ExecutionCoverage::is_downgrade(previous, new_coverage),
            reason: reason.into(),
        })
    }

    pub fn minimum_coverage(&self) -> ExecutionCoverage {
        CoverageDomain::ALL
            .into_iter()
            .map(|d| self.get(d))
            .min_by_key(|c| c.strength_rank())
            .unwrap_or(ExecutionCoverage::Unknown)
    }

    pub fn satisfies_minimum(
        &self,
        minimum: ExecutionCoverage,
        domain: Option<CoverageDomain>,
    ) -> bool {
        match domain {
            Some(d) => self.get(d).satisfies(minimum),
            None => self.minimum_coverage().satisfies(minimum),
        }
    }

    /// Aggregates honest multi-domain coverage posture across standard OS and cooperative
    /// domains (`CommandExec`, `ProcessTree`, `FileSystem`, `Network`, `CredentialAccess` as OS;
    /// `ToolCall` as cooperative), ensuring `Degraded > Unavailable > Unsupported > Unknown`
    /// never gets masked by an active adapter alone.
    pub fn aggregate_coverage_headline(&self) -> CoveragePostureBreakdown {
        const OS_DOMAINS: [CoverageDomain; 5] = [
            CoverageDomain::CommandExec,
            CoverageDomain::ProcessTree,
            CoverageDomain::FileSystem,
            CoverageDomain::Network,
            CoverageDomain::CredentialAccess,
        ];
        const COOP_DOMAINS: [CoverageDomain; 1] = [CoverageDomain::ToolCall];
        self.aggregate_coverage_headline_for(&OS_DOMAINS, &COOP_DOMAINS)
    }

    /// Aggregates honest multi-domain coverage posture over explicit `os_domains` and
    /// `cooperative_domains` while populating per-tier buckets across all six domains.
    pub fn aggregate_coverage_headline_for(
        &self,
        os_domains: &[CoverageDomain],
        cooperative_domains: &[CoverageDomain],
    ) -> CoveragePostureBreakdown {
        let mut os_enforced_domains = Vec::new();
        let mut cooperative_found = Vec::new();
        let mut observed_domains = Vec::new();
        let mut degraded_domains = Vec::new();
        let mut unavailable_domains = Vec::new();
        let mut unsupported_domains = Vec::new();
        let mut unknown_domains = Vec::new();

        for d in CoverageDomain::ALL {
            match self.get(d) {
                ExecutionCoverage::Enforced => os_enforced_domains.push(d),
                ExecutionCoverage::Cooperative => cooperative_found.push(d),
                ExecutionCoverage::Observed => observed_domains.push(d),
                ExecutionCoverage::Degraded => degraded_domains.push(d),
                ExecutionCoverage::Unavailable => unavailable_domains.push(d),
                ExecutionCoverage::Unsupported => unsupported_domains.push(d),
                ExecutionCoverage::Unknown => unknown_domains.push(d),
            }
        }

        let mut applicable: Vec<CoverageDomain> =
            Vec::with_capacity(os_domains.len().saturating_add(cooperative_domains.len()));
        for &d in os_domains.iter().chain(cooperative_domains.iter()) {
            if !applicable.contains(&d) {
                applicable.push(d);
            }
        }

        let has_adapter_masking_risk = cooperative_domains
            .iter()
            .any(|&d| self.get(d) == ExecutionCoverage::Cooperative)
            && os_domains.iter().any(|&d| {
                matches!(
                    self.get(d),
                    ExecutionCoverage::Degraded
                        | ExecutionCoverage::Unavailable
                        | ExecutionCoverage::Unsupported
                        | ExecutionCoverage::Unknown
                )
            });

        let headline = if applicable.is_empty() {
            ExecutionCoverage::Unknown
        } else if applicable
            .iter()
            .any(|&d| self.get(d) == ExecutionCoverage::Degraded)
        {
            ExecutionCoverage::Degraded
        } else if applicable
            .iter()
            .any(|&d| self.get(d) == ExecutionCoverage::Unavailable)
        {
            ExecutionCoverage::Unavailable
        } else if applicable
            .iter()
            .any(|&d| self.get(d) == ExecutionCoverage::Unsupported)
        {
            ExecutionCoverage::Unsupported
        } else if applicable
            .iter()
            .any(|&d| self.get(d) == ExecutionCoverage::Unknown)
        {
            ExecutionCoverage::Unknown
        } else if !os_domains.is_empty()
            && os_domains
                .iter()
                .all(|&d| self.get(d) == ExecutionCoverage::Enforced)
        {
            ExecutionCoverage::Enforced
        } else if applicable
            .iter()
            .any(|&d| self.get(d) == ExecutionCoverage::Cooperative)
        {
            ExecutionCoverage::Cooperative
        } else {
            ExecutionCoverage::Observed
        };

        CoveragePostureBreakdown {
            headline,
            os_enforced_domains,
            cooperative_domains: cooperative_found,
            observed_domains,
            degraded_domains,
            unavailable_domains,
            unsupported_domains,
            unknown_domains,
            has_adapter_masking_risk,
        }
    }
}

/// Honest multi-domain `ExecutionCoverage` aggregation result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoveragePostureBreakdown {
    pub headline: ExecutionCoverage,
    pub os_enforced_domains: Vec<CoverageDomain>,
    pub cooperative_domains: Vec<CoverageDomain>,
    pub observed_domains: Vec<CoverageDomain>,
    pub degraded_domains: Vec<CoverageDomain>,
    pub unavailable_domains: Vec<CoverageDomain>,
    pub unsupported_domains: Vec<CoverageDomain>,
    pub unknown_domains: Vec<CoverageDomain>,
    /// True when at least one cooperative domain is active while an OS domain is degraded/unavailable/unsupported/unknown.
    pub has_adapter_masking_risk: bool,
}

/// Convenience helper computing [`CoveragePostureBreakdown`] across all standard domains.
pub fn aggregate_coverage_headline(snapshot: &SessionCoverageSnapshot) -> CoveragePostureBreakdown {
    snapshot.aggregate_coverage_headline()
}

/// Thread-safe registry tracking session coverage snapshots and downgrade events.
#[derive(Debug, Default)]
pub struct CoverageRegistry {
    inner: Mutex<CoverageRegistryState>,
}

#[derive(Debug, Default)]
struct CoverageRegistryState {
    sessions: BTreeMap<ExecutionSessionId, SessionCoverageSnapshot>,
    recent_events: Vec<CoverageChangeEvent>,
}

impl CoverageRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self, session_id: &ExecutionSessionId) -> SessionCoverageSnapshot {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.sessions.get(session_id).cloned().unwrap_or_default()
    }

    pub fn set_session_snapshot(
        &self,
        session_id: ExecutionSessionId,
        snapshot: SessionCoverageSnapshot,
    ) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.sessions.insert(session_id, snapshot);
    }

    pub fn update_domain(
        &self,
        session_id: &ExecutionSessionId,
        domain: CoverageDomain,
        new_coverage: ExecutionCoverage,
        reason: impl Into<String>,
    ) -> Option<CoverageChangeEvent> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.sessions.entry(session_id.clone()).or_default();
        let transition = entry.update(domain, new_coverage, reason)?;
        let event = CoverageChangeEvent {
            session_id: session_id.clone(),
            transition,
        };
        const MAX_RECENT_EVENTS: usize = 256;
        if guard.recent_events.len() >= MAX_RECENT_EVENTS {
            guard.recent_events.remove(0);
        }
        guard.recent_events.push(event.clone());
        Some(event)
    }

    pub fn drain_events(&self) -> Vec<CoverageChangeEvent> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut guard.recent_events)
    }

    pub fn remove_session(&self, session_id: &ExecutionSessionId) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.sessions.remove(session_id);
    }
}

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

/// Errors returned when validating or consuming a `HumanAuthorizationToken`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationError {
    AlreadyConsumed,
    Revoked,
    Expired,
    HostMismatch,
    ActionMismatch,
    SessionMismatch,
    ActorMismatch,
    TargetDigestMismatch,
    PayloadMismatch,
    PolicyMismatch,
    ProtectionChanged,
    DecisionNotConfirm,
    RequestMismatch,
}

impl fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyConsumed => f.write_str("human authorization token already consumed"),
            Self::Revoked => f.write_str("human authorization token revoked"),
            Self::Expired => f.write_str("human authorization token expired"),
            Self::HostMismatch => f.write_str("host application ID changed"),
            Self::ActionMismatch => f.write_str("execution action changed"),
            Self::SessionMismatch => f.write_str("execution session ID changed"),
            Self::ActorMismatch => f.write_str("actor ID changed"),
            Self::TargetDigestMismatch => f.write_str("scope target digest or epoch changed"),
            Self::PayloadMismatch => f.write_str("payload hash changed"),
            Self::PolicyMismatch => f.write_str("policy hash changed"),
            Self::ProtectionChanged => f.write_str("protection state changed"),
            Self::DecisionNotConfirm => {
                f.write_str("human authorization token can only be issued for Confirm verdicts")
            }
            Self::RequestMismatch => f.write_str("verdict request ID does not match request"),
        }
    }
}

/// Expected execution binding verified immediately before execution commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationBinding<'a> {
    pub host_app_id: &'a HostApplicationId,
    pub action: ExecutionAction,
    pub session_id: &'a ExecutionSessionId,
    pub actor_id: &'a ActorId,
    pub scope_target_digest: &'a ScopeTargetDigest,
    pub payload_hash: &'a str,
    pub policy_hash: &'a str,
    pub protection_protected: bool,
}

/// Single-use, host-controlled authorization token bound to all execution invariants.
///
/// Security invariants:
/// - Intentionally does NOT implement `serde::Deserialize` or `serde::Serialize` or `Clone`,
///   so it can never be constructed, injected, or forged over JSON-RPC, `tieline/1`, or MCP.
/// - Atomic single-use via `AtomicBool::compare_exchange`.
/// - Revocable on close, disconnect, policy change, or protection change.
/// - Zero API auto-approve capability.
#[derive(Debug)]
pub struct HumanAuthorizationToken {
    pub authorization_id: AuthorizationId,
    pub host_app_id: HostApplicationId,
    pub action: ExecutionAction,
    pub session_id: ExecutionSessionId,
    pub actor_id: ActorId,
    pub scope_target_digest: ScopeTargetDigest,
    pub payload_hash: String,
    pub policy_hash: String,
    pub protection_protected: bool,
    pub expires_at: Instant,
    consumed: AtomicBool,
    revoked: AtomicBool,
}

impl HumanAuthorizationToken {
    fn from_request(req: &ExecutionRequest, ttl: Duration) -> Self {
        Self {
            authorization_id: AuthorizationId::next(),
            host_app_id: req.context.host_app_id.clone(),
            action: req.action,
            session_id: req.session_id.clone(),
            actor_id: req.actor.id.clone(),
            scope_target_digest: req.context.scope_target_digest.clone(),
            payload_hash: req.payload_hash.clone(),
            policy_hash: req.policy_hash.clone(),
            protection_protected: req.any_protected,
            expires_at: Instant::now() + ttl,
            consumed: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
        }
    }

    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    pub fn is_consumed(&self) -> bool {
        self.consumed.load(Ordering::Acquire)
    }

    pub fn consume(&self, binding: &AuthorizationBinding<'_>) -> Result<(), AuthorizationError> {
        self.consume_at(binding, Instant::now())
    }

    pub fn consume_at(
        &self,
        binding: &AuthorizationBinding<'_>,
        now: Instant,
    ) -> Result<(), AuthorizationError> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(AuthorizationError::Revoked);
        }
        if self.consumed.load(Ordering::Acquire) {
            return Err(AuthorizationError::AlreadyConsumed);
        }
        if now > self.expires_at {
            return Err(AuthorizationError::Expired);
        }
        if &self.host_app_id != binding.host_app_id {
            return Err(AuthorizationError::HostMismatch);
        }
        if self.action != binding.action {
            return Err(AuthorizationError::ActionMismatch);
        }
        if &self.session_id != binding.session_id {
            return Err(AuthorizationError::SessionMismatch);
        }
        if &self.actor_id != binding.actor_id {
            return Err(AuthorizationError::ActorMismatch);
        }
        if &self.scope_target_digest != binding.scope_target_digest {
            return Err(AuthorizationError::TargetDigestMismatch);
        }
        if self.payload_hash != binding.payload_hash {
            return Err(AuthorizationError::PayloadMismatch);
        }
        if self.policy_hash != binding.policy_hash {
            return Err(AuthorizationError::PolicyMismatch);
        }
        if self.protection_protected != binding.protection_protected {
            return Err(AuthorizationError::ProtectionChanged);
        }
        if self
            .consumed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(AuthorizationError::AlreadyConsumed);
        }
        if self.revoked.load(Ordering::Acquire) {
            return Err(AuthorizationError::Revoked);
        }
        Ok(())
    }
}

/// Trait implemented by M2's `edda-plugin-host` to evaluate any of the 19 execution hooks
/// across connected policy plugins and adapters.
pub trait ExecutionPluginEvaluator: Send + Sync {
    fn evaluate_execution_hook(&self, req: &ExecutionRequest) -> Vec<PolicyPluginVerdict>;
}

/// Outcome of the zero-allocation atomic hot-path check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastPathOutcome {
    AllowNoAlloc,
    EvaluateFull,
}

/// Full verdict produced by `ExecutionCoordinator::evaluate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionEvaluationVerdict {
    pub request_id: ExecutionRequestId,
    pub decision: ExecutionDecision,
    pub host_decision: ExecutionDecision,
    pub blocked_by_host_mandatory: bool,
    pub coverage_at_eval: ExecutionCoverage,
    pub coverage_deficit: bool,
    pub reasons: Vec<PolicyVerdictReason>,
    pub scope_target_digest: ScopeTargetDigest,
    pub payload_hash: String,
    pub policy_hash: String,
}

/// Monotonic policy epoch used to detect policy or protection drift between confirm
/// evaluation and user continuation (TOCTOU protection).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PolicyEpoch(pub u64);

impl PolicyEpoch {
    pub const fn new(epoch: u64) -> Self {
        Self(epoch)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

impl Default for PolicyEpoch {
    fn default() -> Self {
        Self(1)
    }
}

impl fmt::Display for PolicyEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "epoch:{}", self.0)
    }
}

/// Errors returned when revalidating a pending confirmation immediately before continuation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevalidationError {
    Expired,
    PolicyEpochChanged { expected: u64, actual: u64 },
    TargetDigestMismatch,
    PayloadMismatch,
    PolicyHashMismatch,
    ProtectionChanged,
}

impl fmt::Display for RevalidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Expired => f.write_str("pending confirmation expired"),
            Self::PolicyEpochChanged { expected, actual } => write!(
                f,
                "policy epoch changed between submit and confirm (expected {expected}, got {actual})"
            ),
            Self::TargetDigestMismatch => {
                f.write_str("target digest changed between submit and confirm")
            }
            Self::PayloadMismatch => f.write_str("operation payload changed before execution"),
            Self::PolicyHashMismatch => f.write_str("policy hash changed before execution"),
            Self::ProtectionChanged => f.write_str("protection state changed before execution"),
        }
    }
}

impl std::error::Error for RevalidationError {}

/// Immutable TOCTOU revalidation snapshot captured when a `Confirm` operation enters pending state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationRevalidationSnapshot {
    pub policy_epoch_at_eval: PolicyEpoch,
    pub scope_target_digest: ScopeTargetDigest,
    pub payload_hash: String,
    pub policy_hash: String,
    pub protection_protected: bool,
    pub expires_at: Instant,
}

impl ConfirmationRevalidationSnapshot {
    pub fn from_request(req: &ExecutionRequest, expires_at: Instant) -> Self {
        Self {
            policy_epoch_at_eval: PolicyEpoch::new(req.context.policy_epoch),
            scope_target_digest: req.context.scope_target_digest.clone(),
            payload_hash: req.payload_hash.clone(),
            policy_hash: req.policy_hash.clone(),
            protection_protected: req.any_protected,
            expires_at,
        }
    }

    pub fn validate_at(
        &self,
        current_policy_epoch: PolicyEpoch,
        current_target_digest: &ScopeTargetDigest,
        current_payload_hash: &str,
        current_policy_hash: &str,
        current_protected: bool,
        now: Instant,
    ) -> Result<(), RevalidationError> {
        if now > self.expires_at {
            return Err(RevalidationError::Expired);
        }
        if current_policy_epoch != self.policy_epoch_at_eval {
            return Err(RevalidationError::PolicyEpochChanged {
                expected: self.policy_epoch_at_eval.as_u64(),
                actual: current_policy_epoch.as_u64(),
            });
        }
        if current_target_digest != &self.scope_target_digest {
            return Err(RevalidationError::TargetDigestMismatch);
        }
        if current_payload_hash != self.payload_hash {
            return Err(RevalidationError::PayloadMismatch);
        }
        if current_policy_hash != self.policy_hash {
            return Err(RevalidationError::PolicyHashMismatch);
        }
        if current_protected != self.protection_protected {
            return Err(RevalidationError::ProtectionChanged);
        }
        Ok(())
    }
}

/// R6-aligned host-agnostic display metadata for human confirmation prompts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmationDisplayMetadata {
    pub actor_display: String,
    pub host_app_id: String,
    pub adapter_id: Option<String>,
    pub profile_id: Option<String>,
    pub session_id: String,
    pub hook: ExecutionHookKind,
    pub action: ExecutionAction,
    pub target_summaries: Vec<String>,
    pub triggering_plugins: Vec<String>,
    pub reasons: Vec<PolicyVerdictReason>,
    pub decision: ExecutionDecision,
    /// Strictly `false` whenever `decision == ExecutionDecision::Deny` (zero authorize option on Deny).
    pub can_authorize: bool,
    pub coverage: ExecutionCoverage,
    pub coverage_breakdown: Option<CoveragePostureBreakdown>,
    pub redacted_preview: Option<String>,
    pub policy_epoch: u64,
    pub target_digest_hex: String,
}

impl ConfirmationDisplayMetadata {
    pub fn from_request_and_verdict(
        req: &ExecutionRequest,
        verdict: &ExecutionEvaluationVerdict,
        coverage_breakdown: Option<CoveragePostureBreakdown>,
    ) -> Self {
        let adapter_id = req.targets.iter().find_map(|t| match t {
            ExecutionTarget::Adapter { adapter_id } => Some(adapter_id.clone()),
            _ => None,
        });
        let profile_id = req.context.scopes.iter().find_map(|s| match &s.kind {
            crate::scopes::ScopeKind::Custom(kind) if kind == "profile" => Some(s.id.clone()),
            _ => None,
        });
        let target_summaries = req
            .targets
            .iter()
            .map(|t| match t {
                ExecutionTarget::Scope { scope, protection } => {
                    format!(
                        "{}:{} (protected={})",
                        scope.kind.as_str(),
                        scope.id,
                        protection.protected
                    )
                }
                ExecutionTarget::Pane {
                    window_id,
                    tab_id,
                    pane_id,
                    protection,
                } => format!(
                    "win:{window_id}:tab:{tab_id}:pane:{pane_id} (protected={})",
                    protection.protected
                ),
                ExecutionTarget::FilePath { path, .. } => redact_secrets(path).0,
                ExecutionTarget::NetworkEndpoint { host, port, scheme } => {
                    format!("{scheme}://{host}:{port}")
                }
                ExecutionTarget::Process { pid, program } => {
                    format!("pid:{pid} ({})", redact_secrets(program).0)
                }
                ExecutionTarget::SecretRef { ref_id, .. } => format!("secret_ref:{ref_id}"),
                ExecutionTarget::Adapter { adapter_id } => format!("adapter:{adapter_id}"),
                ExecutionTarget::Policy { policy_id } => format!("policy:{}", policy_id.as_str()),
            })
            .collect();
        let mut triggering_plugins = Vec::new();
        for r in &verdict.reasons {
            if !r.source_label.is_empty() && !triggering_plugins.contains(&r.source_label) {
                triggering_plugins.push(r.source_label.clone());
            }
        }
        let redacted_preview = req.preview.as_deref().map(|p| redact_secrets(p).0);
        let headline_coverage = coverage_breakdown
            .as_ref()
            .map_or(verdict.coverage_at_eval, |b| b.headline);
        Self {
            actor_display: req
                .actor
                .display_name
                .clone()
                .unwrap_or_else(|| req.actor.id.to_string()),
            host_app_id: req.context.host_app_id.as_str().to_owned(),
            adapter_id,
            profile_id,
            session_id: req.session_id.as_str().to_owned(),
            hook: req.hook,
            action: req.action,
            target_summaries,
            triggering_plugins,
            reasons: verdict.reasons.clone(),
            decision: verdict.decision,
            can_authorize: verdict.decision == ExecutionDecision::Confirm,
            coverage: headline_coverage,
            coverage_breakdown,
            redacted_preview,
            policy_epoch: req.context.policy_epoch,
            target_digest_hex: req.context.scope_target_digest.sha256_hex.clone(),
        }
    }
}

/// Centralized, host-agnostic execution coordinator combining atomic hot-path bitmasks,
/// coverage enforcement, multi-scope precedence resolution, plugin verdict folding, and
/// `HumanAuthorizationToken` issuance.
#[derive(Debug, Default)]
pub struct ExecutionCoordinator {
    interested_hooks_mask: AtomicUsize,
    interested_events_mask: AtomicUsize,
    policy_revision: AtomicU64,
    coverage_registry: Arc<CoverageRegistry>,
}

impl ExecutionCoordinator {
    pub fn new() -> Self {
        Self {
            interested_hooks_mask: AtomicUsize::new(0),
            interested_events_mask: AtomicUsize::new(0),
            policy_revision: AtomicU64::new(1),
            coverage_registry: Arc::new(CoverageRegistry::new()),
        }
    }

    pub fn coverage_registry(&self) -> &CoverageRegistry {
        &self.coverage_registry
    }

    pub fn shared_coverage_registry(&self) -> Arc<CoverageRegistry> {
        Arc::clone(&self.coverage_registry)
    }

    #[inline]
    pub fn interested_hooks_mask(&self) -> usize {
        self.interested_hooks_mask.load(Ordering::Acquire)
    }

    #[inline]
    pub fn interested_events_mask(&self) -> usize {
        self.interested_events_mask.load(Ordering::Acquire)
    }

    #[inline]
    pub fn policy_revision(&self) -> u64 {
        self.policy_revision.load(Ordering::Acquire)
    }

    pub fn set_interested_hooks_mask(&self, mask: usize) -> u64 {
        self.interested_hooks_mask.store(mask, Ordering::Release);
        self.bump_policy_revision()
    }

    pub fn set_interested_events_mask(&self, mask: usize) -> u64 {
        self.interested_events_mask.store(mask, Ordering::Release);
        self.bump_policy_revision()
    }

    pub fn bump_policy_revision(&self) -> u64 {
        self.policy_revision.fetch_add(1, Ordering::AcqRel) + 1
    }

    #[inline]
    pub fn is_hook_interested(&self, hook: ExecutionHookKind) -> bool {
        (self.interested_hooks_mask.load(Ordering::Acquire) & hook.bit()) != 0
    }

    /// Lock-free, zero-allocation fast path for hot paths (e.g. interactive typing or GPUI render).
    ///
    /// Returns `FastPathOutcome::AllowNoAlloc` iff `(interested_hooks_mask & hook.bit()) == 0`
    /// and `native_host_allows` is `true`, performing zero heap allocations, zero JSON serialization,
    /// zero IPC, and zero mutex locks.
    #[inline]
    pub fn evaluate_fast_or_skip(
        &self,
        hook: ExecutionHookKind,
        native_host_allows: bool,
    ) -> FastPathOutcome {
        if native_host_allows
            && (self.interested_hooks_mask.load(Ordering::Acquire) & hook.bit()) == 0
        {
            FastPathOutcome::AllowNoAlloc
        } else {
            FastPathOutcome::EvaluateFull
        }
    }

    /// Evaluates coverage requirements, multi-scope precedence rules, and interested plugins.
    pub fn evaluate(
        &self,
        req: &ExecutionRequest,
        policies: &[ExecutionPolicy],
        scoped_rules: &[ScopedPolicyRule],
        evaluator: Option<&dyn ExecutionPluginEvaluator>,
    ) -> ExecutionEvaluationVerdict {
        // Post-hoc `AfterAction` is strictly for audit/observability and can never block.
        if req.hook.is_post_hoc() {
            if let Some(eval) = evaluator {
                let _ = eval.evaluate_execution_hook(&req.sanitized_for_external());
            }
            return ExecutionEvaluationVerdict {
                request_id: req.request_id,
                decision: ExecutionDecision::Allow,
                host_decision: ExecutionDecision::Allow,
                blocked_by_host_mandatory: false,
                coverage_at_eval: req.observed_coverage,
                coverage_deficit: false,
                reasons: Vec::new(),
                scope_target_digest: req.context.scope_target_digest.clone(),
                payload_hash: req.payload_hash.clone(),
                policy_hash: req.policy_hash.clone(),
            };
        }

        let mut reasons = Vec::new();
        let mut coverage_decision = ExecutionDecision::Allow;
        let mut coverage_deficit = false;
        let mut blocked_by_host_mandatory = false;

        // 1. Minimum coverage enforcement (fail-closed for HostMandatory & Mandatory).
        for policy in policies {
            if let Some(min_cov) = policy.minimum_coverage
                && !req.observed_coverage.satisfies(min_cov)
            {
                coverage_deficit = true;
                match policy.enforcement {
                    EnforcementLevel::HostMandatory => {
                        reasons.push(PolicyVerdictReason {
                            source_label: policy.policy_id.to_string(),
                            enforcement: PolicyEnforcement::Mandatory,
                            decision: PolicyDecisionKind::Deny,
                            reason: format!(
                                "Coverage '{}' is below HostMandatory minimum '{}'",
                                req.observed_coverage, min_cov
                            ),
                            reason_es: Some(format!(
                                "La cobertura '{}' es inferior al mínimo obligatorio '{}'",
                                req.observed_coverage, min_cov
                            )),
                            code: Some("coverage_below_host_mandatory".to_owned()),
                            capped_from_deny: false,
                        });
                        return ExecutionEvaluationVerdict {
                            request_id: req.request_id,
                            decision: ExecutionDecision::Deny,
                            host_decision: ExecutionDecision::Deny,
                            blocked_by_host_mandatory: true,
                            coverage_at_eval: req.observed_coverage,
                            coverage_deficit: true,
                            reasons,
                            scope_target_digest: req.context.scope_target_digest.clone(),
                            payload_hash: req.payload_hash.clone(),
                            policy_hash: req.policy_hash.clone(),
                        };
                    }
                    EnforcementLevel::Mandatory => {
                        coverage_decision = coverage_decision.max(ExecutionDecision::Confirm);
                        reasons.push(PolicyVerdictReason {
                            source_label: policy.policy_id.to_string(),
                            enforcement: PolicyEnforcement::Mandatory,
                            decision: PolicyDecisionKind::Confirm,
                            reason: format!(
                                "Coverage '{}' is below mandatory minimum '{}' (fail-closed)",
                                req.observed_coverage, min_cov
                            ),
                            reason_es: Some(format!(
                                "La cobertura '{}' es inferior al mínimo obligatorio '{}' (bloqueo seguro)",
                                req.observed_coverage, min_cov
                            )),
                            code: Some("coverage_below_minimum".to_owned()),
                            capped_from_deny: false,
                        });
                    }
                    EnforcementLevel::Advisory => {
                        reasons.push(PolicyVerdictReason {
                            source_label: policy.policy_id.to_string(),
                            enforcement: PolicyEnforcement::Advisory,
                            decision: PolicyDecisionKind::Allow,
                            reason: format!(
                                "Coverage '{}' is below advisory minimum '{}'",
                                req.observed_coverage, min_cov
                            ),
                            reason_es: Some(format!(
                                "La cobertura '{}' es inferior al mínimo informativo '{}'",
                                req.observed_coverage, min_cov
                            )),
                            code: Some("coverage_advisory_gap".to_owned()),
                            capped_from_deny: false,
                        });
                    }
                }
            }
        }

        // 2. Multi-scope precedence rules.
        let resolved = PolicyPrecedenceResolver::resolve(scoped_rules);
        let resolved_decision: ExecutionDecision = resolved.decision.into();
        let host_decision = coverage_decision.max(resolved_decision);
        blocked_by_host_mandatory |= resolved.blocked_by_host_mandatory;
        reasons.extend(resolved.reasons);

        if blocked_by_host_mandatory && host_decision == ExecutionDecision::Deny {
            return ExecutionEvaluationVerdict {
                request_id: req.request_id,
                decision: ExecutionDecision::Deny,
                host_decision,
                blocked_by_host_mandatory: true,
                coverage_at_eval: req.observed_coverage,
                coverage_deficit,
                reasons,
                scope_target_digest: req.context.scope_target_digest.clone(),
                payload_hash: req.payload_hash.clone(),
                policy_hash: req.policy_hash.clone(),
            };
        }

        // Protection upgrades (false -> true) cannot be blocked by external plugins.
        if req.hook == ExecutionHookKind::BeforeProtectionChange && !req.is_protection_downgrade {
            return ExecutionEvaluationVerdict {
                request_id: req.request_id,
                decision: host_decision,
                host_decision,
                blocked_by_host_mandatory,
                coverage_at_eval: req.observed_coverage,
                coverage_deficit,
                reasons,
                scope_target_digest: req.context.scope_target_digest.clone(),
                payload_hash: req.payload_hash.clone(),
                policy_hash: req.policy_hash.clone(),
            };
        }

        // 3. Interested policy plugins (only when evaluator is provided and hook bit is interested,
        // or evaluator is explicitly invoked).
        let mut combined = host_decision;
        if let Some(eval) = evaluator {
            let plugin_verdicts = eval.evaluate_execution_hook(&req.sanitized_for_external());
            for pv in plugin_verdicts {
                let label = if pv.plugin_name.trim().is_empty() {
                    pv.plugin_id.clone()
                } else {
                    pv.plugin_name.clone()
                };

                match pv.enforcement {
                    PolicyEnforcement::Mandatory => {
                        if pv.timed_out || pv.failed {
                            let code = if pv.timed_out {
                                "mandatory_policy_timeout"
                            } else {
                                "mandatory_policy_failed"
                            };
                            combined = combined.max(ExecutionDecision::Confirm);
                            reasons.push(PolicyVerdictReason {
                                source_label: label,
                                enforcement: PolicyEnforcement::Mandatory,
                                decision: PolicyDecisionKind::Confirm,
                                reason: pv.reason.unwrap_or_else(|| {
                                    "Mandatory policy plugin failed or timed out (fail-closed)"
                                        .to_owned()
                                }),
                                reason_es: None,
                                code: pv.code.or_else(|| Some(code.to_owned())),
                                capped_from_deny: false,
                            });
                            continue;
                        }

                        if req.hook == ExecutionHookKind::BeforeCommand
                            && !req.shell_capable_preexec
                            && pv.decision == PolicyDecisionKind::Allow
                        {
                            combined = combined.max(ExecutionDecision::Confirm);
                            reasons.push(PolicyVerdictReason {
                                source_label: label,
                                enforcement: PolicyEnforcement::Mandatory,
                                decision: PolicyDecisionKind::Confirm,
                                reason: "Shell does not support pre-execution command blocking for mandatory policy".to_owned(),
                                reason_es: Some(
                                    "La shell no admite bloqueo previo a la ejecución para una política obligatoria".to_owned(),
                                ),
                                code: Some("shell_preexec_unsupported".to_owned()),
                                capped_from_deny: false,
                            });
                            continue;
                        }

                        let dec: ExecutionDecision = pv.decision.into();
                        combined = combined.max(dec);
                        if pv.decision != PolicyDecisionKind::Allow || pv.reason.is_some() {
                            reasons.push(PolicyVerdictReason {
                                source_label: label,
                                enforcement: PolicyEnforcement::Mandatory,
                                decision: pv.decision,
                                reason: pv
                                    .reason
                                    .unwrap_or_else(|| "Policy decision from plugin".to_owned()),
                                reason_es: None,
                                code: pv.code,
                                capped_from_deny: false,
                            });
                        }
                    }
                    PolicyEnforcement::Advisory => {
                        if pv.timed_out || pv.failed {
                            reasons.push(PolicyVerdictReason {
                                source_label: label,
                                enforcement: PolicyEnforcement::Advisory,
                                decision: PolicyDecisionKind::Allow,
                                reason: pv.reason.unwrap_or_else(|| {
                                    "Advisory policy plugin degraded (non-blocking)".to_owned()
                                }),
                                reason_es: None,
                                code: pv
                                    .code
                                    .or_else(|| Some("advisory_policy_degraded".to_owned())),
                                capped_from_deny: false,
                            });
                            continue;
                        }

                        let capped_from_deny = pv.decision == PolicyDecisionKind::Deny;
                        let effective = if capped_from_deny {
                            PolicyDecisionKind::Confirm
                        } else {
                            pv.decision
                        };
                        combined = combined.max(effective.into());
                        if effective != PolicyDecisionKind::Allow || pv.reason.is_some() {
                            reasons.push(PolicyVerdictReason {
                                source_label: label,
                                enforcement: PolicyEnforcement::Advisory,
                                decision: effective,
                                reason: pv
                                    .reason
                                    .unwrap_or_else(|| "Advisory warning from plugin".to_owned()),
                                reason_es: None,
                                code: pv.code,
                                capped_from_deny,
                            });
                        }
                    }
                }
            }
        }

        ExecutionEvaluationVerdict {
            request_id: req.request_id,
            decision: combined,
            host_decision,
            blocked_by_host_mandatory,
            coverage_at_eval: req.observed_coverage,
            coverage_deficit,
            reasons,
            scope_target_digest: req.context.scope_target_digest.clone(),
            payload_hash: req.payload_hash.clone(),
            policy_hash: req.policy_hash.clone(),
        }
    }

    /// Issues a single-use `HumanAuthorizationToken` only when the verdict is `Confirm`
    /// and all binding invariants match `req`.
    pub fn issue_authorization_token(
        &self,
        req: &ExecutionRequest,
        verdict: &ExecutionEvaluationVerdict,
        ttl: Duration,
    ) -> Result<HumanAuthorizationToken, AuthorizationError> {
        if verdict.decision != ExecutionDecision::Confirm {
            return Err(AuthorizationError::DecisionNotConfirm);
        }
        if verdict.request_id != req.request_id {
            return Err(AuthorizationError::RequestMismatch);
        }
        if verdict.scope_target_digest != req.context.scope_target_digest {
            return Err(AuthorizationError::TargetDigestMismatch);
        }
        if verdict.payload_hash != req.payload_hash {
            return Err(AuthorizationError::PayloadMismatch);
        }
        if verdict.policy_hash != req.policy_hash {
            return Err(AuthorizationError::PolicyMismatch);
        }
        Ok(HumanAuthorizationToken::from_request(req, ttl))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::ExecutionActorKind;
    use crate::protection::{ProtectionOrigin, ProtectionOverride, resolve_protection};

    fn sample_request(
        hook: ExecutionHookKind,
        action: ExecutionAction,
        coverage: ExecutionCoverage,
        protected: bool,
    ) -> ExecutionRequest {
        let prot = if protected {
            resolve_protection(
                ProtectionOverride::Protected,
                ProtectionOrigin::WorkspaceRule,
                false,
            )
        } else {
            resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false)
        };
        let ws = ScopeRef::workspace("prod");
        let digest = ScopeTargetDigest::compute(1, &[(ws.clone(), prot)]);
        ExecutionRequest {
            request_id: ExecutionRequestId::next(),
            hook,
            action,
            session_id: ExecutionSessionId::new("ses-1"),
            actor: ExecutionActor::new("agent:codex", ExecutionActorKind::AgentAdapter),
            identity: ExecutionIdentity::declared("agent:codex", ExecutionActorKind::AgentAdapter),
            context: ExecutionContext {
                host_app_id: HostApplicationId::new("headless-workspace-host"),
                host_capabilities: vec!["workspace".into(), "agent".into(), "session".into()],
                origin: ExecutionOrigin::HeadlessHost,
                scopes: vec![ws.clone()],
                active_scope: Some(ws),
                scope_target_digest: digest,
                policy_epoch: 1,
                snapshot: None,
            },
            targets: Vec::new(),
            resources: vec![ExecutionResource::sanitized(
                ResourceKind::Tool,
                "bash://sk-proj-1234567890abcdefghijklmnop",
                ScopeRef::agent("codex"),
                SensitivityTier::Protected,
            )],
            required_capability: Some(ExecutionCapability::InvokeTool),
            payload_hash: ExecutionRequest::hash_payload(b"aws s3 rm s3://bucket --recursive"),
            payload_bytes: 33,
            preview: Some("OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnop".to_owned()),
            coverage_domain: CoverageDomain::ToolCall,
            observed_coverage: coverage,
            policy_hash: sha256_hex(b"policy-v1"),
            any_protected: protected,
            shell_capable_preexec: true,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        }
    }

    #[test]
    fn all_nineteen_execution_hooks_roundtrip_and_fit_bitmask() {
        assert_eq!(ExecutionHookKind::ALL.len(), 19);
        let mut combined_mask = 0usize;
        for hook in ExecutionHookKind::ALL {
            let s = hook.as_str();
            assert_eq!(ExecutionHookKind::from_str_name(s), Some(hook));
            let json = serde_json::to_string(&hook).unwrap();
            assert_eq!(
                serde_json::from_str::<ExecutionHookKind>(&json).unwrap(),
                hook
            );
            assert_eq!(combined_mask & hook.bit(), 0);
            combined_mask |= hook.bit();
        }
        assert_eq!(combined_mask.count_ones(), 19);
        assert!(ExecutionHookKind::AfterAction.is_post_hoc());
        assert!(!ExecutionHookKind::BeforeToolCall.is_post_hoc());
    }

    #[test]
    fn coordinator_zero_allocation_fast_path_respects_bitmasks() {
        let coord = ExecutionCoordinator::new();
        assert_eq!(
            coord.evaluate_fast_or_skip(ExecutionHookKind::BeforeToolCall, true),
            FastPathOutcome::AllowNoAlloc
        );
        // Native rule requires evaluation even if no plugin is interested.
        assert_eq!(
            coord.evaluate_fast_or_skip(ExecutionHookKind::BeforeToolCall, false),
            FastPathOutcome::EvaluateFull
        );

        let rev = coord.set_interested_hooks_mask(ExecutionHookKind::BeforeToolCall.bit());
        assert_eq!(rev, 2);
        assert_eq!(
            coord.evaluate_fast_or_skip(ExecutionHookKind::BeforeToolCall, true),
            FastPathOutcome::EvaluateFull
        );
        assert_eq!(
            coord.evaluate_fast_or_skip(ExecutionHookKind::BeforeFileRead, true),
            FastPathOutcome::AllowNoAlloc
        );
    }

    #[test]
    fn human_authorization_token_enforces_single_use_and_all_bindings() {
        let coord = ExecutionCoordinator::new();
        let req = sample_request(
            ExecutionHookKind::BeforeToolCall,
            ExecutionAction::ToolCall,
            ExecutionCoverage::Cooperative,
            true,
        );
        let policies = vec![ExecutionPolicy::new(
            "p1",
            ExecutionScope::Workspace("prod".into()),
            EnforcementLevel::Mandatory,
            Some(ExecutionCoverage::Cooperative),
        )];
        let rules = vec![ScopedPolicyRule {
            rule_id: "confirm-tool".into(),
            scope_level: PolicyScopeLevel::Workspace,
            scope_id: Some("prod".into()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Confirm,
            reason: "Confirm tool call".into(),
            reason_es: None,
            code: None,
        }];

        let verdict = coord.evaluate(&req, &policies, &rules, None);
        assert_eq!(verdict.decision, ExecutionDecision::Confirm);
        let token = coord
            .issue_authorization_token(&req, &verdict, Duration::from_secs(30))
            .expect("confirm verdict issues token");

        let valid_binding = AuthorizationBinding {
            host_app_id: &req.context.host_app_id,
            action: req.action,
            session_id: &req.session_id,
            actor_id: &req.actor.id,
            scope_target_digest: &req.context.scope_target_digest,
            payload_hash: &req.payload_hash,
            policy_hash: &req.policy_hash,
            protection_protected: req.any_protected,
        };

        // 1. Wrong host_app_id fails without consuming.
        let other_host = HostApplicationId::new("edda");
        assert_eq!(
            token.consume(&AuthorizationBinding {
                host_app_id: &other_host,
                ..valid_binding
            }),
            Err(AuthorizationError::HostMismatch)
        );
        // 2. Wrong action fails without consuming.
        assert_eq!(
            token.consume(&AuthorizationBinding {
                action: ExecutionAction::FileWrite,
                ..valid_binding
            }),
            Err(AuthorizationError::ActionMismatch)
        );
        // 3. Wrong session fails without consuming.
        let other_ses = ExecutionSessionId::new("ses-2");
        assert_eq!(
            token.consume(&AuthorizationBinding {
                session_id: &other_ses,
                ..valid_binding
            }),
            Err(AuthorizationError::SessionMismatch)
        );
        // 4. Wrong actor fails without consuming.
        let other_actor = ActorId::new("agent:other");
        assert_eq!(
            token.consume(&AuthorizationBinding {
                actor_id: &other_actor,
                ..valid_binding
            }),
            Err(AuthorizationError::ActorMismatch)
        );
        // 5. Wrong scope_target_digest fails without consuming.
        let other_digest = ScopeTargetDigest::compute(2, &[]);
        assert_eq!(
            token.consume(&AuthorizationBinding {
                scope_target_digest: &other_digest,
                ..valid_binding
            }),
            Err(AuthorizationError::TargetDigestMismatch)
        );
        // 6. Wrong payload_hash fails without consuming.
        assert_eq!(
            token.consume(&AuthorizationBinding {
                payload_hash: "deadbeef",
                ..valid_binding
            }),
            Err(AuthorizationError::PayloadMismatch)
        );
        // 7. Wrong policy_hash fails without consuming.
        assert_eq!(
            token.consume(&AuthorizationBinding {
                policy_hash: "stale-policy",
                ..valid_binding
            }),
            Err(AuthorizationError::PolicyMismatch)
        );
        // 8. Protection state drift fails without consuming.
        assert_eq!(
            token.consume(&AuthorizationBinding {
                protection_protected: false,
                ..valid_binding
            }),
            Err(AuthorizationError::ProtectionChanged)
        );
        // 9. Expired fails without consuming.
        assert_eq!(
            token.consume_at(&valid_binding, token.expires_at + Duration::from_secs(1)),
            Err(AuthorizationError::Expired)
        );
        assert!(!token.is_consumed());

        // 10. Valid consume succeeds once; replay fails.
        assert_eq!(token.consume(&valid_binding), Ok(()));
        assert!(token.is_consumed());
        assert_eq!(
            token.consume(&valid_binding),
            Err(AuthorizationError::AlreadyConsumed)
        );

        // 11. Revoked token fails even if never consumed.
        let token2 = coord
            .issue_authorization_token(&req, &verdict, Duration::from_secs(30))
            .unwrap();
        token2.revoke();
        assert!(token2.is_revoked());
        assert_eq!(
            token2.consume(&valid_binding),
            Err(AuthorizationError::Revoked)
        );
    }

    #[test]
    fn coverage_minimum_and_downgrade_detection_fail_closed() {
        let coord = ExecutionCoordinator::new();
        let ses_id = ExecutionSessionId::new("ses-cov");
        let reg = coord.coverage_registry();

        assert!(
            reg.update_domain(
                &ses_id,
                CoverageDomain::FileSystem,
                ExecutionCoverage::Enforced,
                "sandbox active"
            )
            .is_some()
        );
        let ev = reg
            .update_domain(
                &ses_id,
                CoverageDomain::FileSystem,
                ExecutionCoverage::Degraded,
                "process escaped",
            )
            .expect("downgrade emits event");
        assert!(ev.transition.is_downgrade);
        assert_eq!(ev.transition.previous, ExecutionCoverage::Enforced);
        assert_eq!(ev.transition.current, ExecutionCoverage::Degraded);
        assert_eq!(reg.drain_events().len(), 2);

        let req = sample_request(
            ExecutionHookKind::BeforeFileWrite,
            ExecutionAction::FileWrite,
            ExecutionCoverage::Degraded,
            true,
        );

        // Mandatory policy requiring Enforced fails closed (Confirm, never Allow).
        let mandatory_policy = vec![ExecutionPolicy::new(
            "fs-enforced",
            ExecutionScope::Session(ses_id.clone()),
            EnforcementLevel::Mandatory,
            Some(ExecutionCoverage::Enforced),
        )];
        let verdict = coord.evaluate(&req, &mandatory_policy, &[], None);
        assert_eq!(verdict.decision, ExecutionDecision::Confirm);
        assert!(verdict.coverage_deficit);

        // HostMandatory policy requiring Enforced denies immediately.
        let host_policy = vec![ExecutionPolicy::new(
            "fs-host-enforced",
            ExecutionScope::Session(ses_id),
            EnforcementLevel::HostMandatory,
            Some(ExecutionCoverage::Enforced),
        )];
        let host_verdict = coord.evaluate(&req, &host_policy, &[], None);
        assert_eq!(host_verdict.decision, ExecutionDecision::Deny);
        assert!(host_verdict.blocked_by_host_mandatory);
    }

    #[test]
    fn after_action_never_blocks_and_external_requests_are_redacted() {
        struct DenyEvaluator;
        impl ExecutionPluginEvaluator for DenyEvaluator {
            fn evaluate_execution_hook(&self, req: &ExecutionRequest) -> Vec<PolicyPluginVerdict> {
                // Secret Shield must have redacted secrets before reaching the evaluator!
                assert!(!req.preview.as_deref().unwrap_or("").contains("1234567890"));
                assert!(!req.resources[0].uri_or_id.contains("1234567890"));
                vec![PolicyPluginVerdict {
                    plugin_id: "p".into(),
                    plugin_name: "P".into(),
                    enforcement: PolicyEnforcement::Mandatory,
                    decision: PolicyDecisionKind::Deny,
                    reason: Some("cannot reverse".into()),
                    code: None,
                    timed_out: false,
                    failed: false,
                }]
            }
        }

        let coord = ExecutionCoordinator::new();
        let req = sample_request(
            ExecutionHookKind::AfterAction,
            ExecutionAction::ToolCall,
            ExecutionCoverage::Observed,
            true,
        );
        let verdict = coord.evaluate(&req, &[], &[], Some(&DenyEvaluator));
        assert_eq!(verdict.decision, ExecutionDecision::Allow);
    }

    #[test]
    fn issue_authorization_token_rejects_mismatched_verdict_bindings() {
        let coord = ExecutionCoordinator::new();
        let req = sample_request(
            ExecutionHookKind::BeforeToolCall,
            ExecutionAction::ToolCall,
            ExecutionCoverage::Cooperative,
            true,
        );
        let rules = vec![ScopedPolicyRule {
            rule_id: "confirm-tool".into(),
            scope_level: PolicyScopeLevel::Workspace,
            scope_id: Some("prod".into()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Confirm,
            reason: "Confirm tool call".into(),
            reason_es: None,
            code: None,
        }];
        let verdict = coord.evaluate(&req, &[], &rules, None);
        assert_eq!(verdict.decision, ExecutionDecision::Confirm);

        // Mismatched request_id
        let mut bad_req_id = verdict.clone();
        bad_req_id.request_id = ExecutionRequestId::next();
        assert_eq!(
            coord
                .issue_authorization_token(&req, &bad_req_id, Duration::from_secs(30))
                .unwrap_err(),
            AuthorizationError::RequestMismatch
        );

        // Mismatched payload_hash
        let mut bad_payload = verdict.clone();
        bad_payload.payload_hash = sha256_hex(b"different-payload");
        assert_eq!(
            coord
                .issue_authorization_token(&req, &bad_payload, Duration::from_secs(30))
                .unwrap_err(),
            AuthorizationError::PayloadMismatch
        );

        // Mismatched policy_hash
        let mut bad_policy = verdict.clone();
        bad_policy.policy_hash = sha256_hex(b"different-policy");
        assert_eq!(
            coord
                .issue_authorization_token(&req, &bad_policy, Duration::from_secs(30))
                .unwrap_err(),
            AuthorizationError::PolicyMismatch
        );

        // Mismatched scope_target_digest
        let mut bad_digest = verdict.clone();
        bad_digest.scope_target_digest = ScopeTargetDigest::compute(99, &[]);
        assert_eq!(
            coord
                .issue_authorization_token(&req, &bad_digest, Duration::from_secs(30))
                .unwrap_err(),
            AuthorizationError::TargetDigestMismatch
        );

        // Matching verdict succeeds
        assert!(
            coord
                .issue_authorization_token(&req, &verdict, Duration::from_secs(30))
                .is_ok()
        );
    }

    #[test]
    fn aggregate_coverage_headline_never_masks_degraded_or_unavailable_with_adapter() {
        // 1. Adapter active (ToolCall=Cooperative) but OS FileSystem/Network Unavailable => Unavailable (never Cooperative).
        let mut adapter_only = SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Observed);
        let _ = adapter_only.update(
            CoverageDomain::ToolCall,
            ExecutionCoverage::Cooperative,
            "adapter",
        );
        let _ = adapter_only.update(
            CoverageDomain::FileSystem,
            ExecutionCoverage::Unavailable,
            "no sandbox",
        );
        let _ = adapter_only.update(
            CoverageDomain::Network,
            ExecutionCoverage::Unavailable,
            "no sandbox",
        );
        let breakdown = aggregate_coverage_headline(&adapter_only);
        assert_eq!(breakdown.headline, ExecutionCoverage::Unavailable);
        assert!(breakdown.has_adapter_masking_risk);
        assert!(
            breakdown
                .unavailable_domains
                .contains(&CoverageDomain::FileSystem)
        );

        // 2. Degraded beats Unavailable, Cooperative, and Enforced.
        let mut degraded = SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Enforced);
        let _ = degraded.update(
            CoverageDomain::ToolCall,
            ExecutionCoverage::Cooperative,
            "adapter",
        );
        let _ = degraded.update(
            CoverageDomain::Network,
            ExecutionCoverage::Unavailable,
            "no netns",
        );
        let _ = degraded.update(
            CoverageDomain::ProcessTree,
            ExecutionCoverage::Degraded,
            "pid mismatch",
        );
        let degraded_breakdown = aggregate_coverage_headline(&degraded);
        assert_eq!(degraded_breakdown.headline, ExecutionCoverage::Degraded);
        assert!(degraded_breakdown.has_adapter_masking_risk);

        // 3. Full OS enforcement with Cooperative ToolCall => Enforced.
        let mut strict = SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Enforced);
        let _ = strict.update(
            CoverageDomain::ToolCall,
            ExecutionCoverage::Cooperative,
            "host+adapter",
        );
        let strict_breakdown = aggregate_coverage_headline(&strict);
        assert_eq!(strict_breakdown.headline, ExecutionCoverage::Enforced);
        assert!(!strict_breakdown.has_adapter_masking_risk);

        // 4. Cooperative network broker + Observed OS domains => Cooperative.
        let mut coop = SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Observed);
        let _ = coop.update(
            CoverageDomain::ToolCall,
            ExecutionCoverage::Cooperative,
            "adapter",
        );
        let coop_breakdown = aggregate_coverage_headline(&coop);
        assert_eq!(coop_breakdown.headline, ExecutionCoverage::Cooperative);
        assert!(!coop_breakdown.has_adapter_masking_risk);
    }

    #[test]
    fn confirmation_revalidation_and_r6_display_metadata_enforce_toctou_and_deny_rules() {
        let coord = ExecutionCoordinator::new();
        let now = Instant::now();
        let req = sample_request(
            ExecutionHookKind::BeforeToolCall,
            ExecutionAction::ToolCall,
            ExecutionCoverage::Cooperative,
            true,
        );
        let rules = vec![ScopedPolicyRule {
            rule_id: "deny-prod".into(),
            scope_level: PolicyScopeLevel::Workspace,
            scope_id: Some("prod".into()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Deny,
            reason: "Production blocked".into(),
            reason_es: None,
            code: Some("prod_deny".into()),
        }];
        let deny_verdict = coord.evaluate(&req, &[], &rules, None);
        let meta = ConfirmationDisplayMetadata::from_request_and_verdict(&req, &deny_verdict, None);
        assert_eq!(meta.decision, ExecutionDecision::Deny);
        assert!(!meta.can_authorize);
        assert!(
            !meta
                .redacted_preview
                .as_deref()
                .unwrap_or("")
                .contains("1234567890")
        );
        assert_eq!(meta.triggering_plugins, vec!["deny-prod".to_owned()]);

        let reval =
            ConfirmationRevalidationSnapshot::from_request(&req, now + Duration::from_secs(30));
        assert_eq!(
            reval.validate_at(
                PolicyEpoch::new(1),
                &req.context.scope_target_digest,
                &req.payload_hash,
                &req.policy_hash,
                req.any_protected,
                now,
            ),
            Ok(())
        );
        assert_eq!(
            reval.validate_at(
                PolicyEpoch::new(2),
                &req.context.scope_target_digest,
                &req.payload_hash,
                &req.policy_hash,
                req.any_protected,
                now,
            ),
            Err(RevalidationError::PolicyEpochChanged {
                expected: 1,
                actual: 2
            })
        );
        assert_eq!(
            reval.validate_at(
                PolicyEpoch::new(1),
                &ScopeTargetDigest::compute(9, &[]),
                &req.payload_hash,
                &req.policy_hash,
                req.any_protected,
                now,
            ),
            Err(RevalidationError::TargetDigestMismatch)
        );
        assert_eq!(
            reval.validate_at(
                PolicyEpoch::new(1),
                &req.context.scope_target_digest,
                &req.payload_hash,
                &req.policy_hash,
                req.any_protected,
                now + Duration::from_secs(31),
            ),
            Err(RevalidationError::Expired)
        );
    }
}
