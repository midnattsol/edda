//! Minimal, reusable headless `Workspace` / `Space` host application demonstrating
//! `edda-security-core`, `edda-plugin-host`, and `edda-exec-runtime` **without** GPUI,
//! Edda's UI/daemon/config, PTYs, tabs, or groups.
//!
//! Models a `Workspace` containing multiple `Agent`s, `Session`s, and `Process`es,
//! isolates all consents, settings, policy overrides, plugin data, and audit logs
//! inside its own `HostAppConfig`, and enforces structured pre-execution gates with
//! single-use `HumanAuthorizationToken`s against `FakeToolExecutor`.

mod space;
mod workspace;

pub use space::*;
pub use workspace::{HeadlessContextProvider, HeadlessWorkspaceHost};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use edda_exec_runtime::audit::{AuditConfig, AuditError, AuditEventKind, AuditLog, AuditRecord};
use edda_exec_runtime::credential_broker::{
    CredentialBroker, CredentialBrokerError, InMemorySecretStore, SecretLease, SecretLeaseRequest,
    SecretRefId,
};
use edda_exec_runtime::fs_mediation::{
    FsAccessKind, FsMediationDecision, FsMediator, FsPolicyConfig,
};
use edda_exec_runtime::process_supervision::{
    ProcessRegistration, ProcessSupervisor, ProcessTransport,
};
use edda_plugin_host::adapters::{
    AdapterBridge, AdapterBridgeHandler, AdapterRegistry, BridgeAuditEvent,
    BridgeConfirmResolution, BridgeHostBackend, HostAdapterBridgeHandler, IssuedAdapterToken,
    ScopedAdapterTokenRegistry, ScopedTokenSpec,
};
use edda_plugin_host::{
    ConsentRecord, HostActionError, HostAppConfig, HostContextProvider, HostPersistedStore,
    PluginCapability, PluginEventBus, PluginHost, PluginHostConfig, PluginHostError,
    PluginNotification, PluginRecordSnapshot, TerminalWriteOutcome,
};
use edda_security_core::execution::{
    AuthorizationBinding, AuthorizationError, CoverageDomain, ExecutionAction, ExecutionCapability,
    ExecutionContext, ExecutionCoordinator, ExecutionCoverage, ExecutionDecision,
    ExecutionEvaluationVerdict, ExecutionHookKind, ExecutionOrigin, ExecutionPluginEvaluator,
    ExecutionPolicy, ExecutionRequest, ExecutionRequestId, ExecutionResource, ExecutionSessionId,
    ExecutionTarget, HumanAuthorizationToken, ResourceKind, SensitivityTier,
    SessionCoverageSnapshot,
};
use edda_security_core::identity::{
    ActorId, ExecutionActor, ExecutionActorKind, ExecutionIdentity,
};
use edda_security_core::policy::ScopedPolicyRule;
use edda_security_core::protection::{
    EffectiveProtection, ProtectionOrigin, ProtectionOverride, ScopeTargetDigest,
    resolve_protection,
};
use edda_security_core::scopes::{
    HostApplicationId, HostCapability, HostContextSnapshot, HostScopeNode, ScopeRef,
};
use serde::{Deserialize, Serialize};

pub const DEFAULT_HEADLESS_APP_ID: &str = "headless-workspace-host";
pub const DEFAULT_TOKEN_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadlessHostError {
    Audit(AuditError),
    Plugin(PluginHostError),
    Credential(CredentialBrokerError),
    Authorization(AuthorizationError),
    Storage(String),
    NotFound(String),
    InvalidState(String),
}

impl fmt::Display for HeadlessHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Audit(err) => write!(f, "audit error: {err}"),
            Self::Plugin(err) => write!(f, "plugin host error: {err}"),
            Self::Credential(err) => write!(f, "credential broker error: {err}"),
            Self::Authorization(err) => write!(f, "authorization error: {err}"),
            Self::Storage(msg) => write!(f, "host store error: {msg}"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::InvalidState(msg) => write!(f, "invalid host state: {msg}"),
        }
    }
}

impl std::error::Error for HeadlessHostError {}

impl From<AuditError> for HeadlessHostError {
    fn from(value: AuditError) -> Self {
        Self::Audit(value)
    }
}

impl From<PluginHostError> for HeadlessHostError {
    fn from(value: PluginHostError) -> Self {
        Self::Plugin(value)
    }
}

impl From<CredentialBrokerError> for HeadlessHostError {
    fn from(value: CredentialBrokerError) -> Self {
        Self::Credential(value)
    }
}

impl From<AuthorizationError> for HeadlessHostError {
    fn from(value: AuthorizationError) -> Self {
        Self::Authorization(value)
    }
}

/// Execution autonomy mode for a headless agent inside a Cynamon `Space` / `Workspace`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentExecutionMode {
    #[default]
    Interactive,
    /// Autonomous background agent: NEVER allowed to self-approve `Confirm` verdicts;
    /// always fails closed with [`HeadlessSubmissionOutcome::RequiresHumanApproval`] /
    /// [`HeadlessHostError::Authorization`].
    Autonomous,
}

/// Simulated agent registered inside a headless [`Workspace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadlessAgent {
    pub agent_id: String,
    pub display_name: String,
    pub protection: EffectiveProtection,
    #[serde(default)]
    pub mode: AgentExecutionMode,
    pub active_session_id: Option<ExecutionSessionId>,
    pub output_buffer: String,
}

/// Simulated execution session attached to a workspace and agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadlessSession {
    pub session_id: ExecutionSessionId,
    pub agent_id: String,
    pub protection: EffectiveProtection,
    pub coverage: SessionCoverageSnapshot,
    pub identity: ExecutionIdentity,
}

/// Simulated child process tracked within a headless workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadlessProcess {
    pub pid: u32,
    pub program: String,
    pub args: Vec<String>,
    pub session_id: ExecutionSessionId,
    pub protection: EffectiveProtection,
}

/// Cynamon-compatible `Space` / `Workspace` model with multiple agents, sessions, and processes
/// and zero terminal/tab/group/window dependencies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workspace {
    pub workspace_id: String,
    pub name: String,
    pub root_dir: PathBuf,
    pub protection: EffectiveProtection,
    pub policy_epoch: u64,
    pub active_agent_id: Option<String>,
    pub agents: BTreeMap<String, HeadlessAgent>,
    pub sessions: BTreeMap<ExecutionSessionId, HeadlessSession>,
    pub processes: BTreeMap<u32, HeadlessProcess>,
}

impl Workspace {
    pub fn new(
        workspace_id: impl Into<String>,
        name: impl Into<String>,
        root_dir: PathBuf,
    ) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            name: name.into(),
            root_dir,
            protection: resolve_protection(
                ProtectionOverride::Protected,
                ProtectionOrigin::WorkspaceRule,
                false,
            ),
            policy_epoch: 1,
            active_agent_id: None,
            agents: BTreeMap::new(),
            sessions: BTreeMap::new(),
            processes: BTreeMap::new(),
        }
    }

    pub fn workspace_scope(&self) -> ScopeRef {
        ScopeRef::workspace(&self.workspace_id)
    }

    pub fn scope_pairs(&self) -> Vec<(ScopeRef, EffectiveProtection)> {
        let mut pairs =
            Vec::with_capacity(1 + self.agents.len() + self.sessions.len() + self.processes.len());
        pairs.push((self.workspace_scope(), self.protection));
        for agent in self.agents.values() {
            pairs.push((ScopeRef::agent(&agent.agent_id), agent.protection));
        }
        for session in self.sessions.values() {
            pairs.push((
                ScopeRef::session(session.session_id.as_str()),
                session.protection,
            ));
        }
        for proc_rec in self.processes.values() {
            pairs.push((ScopeRef::process(proc_rec.pid), proc_rec.protection));
        }
        pairs
    }

    pub fn scope_target_digest(&self) -> ScopeTargetDigest {
        ScopeTargetDigest::compute(self.policy_epoch, &self.scope_pairs())
    }
}

/// Offline simulated executor verifying the final state of mediated tool calls,
/// process spawns, file writes, network requests, and secret leases.
#[derive(Debug, Default, Clone)]
pub struct HeadlessToolExecutor {
    pub files: BTreeMap<String, String>,
    pub cloud_resources: BTreeMap<String, String>,
    pub spawned_processes: Vec<String>,
    pub network_requests: Vec<String>,
    pub issued_secret_refs: Vec<String>,
    pub executed_request_ids: Vec<ExecutionRequestId>,
    pub blocked_request_ids: Vec<ExecutionRequestId>,
}

impl HeadlessToolExecutor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_seed_file(mut self, path: impl Into<String>, content: impl Into<String>) -> Self {
        self.files.insert(path.into(), content.into());
        self
    }

    pub fn with_seed_resource(mut self, id: impl Into<String>, state: impl Into<String>) -> Self {
        self.cloud_resources.insert(id.into(), state.into());
        self
    }

    fn apply(&mut self, spec: &HeadlessActionSpec, req: &ExecutionRequest) {
        match spec {
            HeadlessActionSpec::ToolCall {
                resource_id,
                next_state,
                ..
            } => {
                if let (Some(id), Some(state)) = (resource_id, next_state) {
                    if state == "destroyed" {
                        self.cloud_resources.remove(id);
                    } else {
                        self.cloud_resources.insert(id.clone(), state.clone());
                    }
                }
            }
            HeadlessActionSpec::ProcessSpawn { program, args } => {
                self.spawned_processes
                    .push(format!("{} {}", program, args.join(" ")).trim().to_owned());
            }
            HeadlessActionSpec::FileWrite { path, content } => {
                self.files
                    .insert(path.display().to_string(), content.clone());
            }
            HeadlessActionSpec::NetworkRequest { scheme, host, port } => {
                self.network_requests
                    .push(format!("{scheme}://{host}:{port}"));
            }
            HeadlessActionSpec::SecretAccess { ref_id, .. } => {
                self.issued_secret_refs.push(ref_id.as_str().to_owned());
            }
        }
        self.executed_request_ids.push(req.request_id);
    }
}

/// Structured action payload mediated by [`HeadlessWorkspaceHost`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadlessActionSpec {
    ToolCall {
        tool_name: String,
        command_preview: String,
        resource_id: Option<String>,
        next_state: Option<String>,
    },
    ProcessSpawn {
        program: String,
        args: Vec<String>,
    },
    FileWrite {
        path: PathBuf,
        content: String,
    },
    NetworkRequest {
        scheme: String,
        host: String,
        port: u16,
    },
    SecretAccess {
        ref_id: SecretRefId,
        ttl: Duration,
        single_use: bool,
    },
}

/// Pending human authorization holding a non-serializable single-use [`HumanAuthorizationToken`].
#[derive(Debug)]
pub struct PendingHeadlessAuthorization {
    pub request: ExecutionRequest,
    pub verdict: ExecutionEvaluationVerdict,
    pub spec: HeadlessActionSpec,
    pub token: HumanAuthorizationToken,
}

/// Outcome of submitting a structured action to [`HeadlessWorkspaceHost`].
#[derive(Debug)]
pub enum HeadlessSubmissionOutcome {
    Executed {
        request: ExecutionRequest,
        verdict: ExecutionEvaluationVerdict,
        secret_lease: Option<Arc<SecretLease>>,
    },
    Blocked {
        request: ExecutionRequest,
        verdict: ExecutionEvaluationVerdict,
        reason: String,
    },
    RequiresHumanApproval(Box<PendingHeadlessAuthorization>),
}

impl HeadlessSubmissionOutcome {
    pub const fn was_executed(&self) -> bool {
        matches!(self, Self::Executed { .. })
    }

    pub const fn was_blocked(&self) -> bool {
        matches!(self, Self::Blocked { .. })
    }

    pub const fn requires_human_approval(&self) -> bool {
        matches!(self, Self::RequiresHumanApproval(_))
    }
}
