//! Minimal, reusable headless `Workspace` / `Space` host application demonstrating
//! `edda-security-core`, `edda-plugin-host`, and `edda-exec-runtime` **without** GPUI,
//! Edda's UI/daemon/config, PTYs, tabs, or groups.
//!
//! Models a `Workspace` containing multiple `Agent`s, `Session`s, and `Process`es,
//! isolates all consents, settings, policy overrides, plugin data, and audit logs
//! inside its own `HostAppConfig`, and enforces structured pre-execution gates with
//! single-use `HumanAuthorizationToken`s against `FakeToolExecutor`.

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

struct SharedWorkspaceState {
    app_id: HostApplicationId,
    host_capabilities: Vec<String>,
    workspace: Workspace,
    notifications: Vec<PluginNotification>,
    proposed_inputs: Vec<(ScopeRef, String)>,
    sent_inputs: Vec<(ScopeRef, String)>,
}

/// Host-agnostic [`HostContextProvider`] exposing `Workspace`, `Agent`, `Session`, and `Process`
/// scopes without any Edda window, tab, group, or PTY concepts.
pub struct HeadlessContextProvider {
    state: Arc<Mutex<SharedWorkspaceState>>,
}

impl HeadlessContextProvider {
    fn new(state: Arc<Mutex<SharedWorkspaceState>>) -> Self {
        Self { state }
    }
}

impl HostContextProvider for HeadlessContextProvider {
    fn host_snapshot(&self) -> HostContextSnapshot {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ws = &guard.workspace;
        let ws_scope = ws.workspace_scope();

        let mut snap = HostContextSnapshot::new(
            guard.app_id.clone(),
            guard.host_capabilities.clone(),
            ws.policy_epoch,
        );
        snap.active_scope = ws
            .active_agent_id
            .as_ref()
            .map(ScopeRef::agent)
            .or_else(|| Some(ws_scope.clone()));

        snap.scopes.push(HostScopeNode {
            scope: ws_scope.clone(),
            parent: None,
            label: ws.name.clone(),
            is_active: true,
            protection: ws.protection,
            metadata: BTreeMap::from([("root_dir".to_owned(), ws.root_dir.display().to_string())]),
        });

        for agent in ws.agents.values() {
            snap.scopes.push(HostScopeNode {
                scope: ScopeRef::agent(&agent.agent_id),
                parent: Some(ws_scope.clone()),
                label: agent.display_name.clone(),
                is_active: ws.active_agent_id.as_deref() == Some(agent.agent_id.as_str()),
                protection: agent.protection,
                metadata: BTreeMap::new(),
            });
        }

        for session in ws.sessions.values() {
            snap.scopes.push(HostScopeNode {
                scope: ScopeRef::session(session.session_id.as_str()),
                parent: Some(ScopeRef::agent(&session.agent_id)),
                label: session.session_id.as_str().to_owned(),
                is_active: true,
                protection: session.protection,
                metadata: BTreeMap::from([(
                    "coverage".to_owned(),
                    session.coverage.minimum_coverage().as_str().to_owned(),
                )]),
            });
        }

        for proc_rec in ws.processes.values() {
            snap.scopes.push(HostScopeNode {
                scope: ScopeRef::process(proc_rec.pid),
                parent: Some(ScopeRef::session(proc_rec.session_id.as_str())),
                label: proc_rec.program.clone(),
                is_active: true,
                protection: proc_rec.protection,
                metadata: BTreeMap::new(),
            });
        }

        snap
    }

    fn read_scope_buffer(
        &self,
        scope: &ScopeRef,
        max_lines: usize,
    ) -> Result<String, HostActionError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let agent = guard
            .workspace
            .agents
            .get(&scope.id)
            .ok_or_else(|| HostActionError::NotFound(format!("unknown scope '{scope}'")))?;
        let lines: Vec<&str> = agent.output_buffer.lines().collect();
        let start = lines.len().saturating_sub(max_lines);
        Ok(lines[start..].join("\n"))
    }

    fn send_scope_input(
        &self,
        _plugin_id: &str,
        scope: &ScopeRef,
        text: &str,
        propose_only: bool,
    ) -> Result<TerminalWriteOutcome, HostActionError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let agent = guard
            .workspace
            .agents
            .get(&scope.id)
            .ok_or_else(|| HostActionError::NotFound(format!("unknown scope '{scope}'")))?;
        if agent.protection.protected && !propose_only {
            return Err(HostActionError::ProtectedDenied(format!(
                "scope '{scope}' is protected against direct plugin input"
            )));
        }
        if propose_only {
            guard.proposed_inputs.push((scope.clone(), text.to_owned()));
            Ok(TerminalWriteOutcome::ProposalQueued)
        } else {
            guard.sent_inputs.push((scope.clone(), text.to_owned()));
            Ok(TerminalWriteOutcome::Sent)
        }
    }

    fn notify_ui(&self, notification: PluginNotification) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.notifications.push(notification);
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

/// Minimal, Edda-independent host application wiring `ExecutionCoordinator`,
/// `CoverageRegistry`, `AuditLog`, `FsMediator`, `CredentialBroker`, and `PluginHost`.
pub struct HeadlessWorkspaceHost {
    app_config: HostAppConfig,
    state: Arc<Mutex<SharedWorkspaceState>>,
    context_provider: Arc<HeadlessContextProvider>,
    coordinator: Arc<ExecutionCoordinator>,
    audit_log: Arc<AuditLog>,
    fs_mediator: FsMediator,
    secret_store: Arc<InMemorySecretStore>,
    credential_broker: CredentialBroker,
    plugin_host: PluginHost,
    policies: Mutex<Vec<ExecutionPolicy>>,
    scoped_rules: Mutex<Vec<ScopedPolicyRule>>,
}

impl HeadlessWorkspaceHost {
    pub fn default_capabilities() -> Vec<String> {
        vec![
            HostCapability::WORKSPACE.to_owned(),
            HostCapability::AGENT.to_owned(),
            HostCapability::PROCESS.to_owned(),
            "execution".to_owned(),
        ]
    }

    /// Creates a completely self-contained headless workspace host inside `host_root`,
    /// isolated from Edda's `~/.config/edda` and any other host application stores.
    pub fn new(
        host_root: &Path,
        workspace_id: impl Into<String>,
        workspace_name: impl Into<String>,
        workspace_dir: PathBuf,
    ) -> Result<Self, HeadlessHostError> {
        let app_config = HostAppConfig::isolated_in(
            host_root,
            DEFAULT_HEADLESS_APP_ID,
            "Headless Workspace Host",
            Self::default_capabilities(),
        );
        Self::with_app_config(app_config, workspace_id, workspace_name, workspace_dir)
    }

    pub fn with_app_config(
        app_config: HostAppConfig,
        workspace_id: impl Into<String>,
        workspace_name: impl Into<String>,
        workspace_dir: PathBuf,
    ) -> Result<Self, HeadlessHostError> {
        app_config
            .ensure_dirs()
            .map_err(|e| HeadlessHostError::Storage(format!("create host dirs: {e}")))?;

        let audit_cfg = AuditConfig::new(app_config.audit_dir(), app_config.app_id.clone());
        let audit_log = Arc::new(AuditLog::open(audit_cfg)?);

        let coordinator = Arc::new(ExecutionCoordinator::new());
        let secret_store = Arc::new(InMemorySecretStore::new());
        let credential_broker = CredentialBroker::new(
            app_config.app_id.clone(),
            Arc::clone(&secret_store)
                as Arc<dyn edda_exec_runtime::credential_broker::SecretStoreBackend>,
            Arc::clone(&coordinator),
        )
        .with_audit_log(Arc::clone(&audit_log));

        let fs_mediator = FsMediator::new(FsPolicyConfig {
            allowed_roots: vec![workspace_dir.clone()],
            host_config_dirs: vec![app_config.config_dir.clone()],
            host_data_dirs: vec![app_config.data_root.clone(), app_config.runtime_dir.clone()],
            base_dir: Some(workspace_dir.clone()),
            allow_workspace_writes: true,
            ..FsPolicyConfig::default()
        });

        let workspace = Workspace::new(workspace_id, workspace_name, workspace_dir);
        let state = Arc::new(Mutex::new(SharedWorkspaceState {
            app_id: app_config.app_id.clone(),
            host_capabilities: app_config.host_capabilities.clone(),
            workspace,
            notifications: Vec::new(),
            proposed_inputs: Vec::new(),
            sent_inputs: Vec::new(),
        }));
        let context_provider = Arc::new(HeadlessContextProvider::new(Arc::clone(&state)));

        let plugin_host = PluginHost::with_app_config(app_config.clone());
        plugin_host.set_host_context_provider(
            Arc::clone(&context_provider) as Arc<dyn HostContextProvider>
        );
        plugin_host.set_execution_coordinator(Arc::clone(&coordinator));

        Ok(Self {
            app_config,
            state,
            context_provider,
            coordinator,
            audit_log,
            fs_mediator,
            secret_store,
            credential_broker,
            plugin_host,
            policies: Mutex::new(Vec::new()),
            scoped_rules: Mutex::new(Vec::new()),
        })
    }

    pub fn app_config(&self) -> &HostAppConfig {
        &self.app_config
    }

    pub fn plugin_host(&self) -> &PluginHost {
        &self.plugin_host
    }

    pub fn coordinator(&self) -> &Arc<ExecutionCoordinator> {
        &self.coordinator
    }

    pub fn audit_log(&self) -> &Arc<AuditLog> {
        &self.audit_log
    }

    pub fn fs_mediator(&self) -> &FsMediator {
        &self.fs_mediator
    }

    pub fn secret_store(&self) -> &Arc<InMemorySecretStore> {
        &self.secret_store
    }

    pub fn credential_broker(&self) -> &CredentialBroker {
        &self.credential_broker
    }

    pub fn host_snapshot(&self) -> HostContextSnapshot {
        self.context_provider.host_snapshot()
    }

    pub fn set_policies(&self, policies: Vec<ExecutionPolicy>) {
        let mut guard = self
            .policies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = policies;
    }

    pub fn set_scoped_rules(&self, rules: Vec<ScopedPolicyRule>) {
        let mut guard = self
            .scoped_rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = rules;
    }

    pub fn register_agent(
        &self,
        agent_id: impl Into<String>,
        display_name: impl Into<String>,
        protected: bool,
    ) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = agent_id.into();
        let prot = resolve_protection(
            if protected {
                ProtectionOverride::Protected
            } else {
                ProtectionOverride::Unprotected
            },
            ProtectionOrigin::WorkspaceRule,
            false,
        );
        guard.workspace.agents.insert(
            id.clone(),
            HeadlessAgent {
                agent_id: id.clone(),
                display_name: display_name.into(),
                protection: prot,
                mode: AgentExecutionMode::Interactive,
                active_session_id: None,
                output_buffer: String::new(),
            },
        );
        if guard.workspace.active_agent_id.is_none() {
            guard.workspace.active_agent_id = Some(id);
        }
        guard.workspace.policy_epoch = guard.workspace.policy_epoch.saturating_add(1);
    }

    pub fn start_session(
        &self,
        session_id: impl Into<ExecutionSessionId>,
        agent_id: impl Into<String>,
        coverage: SessionCoverageSnapshot,
    ) -> Result<(), HeadlessHostError> {
        let sid = session_id.into();
        let aid = agent_id.into();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let agent = guard
            .workspace
            .agents
            .get_mut(&aid)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("agent '{aid}'")))?;
        let protection = agent.protection;
        agent.active_session_id = Some(sid.clone());
        guard.workspace.sessions.insert(
            sid.clone(),
            HeadlessSession {
                session_id: sid.clone(),
                agent_id: aid.clone(),
                protection,
                coverage: coverage.clone(),
                identity: ExecutionIdentity::declared(
                    format!("agent:{aid}"),
                    ExecutionActorKind::AgentAdapter,
                ),
            },
        );
        guard.workspace.policy_epoch = guard.workspace.policy_epoch.saturating_add(1);
        self.coordinator
            .coverage_registry()
            .set_session_snapshot(sid, coverage);
        Ok(())
    }

    pub fn register_process(
        &self,
        pid: u32,
        program: impl Into<String>,
        args: Vec<String>,
        session_id: impl Into<ExecutionSessionId>,
    ) -> Result<(), HeadlessHostError> {
        let sid = session_id.into();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ses = guard
            .workspace
            .sessions
            .get(&sid)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("session '{sid}'")))?;
        let protection = ses.protection;
        guard.workspace.processes.insert(
            pid,
            HeadlessProcess {
                pid,
                program: program.into(),
                args,
                session_id: sid,
                protection,
            },
        );
        guard.workspace.policy_epoch = guard.workspace.policy_epoch.saturating_add(1);
        Ok(())
    }

    pub fn update_coverage(
        &self,
        session_id: &ExecutionSessionId,
        domain: CoverageDomain,
        coverage: ExecutionCoverage,
        reason: &str,
    ) {
        if let Some(ev) = self
            .coordinator
            .coverage_registry()
            .update_domain(session_id, domain, coverage, reason)
            && ev.transition.is_downgrade
        {
            let mut rec = AuditRecord::new(
                self.app_config.app_id.clone(),
                AuditEventKind::CoverageDegraded,
            );
            rec.session_id = Some(session_id.clone());
            rec.coverage = Some(coverage);
            rec.reason = Some(reason.to_owned());
            self.audit_log.record(rec);
        }
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(ses) = guard.workspace.sessions.get_mut(session_id) {
            ses.coverage.update(domain, coverage, reason);
        }
    }

    pub fn set_workspace_protection(&self, protected: bool) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.workspace.protection = resolve_protection(
            if protected {
                ProtectionOverride::Protected
            } else {
                ProtectionOverride::Unprotected
            },
            ProtectionOrigin::WorkspaceRule,
            false,
        );
        guard.workspace.policy_epoch = guard.workspace.policy_epoch.saturating_add(1);
    }

    /// Loads persisted consents/settings/overrides from this host's isolated `config_dir`
    /// and reloads plugins from `search_dirs`.
    pub fn reload_plugins_from_store(
        &self,
        search_dirs: Vec<PathBuf>,
        locale: &str,
    ) -> Result<HostPersistedStore, HeadlessHostError> {
        let store = self
            .app_config
            .load_persisted_store()
            .map_err(HeadlessHostError::Storage)?;
        let enabled_plugins: BTreeSet<String> = store.consented_plugins.keys().cloned().collect();
        let policy_overrides = store
            .policy_overrides
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    edda_plugin_host::PluginPolicyOverride {
                        enabled: v.enabled,
                        enforcement: v.enforcement,
                    },
                )
            })
            .collect();

        self.plugin_host.reload(PluginHostConfig {
            search_dirs,
            data_root: Some(self.app_config.plugin_data_dir()),
            locale: locale.to_owned(),
            enabled_plugins,
            consented_plugins: store.consented_plugins.clone(),
            plugin_settings: store.plugin_settings.clone(),
            policy_overrides,
        });
        Ok(store)
    }

    /// Reloads plugins with explicit settings (useful for tests) while preserving this host's
    /// persisted consents from `consents.toml`.
    pub fn reload_plugins_with_settings(
        &self,
        search_dirs: Vec<PathBuf>,
        locale: &str,
        settings: BTreeMap<String, BTreeMap<String, serde_json::Value>>,
    ) -> Result<(), HeadlessHostError> {
        let mut store = self
            .app_config
            .load_persisted_store()
            .map_err(HeadlessHostError::Storage)?;
        store.plugin_settings = settings;
        self.app_config
            .save_persisted_store(&store)
            .map_err(HeadlessHostError::Storage)?;
        self.reload_plugins_from_store(search_dirs, locale)?;
        Ok(())
    }

    /// Approves consent for `plugin_id` strictly within this headless host's isolated store.
    pub fn approve_plugin_consent(
        &self,
        plugin_id: &str,
    ) -> Result<ConsentRecord, HeadlessHostError> {
        let record = self.plugin_host.approve_consent(plugin_id)?;
        let mut store = self
            .app_config
            .load_persisted_store()
            .map_err(HeadlessHostError::Storage)?;
        store
            .consented_plugins
            .insert(plugin_id.to_owned(), record.clone());
        self.app_config
            .save_persisted_store(&store)
            .map_err(HeadlessHostError::Storage)?;
        Ok(record)
    }

    pub fn plugin_snapshots(&self) -> Vec<PluginRecordSnapshot> {
        self.plugin_host.list_plugins()
    }

    pub fn build_execution_request(
        &self,
        session_id: &ExecutionSessionId,
        spec: &HeadlessActionSpec,
    ) -> Result<ExecutionRequest, HeadlessHostError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ws = &guard.workspace;
        let ses = ws
            .sessions
            .get(session_id)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("session '{session_id}'")))?;
        let agent = ws
            .agents
            .get(&ses.agent_id)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("agent '{}'", ses.agent_id)))?;
        let ws_scope = ws.workspace_scope();
        let agent_scope = ScopeRef::agent(&agent.agent_id);
        let ses_scope = ScopeRef::session(ses.session_id.as_str());
        let any_protected =
            ws.protection.protected || agent.protection.protected || ses.protection.protected;
        let digest = ws.scope_target_digest();
        let agent_protection = agent.protection;
        let ses_agent_id = ses.agent_id.clone();
        let ses_identity = ses.identity.clone();
        let snapshot = drop_lock_and_snapshot(&self.context_provider, guard);

        let (hook, action, domain, targets, resources, req_cap, preview) = match spec {
            HeadlessActionSpec::ToolCall {
                tool_name,
                command_preview,
                ..
            } => (
                ExecutionHookKind::BeforeToolCall,
                ExecutionAction::ToolCall,
                CoverageDomain::ToolCall,
                vec![ExecutionTarget::Scope {
                    scope: agent_scope.clone(),
                    protection: agent_protection,
                }],
                vec![ExecutionResource::sanitized(
                    ResourceKind::Tool,
                    tool_name,
                    agent_scope.clone(),
                    SensitivityTier::Protected,
                )],
                Some(ExecutionCapability::InvokeTool),
                Some(command_preview.clone()),
            ),
            HeadlessActionSpec::ProcessSpawn { program, args } => (
                ExecutionHookKind::BeforeProcessSpawn,
                ExecutionAction::ProcessSpawn,
                CoverageDomain::ProcessTree,
                vec![ExecutionTarget::Process {
                    pid: 0,
                    program: program.clone(),
                }],
                vec![ExecutionResource::sanitized(
                    ResourceKind::Process,
                    program,
                    agent_scope.clone(),
                    SensitivityTier::Protected,
                )],
                Some(ExecutionCapability::SpawnProcess),
                Some(format!("{program} {}", args.join(" ")).trim().to_owned()),
            ),
            HeadlessActionSpec::FileWrite { path, .. } => (
                ExecutionHookKind::BeforeFileWrite,
                ExecutionAction::FileWrite,
                CoverageDomain::FileSystem,
                vec![self.fs_mediator.to_execution_target(path)],
                vec![ExecutionResource::sanitized(
                    ResourceKind::File,
                    &path.display().to_string(),
                    ws_scope.clone(),
                    SensitivityTier::Protected,
                )],
                Some(ExecutionCapability::AccessFile),
                Some(format!("write {}", path.display())),
            ),
            HeadlessActionSpec::NetworkRequest { scheme, host, port } => (
                ExecutionHookKind::BeforeNetworkRequest,
                ExecutionAction::NetworkRequest,
                CoverageDomain::Network,
                vec![ExecutionTarget::NetworkEndpoint {
                    host: host.clone(),
                    port: *port,
                    scheme: scheme.clone(),
                }],
                vec![ExecutionResource::sanitized(
                    ResourceKind::NetworkEndpoint,
                    &format!("{scheme}://{host}:{port}"),
                    ws_scope.clone(),
                    SensitivityTier::Confidential,
                )],
                Some(ExecutionCapability::AccessNetwork),
                Some(format!("{scheme}://{host}:{port}")),
            ),
            HeadlessActionSpec::SecretAccess { ref_id, .. } => (
                ExecutionHookKind::BeforeSecretAccess,
                ExecutionAction::SecretAccess,
                CoverageDomain::CredentialAccess,
                vec![ExecutionTarget::SecretRef {
                    ref_id: ref_id.as_str().to_owned(),
                    scope: ws_scope.clone(),
                }],
                vec![ExecutionResource::sanitized(
                    ResourceKind::SecretRef,
                    ref_id.as_str(),
                    ws_scope.clone(),
                    SensitivityTier::Restricted,
                )],
                Some(ExecutionCapability::BrokerSecretRef),
                Some(format!("secret_ref:{}", ref_id.as_str())),
            ),
        };

        let cov_snap = self.coordinator.coverage_registry().snapshot(session_id);
        let observed_coverage = cov_snap.get(domain);
        let (payload_hash, payload_bytes) = match spec {
            HeadlessActionSpec::SecretAccess { ref_id, .. } => {
                let raw = ref_id.as_str().as_bytes();
                (ExecutionRequest::hash_payload(raw), raw.len())
            }
            _ => {
                let payload_str = preview.as_deref().unwrap_or("");
                (
                    ExecutionRequest::hash_payload(payload_str.as_bytes()),
                    payload_str.len(),
                )
            }
        };
        let policy_hash = self.compute_live_policy_hash(&digest.sha256_hex);

        Ok(ExecutionRequest {
            request_id: ExecutionRequestId::next(),
            hook,
            action,
            session_id: session_id.clone(),
            actor: ExecutionActor::new(
                format!("agent:{ses_agent_id}"),
                ExecutionActorKind::AgentAdapter,
            ),
            identity: ses_identity,
            context: ExecutionContext {
                host_app_id: self.app_config.app_id.clone(),
                host_capabilities: self.app_config.host_capabilities.clone(),
                origin: ExecutionOrigin::HeadlessHost,
                scopes: vec![ws_scope, agent_scope.clone(), ses_scope],
                active_scope: Some(agent_scope),
                scope_target_digest: digest,
                policy_epoch: snapshot.policy_epoch,
                snapshot: Some(snapshot),
            },
            targets,
            resources,
            required_capability: req_cap,
            payload_hash,
            payload_bytes,
            preview,
            coverage_domain: domain,
            observed_coverage,
            policy_hash,
            any_protected,
            shell_capable_preexec: true,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        })
    }

    /// Evaluates `spec` through `FsMediator` (for file writes), `ExecutionCoordinator` + active
    /// policy plugins (`PluginHost`), issuing a single-use `HumanAuthorizationToken` if `Confirm`
    /// is required. Never auto-approves `Confirm` verdicts.
    pub fn submit_action(
        &self,
        session_id: &ExecutionSessionId,
        spec: HeadlessActionSpec,
        executor: &mut HeadlessToolExecutor,
    ) -> Result<HeadlessSubmissionOutcome, HeadlessHostError> {
        let req = self.build_execution_request(session_id, &spec)?;

        // Host-mandatory FS boundary check before plugin evaluation.
        if let HeadlessActionSpec::FileWrite { path, .. } = &spec {
            match self.fs_mediator.check_access(path, FsAccessKind::Write) {
                Ok(FsMediationDecision::Denied {
                    reason,
                    host_mandatory,
                    ..
                }) => {
                    let verdict = ExecutionEvaluationVerdict {
                        request_id: req.request_id,
                        decision: ExecutionDecision::Deny,
                        host_decision: ExecutionDecision::Deny,
                        blocked_by_host_mandatory: host_mandatory,
                        coverage_at_eval: req.observed_coverage,
                        coverage_deficit: false,
                        reasons: Vec::new(),
                        scope_target_digest: req.context.scope_target_digest.clone(),
                        payload_hash: req.payload_hash.clone(),
                        policy_hash: req.policy_hash.clone(),
                    };
                    executor.blocked_request_ids.push(req.request_id);
                    self.record_audit(
                        &req,
                        ExecutionDecision::Deny,
                        Some(&reason),
                        "fs_mediator_denied",
                    );
                    return Ok(HeadlessSubmissionOutcome::Blocked {
                        request: req,
                        verdict,
                        reason,
                    });
                }
                Err(err) => {
                    let reason = err.to_string();
                    let verdict = ExecutionEvaluationVerdict {
                        request_id: req.request_id,
                        decision: ExecutionDecision::Deny,
                        host_decision: ExecutionDecision::Deny,
                        blocked_by_host_mandatory: true,
                        coverage_at_eval: req.observed_coverage,
                        coverage_deficit: false,
                        reasons: Vec::new(),
                        scope_target_digest: req.context.scope_target_digest.clone(),
                        payload_hash: req.payload_hash.clone(),
                        policy_hash: req.policy_hash.clone(),
                    };
                    executor.blocked_request_ids.push(req.request_id);
                    self.record_audit(
                        &req,
                        ExecutionDecision::Deny,
                        Some(&reason),
                        "fs_mediator_error",
                    );
                    return Ok(HeadlessSubmissionOutcome::Blocked {
                        request: req,
                        verdict,
                        reason,
                    });
                }
                Ok(
                    FsMediationDecision::Allowed { .. }
                    | FsMediationDecision::RequiresConfirmation { .. },
                ) => {}
            }
        }

        let policies = self
            .policies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let rules = self
            .scoped_rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();

        let verdict = self
            .coordinator
            .evaluate(&req, &policies, &rules, Some(&self.plugin_host));

        match verdict.decision {
            ExecutionDecision::Deny => {
                let reason = verdict
                    .reasons
                    .first()
                    .map(|r| r.reason.clone())
                    .unwrap_or_else(|| "Denied by security policy".to_owned());
                executor.blocked_request_ids.push(req.request_id);
                self.record_audit(
                    &req,
                    ExecutionDecision::Deny,
                    Some(&reason),
                    "execution_denied",
                );
                Ok(HeadlessSubmissionOutcome::Blocked {
                    request: req,
                    verdict,
                    reason,
                })
            }
            ExecutionDecision::Confirm => {
                let token = self.coordinator.issue_authorization_token(
                    &req,
                    &verdict,
                    DEFAULT_TOKEN_TTL,
                )?;
                let mut rec = AuditRecord::new(
                    self.app_config.app_id.clone(),
                    AuditEventKind::AuthorizationIssued,
                );
                rec.session_id = Some(req.session_id.clone());
                rec.actor_id = Some(req.actor.id.clone());
                rec.hook = Some(req.hook);
                rec.action = Some(req.action);
                rec.decision = Some(ExecutionDecision::Confirm);
                rec.coverage = Some(req.observed_coverage);
                rec.target_summary = req.preview.clone();
                rec.outcome_code = Some("authorization_pending_human".to_owned());
                self.audit_log.record(rec);
                Ok(HeadlessSubmissionOutcome::RequiresHumanApproval(Box::new(
                    PendingHeadlessAuthorization {
                        request: req,
                        verdict,
                        spec,
                        token,
                    },
                )))
            }
            ExecutionDecision::Allow => {
                if let HeadlessActionSpec::SecretAccess { .. } = &spec {
                    let token = self.coordinator.issue_authorization_token(
                        &req,
                        &ExecutionEvaluationVerdict {
                            decision: ExecutionDecision::Confirm,
                            ..verdict.clone()
                        },
                        DEFAULT_TOKEN_TTL,
                    )?;
                    return Ok(HeadlessSubmissionOutcome::RequiresHumanApproval(Box::new(
                        PendingHeadlessAuthorization {
                            request: req,
                            verdict: ExecutionEvaluationVerdict {
                                decision: ExecutionDecision::Confirm,
                                ..verdict
                            },
                            spec,
                            token,
                        },
                    )));
                }

                executor.apply(&spec, &req);
                self.record_audit(&req, ExecutionDecision::Allow, None, "execution_allowed");
                self.emit_after_action(&req, ExecutionDecision::Allow, true, "execution_allowed");
                Ok(HeadlessSubmissionOutcome::Executed {
                    request: req,
                    verdict,
                    secret_lease: None,
                })
            }
        }
    }

    /// Revalidates live host state (`scope_target_digest`, `any_protected`, `policy_hash`,
    /// session/actor/payload bindings) and atomically consumes `pending.token` before executing.
    pub fn approve_and_execute(
        &self,
        pending: &PendingHeadlessAuthorization,
        executor: &mut HeadlessToolExecutor,
    ) -> Result<Option<Arc<SecretLease>>, HeadlessHostError> {
        let live_req = self.build_execution_request(&pending.request.session_id, &pending.spec)?;
        let lease = if let HeadlessActionSpec::SecretAccess {
            ref_id,
            ttl,
            single_use,
        } = &pending.spec
        {
            let lease_req = SecretLeaseRequest {
                ref_id: ref_id.clone(),
                session_id: live_req.session_id.clone(),
                actor: live_req.actor.clone(),
                identity: live_req.identity.clone(),
                context: live_req.context.clone(),
                scope: self.workspace_scope(),
                sensitivity: SensitivityTier::Restricted,
                observed_coverage: live_req.observed_coverage,
                policy_hash: live_req.policy_hash.clone(),
                any_protected: live_req.any_protected,
                ttl: *ttl,
                single_use: *single_use,
            };
            let policies = self
                .policies
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let rules = self
                .scoped_rules
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let lease = self.credential_broker.request_secret_lease(
                &lease_req,
                &policies,
                &rules,
                Some(&self.plugin_host),
                Some(&pending.token),
            )?;
            Some(lease)
        } else {
            let binding = AuthorizationBinding {
                host_app_id: &self.app_config.app_id,
                action: live_req.action,
                session_id: &live_req.session_id,
                actor_id: &live_req.actor.id,
                scope_target_digest: &live_req.context.scope_target_digest,
                payload_hash: &live_req.payload_hash,
                policy_hash: &live_req.policy_hash,
                protection_protected: live_req.any_protected,
            };
            if let Err(err) = pending.token.consume(&binding) {
                let mut rec = AuditRecord::new(
                    self.app_config.app_id.clone(),
                    AuditEventKind::AuthorizationRejected,
                );
                rec.session_id = Some(live_req.session_id.clone());
                rec.actor_id = Some(live_req.actor.id.clone());
                rec.hook = Some(live_req.hook);
                rec.action = Some(live_req.action);
                rec.decision = Some(ExecutionDecision::Deny);
                rec.coverage = Some(live_req.observed_coverage);
                rec.target_summary = live_req.preview.clone();
                rec.reason = Some(err.to_string());
                rec.outcome_code = Some("human_authorization_rejected".to_owned());
                self.audit_log.record(rec);
                return Err(HeadlessHostError::Authorization(err));
            }
            None
        };

        executor.apply(&pending.spec, &live_req);

        let mut rec = AuditRecord::new(
            self.app_config.app_id.clone(),
            AuditEventKind::AuthorizationConsumed,
        );
        rec.session_id = Some(live_req.session_id.clone());
        rec.actor_id = Some(live_req.actor.id.clone());
        rec.hook = Some(live_req.hook);
        rec.action = Some(live_req.action);
        rec.decision = Some(ExecutionDecision::Confirm);
        rec.coverage = Some(live_req.observed_coverage);
        rec.target_summary = live_req.preview.clone();
        rec.outcome_code = Some("human_authorization_consumed".to_owned());
        self.audit_log.record(rec);

        self.emit_after_action(
            &live_req,
            ExecutionDecision::Confirm,
            true,
            "human_authorization_consumed",
        );

        Ok(lease)
    }

    fn compute_live_policy_hash(&self, scope_digest_hex: &str) -> String {
        let policies = self
            .policies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let rules = self
            .scoped_rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let payload = serde_json::json!({
            "scope_digest": scope_digest_hex,
            "plugin_epoch": self.plugin_host.policy_epoch(),
            "coord_rev": self.coordinator.policy_revision(),
            "policies": policies,
            "rules": rules,
        });
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        edda_security_core::protection::sha256_hex(&bytes)
    }

    pub fn reject_pending(&self, pending: &PendingHeadlessAuthorization, reason: &str) {
        pending.token.revoke();
        let mut rec = AuditRecord::new(
            self.app_config.app_id.clone(),
            AuditEventKind::AuthorizationRejected,
        );
        rec.session_id = Some(pending.request.session_id.clone());
        rec.actor_id = Some(pending.request.actor.id.clone());
        rec.hook = Some(pending.request.hook);
        rec.action = Some(pending.request.action);
        rec.decision = Some(ExecutionDecision::Deny);
        rec.reason = Some(reason.to_owned());
        rec.outcome_code = Some("human_authorization_rejected".to_owned());
        self.audit_log.record(rec);
    }

    fn workspace_scope(&self) -> ScopeRef {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.workspace.workspace_scope()
    }

    fn record_audit(
        &self,
        req: &ExecutionRequest,
        decision: ExecutionDecision,
        reason: Option<&str>,
        code: &str,
    ) {
        let mut rec = AuditRecord::new(
            self.app_config.app_id.clone(),
            AuditEventKind::ExecutionEvaluated,
        );
        rec.session_id = Some(req.session_id.clone());
        rec.scope = req.context.active_scope.clone();
        rec.actor_id = Some(req.actor.id.clone());
        rec.actor_kind = Some(req.actor.kind);
        rec.hook = Some(req.hook);
        rec.action = Some(req.action);
        rec.decision = Some(decision);
        rec.coverage = Some(req.observed_coverage);
        rec.target_summary = req.preview.clone();
        rec.reason = reason.map(str::to_owned);
        rec.outcome_code = Some(code.to_owned());
        self.audit_log.record(rec);
    }

    fn emit_after_action(
        &self,
        original_req: &ExecutionRequest,
        decision: ExecutionDecision,
        executed: bool,
        outcome_code: &str,
    ) {
        let mut after_req = original_req.clone();
        after_req.request_id = ExecutionRequestId::next();
        after_req.hook = ExecutionHookKind::AfterAction;
        let _ = self
            .coordinator
            .evaluate(&after_req, &[], &[], Some(&self.plugin_host));

        let mut rec = AuditRecord::new(
            self.app_config.app_id.clone(),
            AuditEventKind::ExecutionEvaluated,
        );
        rec.session_id = Some(original_req.session_id.clone());
        rec.actor_id = Some(ActorId::new(original_req.actor.id.as_str()));
        rec.hook = Some(ExecutionHookKind::AfterAction);
        rec.action = Some(original_req.action);
        rec.decision = Some(decision);
        rec.coverage = Some(original_req.observed_coverage);
        rec.outcome_code = Some(outcome_code.to_owned());
        rec.metadata
            .insert("executed".to_owned(), executed.to_string());
        self.audit_log.record(rec);
    }

    pub fn shutdown(&self) {
        self.plugin_host.shutdown_all();
        let _ = self.audit_log.flush();
        self.audit_log.shutdown();
    }
}

/// Per-Workspace configuration inside a Cynamon-style [`HeadlessSpaceHost`].
#[derive(Debug, Clone)]
pub struct SpaceWorkspaceSpec {
    pub workspace_id: String,
    pub name: String,
    pub root_dir: PathBuf,
    pub protected: bool,
    pub policies: Vec<ExecutionPolicy>,
    pub scoped_rules: Vec<ScopedPolicyRule>,
}

/// Multi-step workflow step executed within a Cynamon [`HeadlessSpaceHost`].
#[derive(Debug, Clone)]
pub struct SpaceWorkflowStep {
    pub step_id: String,
    pub session_id: ExecutionSessionId,
    pub spec: HeadlessActionSpec,
}

/// Outcome of executing a multi-step workflow across agents/workspaces in a [`HeadlessSpaceHost`].
#[derive(Debug)]
pub struct SpaceWorkflowResult {
    pub completed_steps: Vec<String>,
    pub halted_at_step: Option<String>,
    pub halted_outcome: Option<HeadlessSubmissionOutcome>,
}

/// Synthetic Agent Client Protocol (ACP) envelope routed into a [`HeadlessSpaceHost`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticAcpRequest {
    pub request_id: String,
    pub workspace_id: String,
    pub session_id: ExecutionSessionId,
    pub agent_id: String,
    pub method: String,
    pub tool_name: String,
    pub preview: String,
    pub resource_id: Option<String>,
    pub next_state: Option<String>,
}

/// Host-specific human confirmation callback owned by Cynamon's `Space` host (independent
/// of Edda's GPUI modal).
pub type SpaceHumanConfirmHandler =
    Arc<dyn Fn(&ExecutionRequest, &ExecutionEvaluationVerdict) -> bool + Send + Sync + 'static>;

struct SpaceWorkspaceEntry {
    workspace: Workspace,
    fs_mediator: FsMediator,
    policies: Vec<ExecutionPolicy>,
    scoped_rules: Vec<ScopedPolicyRule>,
}

struct SpaceSharedState {
    app_id: HostApplicationId,
    host_capabilities: Vec<String>,
    space_id: String,
    space_name: String,
    policy_epoch: u64,
    active_workspace_id: Option<String>,
    workspaces: BTreeMap<String, SpaceWorkspaceEntry>,
    session_to_workspace: BTreeMap<ExecutionSessionId, String>,
    notifications: Vec<PluginNotification>,
    proposed_inputs: Vec<(ScopeRef, String)>,
    sent_inputs: Vec<(ScopeRef, String)>,
}

/// Host-agnostic [`HostContextProvider`] exposing Cynamon's `Space -> Workspace -> Agent -> Session -> Process`
/// hierarchy without any Edda window, tab, group, or PTY dependencies.
pub struct HeadlessSpaceContextProvider {
    state: Arc<Mutex<SpaceSharedState>>,
}

impl HostContextProvider for HeadlessSpaceContextProvider {
    fn host_snapshot(&self) -> HostContextSnapshot {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let space_scope = ScopeRef::custom("space", &guard.space_id);
        let mut snap = HostContextSnapshot::new(
            guard.app_id.clone(),
            guard.host_capabilities.clone(),
            guard.policy_epoch,
        );
        snap.active_scope = guard
            .active_workspace_id
            .as_ref()
            .map(ScopeRef::workspace)
            .or_else(|| Some(space_scope.clone()));

        let any_ws_prot = guard
            .workspaces
            .values()
            .any(|w| w.workspace.protection.protected);
        snap.scopes.push(HostScopeNode {
            scope: space_scope.clone(),
            parent: None,
            label: guard.space_name.clone(),
            is_active: true,
            protection: resolve_protection(
                if any_ws_prot {
                    ProtectionOverride::Protected
                } else {
                    ProtectionOverride::Inherit
                },
                ProtectionOrigin::WorkspaceRule,
                false,
            ),
            metadata: BTreeMap::from([("kind".to_owned(), "cynamon_space".to_owned())]),
        });

        for entry in guard.workspaces.values() {
            let ws = &entry.workspace;
            let ws_scope = ws.workspace_scope();
            snap.scopes.push(HostScopeNode {
                scope: ws_scope.clone(),
                parent: Some(space_scope.clone()),
                label: ws.name.clone(),
                is_active: guard.active_workspace_id.as_deref() == Some(ws.workspace_id.as_str()),
                protection: ws.protection,
                metadata: BTreeMap::from([(
                    "root_dir".to_owned(),
                    ws.root_dir.display().to_string(),
                )]),
            });
            for agent in ws.agents.values() {
                snap.scopes.push(HostScopeNode {
                    scope: ScopeRef::agent(&agent.agent_id),
                    parent: Some(ws_scope.clone()),
                    label: agent.display_name.clone(),
                    is_active: ws.active_agent_id.as_deref() == Some(agent.agent_id.as_str()),
                    protection: agent.protection,
                    metadata: BTreeMap::from([(
                        "mode".to_owned(),
                        match agent.mode {
                            AgentExecutionMode::Interactive => "interactive".to_owned(),
                            AgentExecutionMode::Autonomous => "autonomous".to_owned(),
                        },
                    )]),
                });
            }
            for ses in ws.sessions.values() {
                snap.scopes.push(HostScopeNode {
                    scope: ScopeRef::session(ses.session_id.as_str()),
                    parent: Some(ScopeRef::agent(&ses.agent_id)),
                    label: ses.session_id.as_str().to_owned(),
                    is_active: true,
                    protection: ses.protection,
                    metadata: BTreeMap::from([(
                        "coverage".to_owned(),
                        ses.coverage.minimum_coverage().as_str().to_owned(),
                    )]),
                });
            }
            for proc_rec in ws.processes.values() {
                snap.scopes.push(HostScopeNode {
                    scope: ScopeRef::process(proc_rec.pid),
                    parent: Some(ScopeRef::session(proc_rec.session_id.as_str())),
                    label: proc_rec.program.clone(),
                    is_active: true,
                    protection: proc_rec.protection,
                    metadata: BTreeMap::new(),
                });
            }
        }
        snap
    }

    fn read_scope_buffer(
        &self,
        scope: &ScopeRef,
        max_lines: usize,
    ) -> Result<String, HostActionError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for entry in guard.workspaces.values() {
            if let Some(agent) = entry.workspace.agents.get(&scope.id) {
                let lines: Vec<&str> = agent.output_buffer.lines().collect();
                let start = lines.len().saturating_sub(max_lines);
                return Ok(lines[start..].join("\n"));
            }
        }
        Err(HostActionError::NotFound(format!(
            "unknown scope '{scope}'"
        )))
    }

    fn send_scope_input(
        &self,
        _plugin_id: &str,
        scope: &ScopeRef,
        text: &str,
        propose_only: bool,
    ) -> Result<TerminalWriteOutcome, HostActionError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut protected = None;
        for entry in guard.workspaces.values() {
            if let Some(agent) = entry.workspace.agents.get(&scope.id) {
                protected =
                    Some(agent.protection.protected || entry.workspace.protection.protected);
                break;
            }
        }
        let Some(is_protected) = protected else {
            return Err(HostActionError::NotFound(format!(
                "unknown scope '{scope}'"
            )));
        };
        if is_protected && !propose_only {
            return Err(HostActionError::ProtectedDenied(format!(
                "scope '{scope}' is protected against direct plugin input"
            )));
        }
        if propose_only {
            guard.proposed_inputs.push((scope.clone(), text.to_owned()));
            Ok(TerminalWriteOutcome::ProposalQueued)
        } else {
            guard.sent_inputs.push((scope.clone(), text.to_owned()));
            Ok(TerminalWriteOutcome::Sent)
        }
    }

    fn notify_ui(&self, notification: PluginNotification) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.notifications.push(notification);
    }
}

struct SpaceBridgeBackend {
    app_config: HostAppConfig,
    state: Arc<Mutex<SpaceSharedState>>,
    context_provider: Arc<HeadlessSpaceContextProvider>,
    coordinator: Arc<ExecutionCoordinator>,
    plugin_host: Arc<PluginHost>,
    audit_log: Arc<AuditLog>,
    global_policies: Arc<Mutex<Vec<ExecutionPolicy>>>,
    global_rules: Arc<Mutex<Vec<ScopedPolicyRule>>>,
    consented_adapters: Arc<Mutex<BTreeSet<String>>>,
}

impl BridgeHostBackend for SpaceBridgeBackend {
    fn host_app_config(&self) -> &HostAppConfig {
        &self.app_config
    }

    fn coordinator(&self) -> Arc<ExecutionCoordinator> {
        Arc::clone(&self.coordinator)
    }

    fn adapter_registry(&self) -> &AdapterRegistry {
        self.plugin_host.adapters()
    }

    fn event_bus(&self) -> &PluginEventBus {
        PluginHost::event_bus(self.plugin_host.as_ref())
    }

    fn host_snapshot(&self) -> HostContextSnapshot {
        self.context_provider.host_snapshot()
    }

    fn plugin_evaluator(&self) -> Option<&dyn ExecutionPluginEvaluator> {
        Some(self.plugin_host.as_ref() as &dyn ExecutionPluginEvaluator)
    }

    fn collect_policies_and_rules(
        &self,
        req: &ExecutionRequest,
    ) -> (Vec<ExecutionPolicy>, Vec<ScopedPolicyRule>) {
        let mut policies = self
            .global_policies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut rules = self
            .global_rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(ws_id) = guard.session_to_workspace.get(&req.session_id)
            && let Some(entry) = guard.workspaces.get(ws_id)
        {
            policies.extend(entry.policies.clone());
            rules.extend(entry.scoped_rules.clone());
        }
        (policies, rules)
    }

    fn is_adapter_consented(&self, adapter_id: &str) -> bool {
        self.consented_adapters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(adapter_id.trim())
    }

    fn handle_confirm(
        &self,
        _req: &ExecutionRequest,
        _verdict: &ExecutionEvaluationVerdict,
    ) -> BridgeConfirmResolution {
        // Headless / autonomous Cynamon Space adapter bridge never self-approves Confirm.
        BridgeConfirmResolution::FailClosed {
            reason: Some("headless space requires explicit human confirmation".to_owned()),
        }
    }

    fn on_bridge_audit(&self, event: BridgeAuditEvent<'_>) {
        let app_id = self.app_config.app_id.clone();
        let rec = match event {
            BridgeAuditEvent::AdapterRegistered {
                adapter_id,
                decision,
                coverage,
                reason,
                ..
            } => {
                let mut r = AuditRecord::new(
                    app_id,
                    if decision == ExecutionDecision::Allow {
                        AuditEventKind::Custom("space_adapter_registered".to_owned())
                    } else {
                        AuditEventKind::AuthorizationRejected
                    },
                );
                r.actor_id = Some(ActorId::new(format!("adapter:{adapter_id}")));
                r.decision = Some(decision);
                r.coverage = Some(coverage);
                r.reason = reason.map(str::to_owned);
                r
            }
            BridgeAuditEvent::ExecutionEvaluated {
                request,
                decision,
                coverage,
                reason,
                outcome_code,
                ..
            } => {
                let mut r = AuditRecord::new(app_id, AuditEventKind::ExecutionEvaluated);
                r.session_id = Some(request.session_id.clone());
                r.actor_id = Some(request.actor.id.clone());
                r.hook = Some(request.hook);
                r.action = Some(request.action);
                r.decision = Some(decision);
                r.coverage = Some(coverage);
                r.target_summary = request.preview.clone();
                r.reason = reason.map(str::to_owned);
                r.outcome_code = outcome_code.map(str::to_owned);
                r
            }
            BridgeAuditEvent::AuthRejected {
                adapter_id,
                session_id,
                method,
                reason,
                ..
            } => {
                let mut r = AuditRecord::new(app_id, AuditEventKind::AuthorizationRejected);
                r.session_id = session_id.cloned();
                r.actor_id = adapter_id.map(|id| ActorId::new(format!("adapter:{id}")));
                r.decision = Some(ExecutionDecision::Deny);
                r.outcome_code = Some(method.to_owned());
                r.reason = Some(reason.to_owned());
                r
            }
            _ => return,
        };
        let _ = self.audit_log.record(rec.redacted());
    }
}

/// Complete Cynamon-compatible multi-workspace `Space` host proving 100% decoupled reuse
/// of `edda-security-core`, `edda-plugin-host`, and `edda-exec-runtime` without GPUI,
/// Edda config, PTYs, or `tokio`.
pub struct HeadlessSpaceHost {
    app_config: HostAppConfig,
    state: Arc<Mutex<SpaceSharedState>>,
    context_provider: Arc<HeadlessSpaceContextProvider>,
    coordinator: Arc<ExecutionCoordinator>,
    audit_log: Arc<AuditLog>,
    secret_store: Arc<InMemorySecretStore>,
    credential_broker: CredentialBroker,
    plugin_host: Arc<PluginHost>,
    process_supervisor: Arc<ProcessSupervisor>,
    global_policies: Arc<Mutex<Vec<ExecutionPolicy>>>,
    global_rules: Arc<Mutex<Vec<ScopedPolicyRule>>>,
    consented_adapters: Arc<Mutex<BTreeSet<String>>>,
    token_registry: Arc<ScopedAdapterTokenRegistry>,
    adapter_bridge: Mutex<Option<AdapterBridge>>,
    confirm_handler: Mutex<Option<SpaceHumanConfirmHandler>>,
}

struct PreparedSpaceExecution {
    req: ExecutionRequest,
    ws_id: String,
    agent_mode: AgentExecutionMode,
    policies: Vec<ExecutionPolicy>,
    rules: Vec<ScopedPolicyRule>,
}

impl HeadlessSpaceHost {
    pub fn default_capabilities() -> Vec<String> {
        vec![
            "space".to_owned(),
            HostCapability::WORKSPACE.to_owned(),
            HostCapability::AGENT.to_owned(),
            HostCapability::PROCESS.to_owned(),
            "workflow".to_owned(),
            "acp".to_owned(),
        ]
    }

    pub fn new(
        host_root: &Path,
        app_id: impl Into<String>,
        space_id: impl Into<String>,
        space_name: impl Into<String>,
    ) -> Result<Self, HeadlessHostError> {
        let app_id_str = app_id.into();
        let app_config = HostAppConfig::isolated_in(
            host_root,
            app_id_str.clone(),
            "Cynamon Space Host",
            Self::default_capabilities(),
        );
        app_config
            .ensure_dirs()
            .map_err(|e| HeadlessHostError::Storage(format!("create space dirs: {e}")))?;

        let audit_cfg = AuditConfig::new(app_config.audit_dir(), app_config.app_id.clone());
        let audit_log = Arc::new(AuditLog::open(audit_cfg)?);
        let coordinator = Arc::new(ExecutionCoordinator::new());
        let secret_store = Arc::new(InMemorySecretStore::new());
        let credential_broker = CredentialBroker::new(
            app_config.app_id.clone(),
            Arc::clone(&secret_store)
                as Arc<dyn edda_exec_runtime::credential_broker::SecretStoreBackend>,
            Arc::clone(&coordinator),
        )
        .with_audit_log(Arc::clone(&audit_log));

        let process_supervisor = ProcessSupervisor::new(app_config.app_id.clone())
            .map_err(|e| HeadlessHostError::InvalidState(format!("process supervisor: {e}")))?;
        process_supervisor.attach_audit_log(Arc::clone(&audit_log));
        process_supervisor.attach_coverage_registry(coordinator.shared_coverage_registry());
        let process_supervisor = Arc::new(process_supervisor);

        let state = Arc::new(Mutex::new(SpaceSharedState {
            app_id: app_config.app_id.clone(),
            host_capabilities: app_config.host_capabilities.clone(),
            space_id: space_id.into(),
            space_name: space_name.into(),
            policy_epoch: 1,
            active_workspace_id: None,
            workspaces: BTreeMap::new(),
            session_to_workspace: BTreeMap::new(),
            notifications: Vec::new(),
            proposed_inputs: Vec::new(),
            sent_inputs: Vec::new(),
        }));
        let context_provider = Arc::new(HeadlessSpaceContextProvider {
            state: Arc::clone(&state),
        });
        let plugin_host = Arc::new(PluginHost::with_app_config(app_config.clone()));
        plugin_host.set_host_context_provider(
            Arc::clone(&context_provider) as Arc<dyn HostContextProvider>
        );
        plugin_host.set_execution_coordinator(Arc::clone(&coordinator));

        Ok(Self {
            app_config,
            state,
            context_provider,
            coordinator,
            audit_log,
            secret_store,
            credential_broker,
            plugin_host,
            process_supervisor,
            global_policies: Arc::new(Mutex::new(Vec::new())),
            global_rules: Arc::new(Mutex::new(Vec::new())),
            consented_adapters: Arc::new(Mutex::new(BTreeSet::new())),
            token_registry: Arc::new(ScopedAdapterTokenRegistry::new()),
            adapter_bridge: Mutex::new(None),
            confirm_handler: Mutex::new(None),
        })
    }

    pub fn app_config(&self) -> &HostAppConfig {
        &self.app_config
    }

    pub fn plugin_host(&self) -> &Arc<PluginHost> {
        &self.plugin_host
    }

    pub fn coordinator(&self) -> &Arc<ExecutionCoordinator> {
        &self.coordinator
    }

    pub fn audit_log(&self) -> &Arc<AuditLog> {
        &self.audit_log
    }

    pub fn secret_store(&self) -> &Arc<InMemorySecretStore> {
        &self.secret_store
    }

    pub fn credential_broker(&self) -> &CredentialBroker {
        &self.credential_broker
    }

    pub fn process_supervisor(&self) -> &Arc<ProcessSupervisor> {
        &self.process_supervisor
    }

    pub fn host_snapshot(&self) -> HostContextSnapshot {
        self.context_provider.host_snapshot()
    }

    pub fn set_global_policies(&self, policies: Vec<ExecutionPolicy>) {
        *self
            .global_policies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = policies;
    }

    pub fn set_global_rules(&self, rules: Vec<ScopedPolicyRule>) {
        *self
            .global_rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = rules;
    }

    pub fn set_human_confirm_handler(&self, handler: Option<SpaceHumanConfirmHandler>) {
        *self
            .confirm_handler
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = handler;
    }

    pub fn add_workspace(&self, spec: SpaceWorkspaceSpec) -> Result<(), HeadlessHostError> {
        std::fs::create_dir_all(&spec.root_dir)
            .map_err(|e| HeadlessHostError::Storage(format!("create workspace dir: {e}")))?;
        let mut ws = Workspace::new(&spec.workspace_id, &spec.name, spec.root_dir.clone());
        ws.protection = resolve_protection(
            if spec.protected {
                ProtectionOverride::Protected
            } else {
                ProtectionOverride::Unprotected
            },
            ProtectionOrigin::WorkspaceRule,
            false,
        );
        let fs_mediator = FsMediator::new(FsPolicyConfig {
            allowed_roots: vec![spec.root_dir],
            host_config_dirs: vec![self.app_config.config_dir.clone()],
            host_data_dirs: vec![
                self.app_config.data_root.clone(),
                self.app_config.runtime_dir.clone(),
            ],
            base_dir: Some(ws.root_dir.clone()),
            allow_workspace_writes: true,
            ..FsPolicyConfig::default()
        });
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.active_workspace_id.is_none() {
            guard.active_workspace_id = Some(spec.workspace_id.clone());
        }
        guard.workspaces.insert(
            spec.workspace_id,
            SpaceWorkspaceEntry {
                workspace: ws,
                fs_mediator,
                policies: spec.policies,
                scoped_rules: spec.scoped_rules,
            },
        );
        guard.policy_epoch = guard.policy_epoch.saturating_add(1);
        Ok(())
    }

    pub fn register_agent_in_workspace(
        &self,
        workspace_id: &str,
        agent_id: impl Into<String>,
        display_name: impl Into<String>,
        protected: bool,
        mode: AgentExecutionMode,
    ) -> Result<(), HeadlessHostError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard
            .workspaces
            .get_mut(workspace_id)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("workspace '{workspace_id}'")))?;
        let aid = agent_id.into();
        let prot = resolve_protection(
            if protected {
                ProtectionOverride::Protected
            } else {
                ProtectionOverride::Unprotected
            },
            ProtectionOrigin::WorkspaceRule,
            false,
        );
        entry.workspace.agents.insert(
            aid.clone(),
            HeadlessAgent {
                agent_id: aid.clone(),
                display_name: display_name.into(),
                protection: prot,
                mode,
                active_session_id: None,
                output_buffer: String::new(),
            },
        );
        if entry.workspace.active_agent_id.is_none() {
            entry.workspace.active_agent_id = Some(aid);
        }
        entry.workspace.policy_epoch = entry.workspace.policy_epoch.saturating_add(1);
        guard.policy_epoch = guard.policy_epoch.saturating_add(1);
        Ok(())
    }

    pub fn start_session_in_workspace(
        &self,
        workspace_id: &str,
        session_id: impl Into<ExecutionSessionId>,
        agent_id: &str,
        coverage: SessionCoverageSnapshot,
    ) -> Result<(), HeadlessHostError> {
        let sid = session_id.into();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard
            .workspaces
            .get_mut(workspace_id)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("workspace '{workspace_id}'")))?;
        let agent = entry
            .workspace
            .agents
            .get_mut(agent_id)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("agent '{agent_id}'")))?;
        let protection = agent.protection;
        agent.active_session_id = Some(sid.clone());
        entry.workspace.sessions.insert(
            sid.clone(),
            HeadlessSession {
                session_id: sid.clone(),
                agent_id: agent_id.to_owned(),
                protection,
                coverage: coverage.clone(),
                identity: ExecutionIdentity::declared(
                    format!("agent:{agent_id}"),
                    ExecutionActorKind::AgentAdapter,
                ),
            },
        );
        entry.workspace.policy_epoch = entry.workspace.policy_epoch.saturating_add(1);
        guard.policy_epoch = guard.policy_epoch.saturating_add(1);
        guard
            .session_to_workspace
            .insert(sid.clone(), workspace_id.to_owned());
        self.coordinator
            .coverage_registry()
            .set_session_snapshot(sid, coverage);
        Ok(())
    }

    pub fn register_live_process(
        &self,
        session_id: &ExecutionSessionId,
        pid: u32,
        program: &str,
        sandbox_enforced: bool,
    ) -> Result<ProcessRegistration, HeadlessHostError> {
        self.process_supervisor
            .register_process(
                session_id.clone(),
                pid,
                program,
                ProcessTransport::DirectChild,
                sandbox_enforced,
            )
            .map_err(|e| HeadlessHostError::InvalidState(format!("register live process: {e}")))
    }

    pub fn start_adapter_bridge(
        &self,
    ) -> Result<edda_plugin_host::adapters::BridgeEndpoint, HeadlessHostError> {
        let mut guard = self
            .adapter_bridge
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.endpoint().clone());
        }
        let backend = SpaceBridgeBackend {
            app_config: self.app_config.clone(),
            state: Arc::clone(&self.state),
            context_provider: Arc::clone(&self.context_provider),
            coordinator: Arc::clone(&self.coordinator),
            plugin_host: Arc::clone(&self.plugin_host),
            audit_log: Arc::clone(&self.audit_log),
            global_policies: Arc::clone(&self.global_policies),
            global_rules: Arc::clone(&self.global_rules),
            consented_adapters: Arc::clone(&self.consented_adapters),
        };
        let handler: Arc<dyn AdapterBridgeHandler> = Arc::new(
            HostAdapterBridgeHandler::with_scoped_tokens(backend, Arc::clone(&self.token_registry)),
        );
        let bridge = AdapterBridge::start_scoped(
            &self.app_config,
            Arc::clone(&self.token_registry),
            handler,
        )
        .map_err(|e| HeadlessHostError::InvalidState(format!("start adapter bridge: {e}")))?;
        let ep = bridge.endpoint().clone();
        *guard = Some(bridge);
        Ok(ep)
    }

    pub fn issue_adapter_token(
        &self,
        adapter_id: &str,
        session_id: &ExecutionSessionId,
    ) -> Result<IssuedAdapterToken, HeadlessHostError> {
        self.consented_adapters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(adapter_id.to_owned());
        let caps = vec![
            PluginCapability::AgentRegister,
            PluginCapability::AgentSession,
            PluginCapability::AgentObserve,
            PluginCapability::AgentAuthorize,
            PluginCapability::AgentToolCall,
            PluginCapability::ExecutionEvaluate,
            PluginCapability::ExecutionObserve,
            PluginCapability::ExecutionCoverage,
        ];
        self.token_registry
            .issue_token(ScopedTokenSpec::for_session(
                adapter_id,
                session_id.clone(),
                caps,
            ))
            .map_err(|e| HeadlessHostError::InvalidState(format!("issue adapter token: {e}")))
    }

    pub fn reload_plugins_with_settings(
        &self,
        search_dirs: Vec<PathBuf>,
        locale: &str,
        settings: BTreeMap<String, BTreeMap<String, serde_json::Value>>,
    ) -> Result<(), HeadlessHostError> {
        let mut store = self
            .app_config
            .load_persisted_store()
            .map_err(HeadlessHostError::Storage)?;
        store.plugin_settings = settings;
        self.app_config
            .save_persisted_store(&store)
            .map_err(HeadlessHostError::Storage)?;
        let enabled_plugins: BTreeSet<String> = store.consented_plugins.keys().cloned().collect();
        let policy_overrides = store
            .policy_overrides
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    edda_plugin_host::PluginPolicyOverride {
                        enabled: v.enabled,
                        enforcement: v.enforcement,
                    },
                )
            })
            .collect();
        self.plugin_host.reload(PluginHostConfig {
            search_dirs,
            data_root: Some(self.app_config.plugin_data_dir()),
            locale: locale.to_owned(),
            enabled_plugins,
            consented_plugins: store.consented_plugins,
            plugin_settings: store.plugin_settings,
            policy_overrides,
        });
        Ok(())
    }

    pub fn approve_plugin_consent(
        &self,
        plugin_id: &str,
    ) -> Result<ConsentRecord, HeadlessHostError> {
        let record = self.plugin_host.approve_consent(plugin_id)?;
        let mut store = self
            .app_config
            .load_persisted_store()
            .map_err(HeadlessHostError::Storage)?;
        store
            .consented_plugins
            .insert(plugin_id.to_owned(), record.clone());
        self.app_config
            .save_persisted_store(&store)
            .map_err(HeadlessHostError::Storage)?;
        Ok(record)
    }

    fn build_space_request(
        &self,
        session_id: &ExecutionSessionId,
        spec: &HeadlessActionSpec,
        origin: ExecutionOrigin,
    ) -> Result<PreparedSpaceExecution, HeadlessHostError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ws_id = guard
            .session_to_workspace
            .get(session_id)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("session '{session_id}'")))?
            .clone();
        let entry = guard
            .workspaces
            .get(&ws_id)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("workspace '{ws_id}'")))?;
        let ws = &entry.workspace;
        let ses = ws
            .sessions
            .get(session_id)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("session '{session_id}'")))?;
        let agent = ws
            .agents
            .get(&ses.agent_id)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("agent '{}'", ses.agent_id)))?;
        let agent_mode = agent.mode;
        let any_protected =
            ws.protection.protected || agent.protection.protected || ses.protection.protected;
        let ws_scope = ws.workspace_scope();
        let agent_scope = ScopeRef::agent(&agent.agent_id);
        let ses_scope = ScopeRef::session(ses.session_id.as_str());
        let space_scope = ScopeRef::custom("space", &guard.space_id);
        let digest = ScopeTargetDigest::compute(
            guard.policy_epoch,
            &[(space_scope.clone(), ws.protection)]
                .into_iter()
                .chain(ws.scope_pairs())
                .collect::<Vec<_>>(),
        );
        let agent_protection = agent.protection;
        let ses_agent_id = ses.agent_id.clone();
        let ses_identity = ses.identity.clone();
        let ws_policies = entry.policies.clone();
        let ws_rules = entry.scoped_rules.clone();
        let fs_target = match spec {
            HeadlessActionSpec::FileWrite { path, .. } => {
                Some(entry.fs_mediator.to_execution_target(path))
            }
            _ => None,
        };
        let policy_epoch = guard.policy_epoch;
        drop(guard);

        let snapshot = self.context_provider.host_snapshot();
        let (hook, action, domain, targets, resources, req_cap, preview) = match spec {
            HeadlessActionSpec::ToolCall {
                tool_name,
                command_preview,
                ..
            } => (
                ExecutionHookKind::BeforeToolCall,
                ExecutionAction::ToolCall,
                CoverageDomain::ToolCall,
                vec![ExecutionTarget::Scope {
                    scope: agent_scope.clone(),
                    protection: agent_protection,
                }],
                vec![ExecutionResource::sanitized(
                    ResourceKind::Tool,
                    tool_name,
                    agent_scope.clone(),
                    SensitivityTier::Protected,
                )],
                Some(ExecutionCapability::InvokeTool),
                Some(command_preview.clone()),
            ),
            HeadlessActionSpec::ProcessSpawn { program, args } => (
                ExecutionHookKind::BeforeProcessSpawn,
                ExecutionAction::ProcessSpawn,
                CoverageDomain::ProcessTree,
                vec![ExecutionTarget::Process {
                    pid: 0,
                    program: program.clone(),
                }],
                vec![ExecutionResource::sanitized(
                    ResourceKind::Process,
                    program,
                    agent_scope.clone(),
                    SensitivityTier::Protected,
                )],
                Some(ExecutionCapability::SpawnProcess),
                Some(format!("{program} {}", args.join(" ")).trim().to_owned()),
            ),
            HeadlessActionSpec::FileWrite { path, .. } => (
                ExecutionHookKind::BeforeFileWrite,
                ExecutionAction::FileWrite,
                CoverageDomain::FileSystem,
                vec![fs_target.expect("fs_target present")],
                vec![ExecutionResource::sanitized(
                    ResourceKind::File,
                    &path.display().to_string(),
                    ws_scope.clone(),
                    SensitivityTier::Protected,
                )],
                Some(ExecutionCapability::AccessFile),
                Some(format!("write {}", path.display())),
            ),
            HeadlessActionSpec::NetworkRequest { scheme, host, port } => (
                ExecutionHookKind::BeforeNetworkRequest,
                ExecutionAction::NetworkRequest,
                CoverageDomain::Network,
                vec![ExecutionTarget::NetworkEndpoint {
                    host: host.clone(),
                    port: *port,
                    scheme: scheme.clone(),
                }],
                vec![ExecutionResource::sanitized(
                    ResourceKind::NetworkEndpoint,
                    &format!("{scheme}://{host}:{port}"),
                    ws_scope.clone(),
                    SensitivityTier::Confidential,
                )],
                Some(ExecutionCapability::AccessNetwork),
                Some(format!("{scheme}://{host}:{port}")),
            ),
            HeadlessActionSpec::SecretAccess { ref_id, .. } => (
                ExecutionHookKind::BeforeSecretAccess,
                ExecutionAction::SecretAccess,
                CoverageDomain::CredentialAccess,
                vec![ExecutionTarget::SecretRef {
                    ref_id: ref_id.as_str().to_owned(),
                    scope: ws_scope.clone(),
                }],
                vec![ExecutionResource::sanitized(
                    ResourceKind::SecretRef,
                    ref_id.as_str(),
                    ws_scope.clone(),
                    SensitivityTier::Restricted,
                )],
                Some(ExecutionCapability::BrokerSecretRef),
                Some(format!("secret_ref:{}", ref_id.as_str())),
            ),
        };

        let mut policies = self
            .global_policies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        policies.extend(ws_policies);
        let mut rules = self
            .global_rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        rules.extend(ws_rules);

        let cov_snap = self.coordinator.coverage_registry().snapshot(session_id);
        let observed_coverage = cov_snap.get(domain);
        let (payload_hash, payload_bytes) = match spec {
            HeadlessActionSpec::SecretAccess { ref_id, .. } => {
                let raw = ref_id.as_str().as_bytes();
                (ExecutionRequest::hash_payload(raw), raw.len())
            }
            _ => {
                let payload_str = preview.as_deref().unwrap_or("");
                (
                    ExecutionRequest::hash_payload(payload_str.as_bytes()),
                    payload_str.len(),
                )
            }
        };
        let policy_bytes = serde_json::to_vec(&(
            &digest.sha256_hex,
            &policies,
            &rules,
            self.plugin_host.policy_epoch(),
        ))
        .unwrap_or_default();
        let policy_hash = edda_security_core::protection::sha256_hex(&policy_bytes);

        let req = ExecutionRequest {
            request_id: ExecutionRequestId::next(),
            hook,
            action,
            session_id: session_id.clone(),
            actor: ExecutionActor::new(
                format!("agent:{ses_agent_id}"),
                ExecutionActorKind::AgentAdapter,
            ),
            identity: ses_identity,
            context: ExecutionContext {
                host_app_id: self.app_config.app_id.clone(),
                host_capabilities: self.app_config.host_capabilities.clone(),
                origin,
                scopes: vec![space_scope, ws_scope, agent_scope.clone(), ses_scope],
                active_scope: Some(agent_scope),
                scope_target_digest: digest,
                policy_epoch,
                snapshot: Some(snapshot),
            },
            targets,
            resources,
            required_capability: req_cap,
            payload_hash,
            payload_bytes,
            preview,
            coverage_domain: domain,
            observed_coverage,
            policy_hash,
            any_protected,
            shell_capable_preexec: true,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        };
        Ok(PreparedSpaceExecution {
            req,
            ws_id,
            agent_mode,
            policies,
            rules,
        })
    }

    pub fn submit_action(
        &self,
        session_id: &ExecutionSessionId,
        spec: HeadlessActionSpec,
        executor: &mut HeadlessToolExecutor,
    ) -> Result<HeadlessSubmissionOutcome, HeadlessHostError> {
        self.submit_with_origin(session_id, spec, ExecutionOrigin::HeadlessHost, executor)
    }

    /// Evaluates a synthetic ACP (Agent Client Protocol) request targeting a specific
    /// `Workspace` and `Agent` inside the `Space`.
    pub fn submit_acp_request(
        &self,
        acp: SyntheticAcpRequest,
        executor: &mut HeadlessToolExecutor,
    ) -> Result<HeadlessSubmissionOutcome, HeadlessHostError> {
        {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mapped_ws = guard.session_to_workspace.get(&acp.session_id);
            if mapped_ws.map(String::as_str) != Some(acp.workspace_id.as_str()) {
                return Err(HeadlessHostError::InvalidState(format!(
                    "ACP session '{}' does not belong to workspace '{}'",
                    acp.session_id, acp.workspace_id
                )));
            }
        }
        let spec = HeadlessActionSpec::ToolCall {
            tool_name: acp.tool_name,
            command_preview: format!("[acp:{} id={}] {}", acp.method, acp.request_id, acp.preview),
            resource_id: acp.resource_id,
            next_state: acp.next_state,
        };
        self.submit_with_origin(&acp.session_id, spec, ExecutionOrigin::AgentHook, executor)
    }

    fn submit_with_origin(
        &self,
        session_id: &ExecutionSessionId,
        spec: HeadlessActionSpec,
        origin: ExecutionOrigin,
        executor: &mut HeadlessToolExecutor,
    ) -> Result<HeadlessSubmissionOutcome, HeadlessHostError> {
        let PreparedSpaceExecution {
            req,
            ws_id,
            agent_mode,
            policies,
            rules,
        } = self.build_space_request(session_id, &spec, origin)?;

        if let HeadlessActionSpec::FileWrite { path, .. } = &spec {
            let fs_decision = {
                let guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let entry = guard
                    .workspaces
                    .get(&ws_id)
                    .ok_or_else(|| HeadlessHostError::NotFound(format!("workspace '{ws_id}'")))?;
                entry.fs_mediator.check_access(path, FsAccessKind::Write)
            };
            if let Ok(FsMediationDecision::Denied {
                reason,
                host_mandatory,
                ..
            }) = fs_decision
            {
                let verdict = ExecutionEvaluationVerdict {
                    request_id: req.request_id,
                    decision: ExecutionDecision::Deny,
                    host_decision: ExecutionDecision::Deny,
                    blocked_by_host_mandatory: host_mandatory,
                    coverage_at_eval: req.observed_coverage,
                    coverage_deficit: false,
                    reasons: Vec::new(),
                    scope_target_digest: req.context.scope_target_digest.clone(),
                    payload_hash: req.payload_hash.clone(),
                    policy_hash: req.policy_hash.clone(),
                };
                executor.blocked_request_ids.push(req.request_id);
                return Ok(HeadlessSubmissionOutcome::Blocked {
                    request: req,
                    verdict,
                    reason,
                });
            }
        }

        let verdict =
            self.coordinator
                .evaluate(&req, &policies, &rules, Some(self.plugin_host.as_ref()));

        match verdict.decision {
            ExecutionDecision::Deny => {
                let reason = verdict
                    .reasons
                    .first()
                    .map(|r| r.reason.clone())
                    .unwrap_or_else(|| "Denied by Space/Workspace policy".to_owned());
                executor.blocked_request_ids.push(req.request_id);
                let mut rec = AuditRecord::new(
                    self.app_config.app_id.clone(),
                    AuditEventKind::ExecutionEvaluated,
                );
                rec.session_id = Some(req.session_id.clone());
                rec.decision = Some(ExecutionDecision::Deny);
                rec.reason = Some(reason.clone());
                self.audit_log.record(rec);
                Ok(HeadlessSubmissionOutcome::Blocked {
                    request: req,
                    verdict,
                    reason,
                })
            }
            ExecutionDecision::Confirm => {
                let token = self.coordinator.issue_authorization_token(
                    &req,
                    &verdict,
                    DEFAULT_TOKEN_TTL,
                )?;
                let pending = PendingHeadlessAuthorization {
                    request: req.clone(),
                    verdict: verdict.clone(),
                    spec,
                    token,
                };
                if agent_mode == AgentExecutionMode::Interactive {
                    let confirm_cb = self
                        .confirm_handler
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone();
                    if let Some(cb) = confirm_cb
                        && cb(&req, &verdict)
                    {
                        let lease = self.approve_and_execute(&pending, executor)?;
                        return Ok(HeadlessSubmissionOutcome::Executed {
                            request: req,
                            verdict,
                            secret_lease: lease,
                        });
                    }
                }
                // Autonomous agents NEVER invoke/auto-approve human confirmation:
                // they ALWAYS stop at RequiresHumanApproval / fail closed.
                let mut rec = AuditRecord::new(
                    self.app_config.app_id.clone(),
                    AuditEventKind::AuthorizationIssued,
                );
                rec.session_id = Some(req.session_id.clone());
                rec.decision = Some(ExecutionDecision::Confirm);
                rec.outcome_code = Some(match agent_mode {
                    AgentExecutionMode::Autonomous => "autonomous_confirm_fail_closed".to_owned(),
                    AgentExecutionMode::Interactive => "authorization_pending_human".to_owned(),
                });
                self.audit_log.record(rec);
                Ok(HeadlessSubmissionOutcome::RequiresHumanApproval(Box::new(
                    pending,
                )))
            }
            ExecutionDecision::Allow => {
                if let HeadlessActionSpec::SecretAccess { .. } = &spec {
                    let confirm_verdict = ExecutionEvaluationVerdict {
                        decision: ExecutionDecision::Confirm,
                        ..verdict.clone()
                    };
                    let token = self.coordinator.issue_authorization_token(
                        &req,
                        &confirm_verdict,
                        DEFAULT_TOKEN_TTL,
                    )?;
                    return Ok(HeadlessSubmissionOutcome::RequiresHumanApproval(Box::new(
                        PendingHeadlessAuthorization {
                            request: req,
                            verdict: confirm_verdict,
                            spec,
                            token,
                        },
                    )));
                }
                executor.apply(&spec, &req);
                let mut rec = AuditRecord::new(
                    self.app_config.app_id.clone(),
                    AuditEventKind::ExecutionEvaluated,
                );
                rec.session_id = Some(req.session_id.clone());
                rec.hook = Some(req.hook);
                rec.action = Some(req.action);
                rec.decision = Some(ExecutionDecision::Allow);
                self.audit_log.record(rec);
                Ok(HeadlessSubmissionOutcome::Executed {
                    request: req,
                    verdict,
                    secret_lease: None,
                })
            }
        }
    }

    /// Autonomous-agent boundary: autonomous agents CANNOT approve `PendingHeadlessAuthorization`
    /// (fails closed with [`HeadlessHostError::Authorization`]). Only explicit human callers may
    /// call [`Self::approve_and_execute`].
    pub fn attempt_autonomous_self_approve(
        &self,
        pending: &PendingHeadlessAuthorization,
    ) -> Result<(), HeadlessHostError> {
        let mut rec = AuditRecord::new(
            self.app_config.app_id.clone(),
            AuditEventKind::AuthorizationRejected,
        );
        rec.session_id = Some(pending.request.session_id.clone());
        rec.actor_id = Some(pending.request.actor.id.clone());
        rec.decision = Some(ExecutionDecision::Deny);
        rec.outcome_code = Some("autonomous_self_approval_denied".to_owned());
        rec.reason = Some("autonomous agent cannot self-approve Confirm decision".to_owned());
        self.audit_log.record(rec);
        Err(HeadlessHostError::InvalidState(
            "AuthorizationRequired: autonomous agent cannot approve human confirmation".to_owned(),
        ))
    }

    pub fn approve_and_execute(
        &self,
        pending: &PendingHeadlessAuthorization,
        executor: &mut HeadlessToolExecutor,
    ) -> Result<Option<Arc<SecretLease>>, HeadlessHostError> {
        let PreparedSpaceExecution {
            req: live_req,
            ws_id,
            agent_mode: _mode,
            policies,
            rules,
        } = self.build_space_request(
            &pending.request.session_id,
            &pending.spec,
            pending.request.context.origin,
        )?;
        let lease = if let HeadlessActionSpec::SecretAccess {
            ref_id,
            ttl,
            single_use,
        } = &pending.spec
        {
            let lease_req = SecretLeaseRequest {
                ref_id: ref_id.clone(),
                session_id: live_req.session_id.clone(),
                actor: live_req.actor.clone(),
                identity: live_req.identity.clone(),
                context: live_req.context.clone(),
                scope: ScopeRef::workspace(&ws_id),
                sensitivity: SensitivityTier::Restricted,
                observed_coverage: live_req.observed_coverage,
                policy_hash: live_req.policy_hash.clone(),
                any_protected: live_req.any_protected,
                ttl: *ttl,
                single_use: *single_use,
            };
            let lease = self.credential_broker.request_secret_lease(
                &lease_req,
                &policies,
                &rules,
                Some(self.plugin_host.as_ref()),
                Some(&pending.token),
            )?;
            Some(lease)
        } else {
            let binding = AuthorizationBinding {
                host_app_id: &self.app_config.app_id,
                action: live_req.action,
                session_id: &live_req.session_id,
                actor_id: &live_req.actor.id,
                scope_target_digest: &live_req.context.scope_target_digest,
                payload_hash: &live_req.payload_hash,
                policy_hash: &live_req.policy_hash,
                protection_protected: live_req.any_protected,
            };
            pending.token.consume(&binding)?;
            None
        };
        executor.apply(&pending.spec, &live_req);
        let mut rec = AuditRecord::new(
            self.app_config.app_id.clone(),
            AuditEventKind::AuthorizationConsumed,
        );
        rec.session_id = Some(live_req.session_id.clone());
        rec.decision = Some(ExecutionDecision::Confirm);
        self.audit_log.record(rec);
        Ok(lease)
    }

    pub fn run_workflow(
        &self,
        steps: Vec<SpaceWorkflowStep>,
        executor: &mut HeadlessToolExecutor,
    ) -> Result<SpaceWorkflowResult, HeadlessHostError> {
        let mut completed_steps = Vec::new();
        for step in steps {
            let outcome = self.submit_action(&step.session_id, step.spec, executor)?;
            if outcome.was_executed() {
                completed_steps.push(step.step_id);
            } else {
                return Ok(SpaceWorkflowResult {
                    completed_steps,
                    halted_at_step: Some(step.step_id),
                    halted_outcome: Some(outcome),
                });
            }
        }
        Ok(SpaceWorkflowResult {
            completed_steps,
            halted_at_step: None,
            halted_outcome: None,
        })
    }

    pub fn shutdown(&self) {
        if let Some(bridge) = self
            .adapter_bridge
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            bridge.shutdown();
        }
        self.plugin_host.shutdown_all();
        let _ = self.audit_log.flush();
        self.audit_log.shutdown();
    }
}

impl Drop for HeadlessSpaceHost {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl Drop for HeadlessWorkspaceHost {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn drop_lock_and_snapshot(
    provider: &HeadlessContextProvider,
    guard: std::sync::MutexGuard<'_, SharedWorkspaceState>,
) -> HostContextSnapshot {
    drop(guard);
    provider.host_snapshot()
}
