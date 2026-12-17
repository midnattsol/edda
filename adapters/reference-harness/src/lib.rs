//! Native host-agnostic `edda-adapter-harness` (`supervised_execution_backend`)
//! implementing full `edda-plugin-rpc/1` `"1.1"` + authenticated local bridge
//! across all 8 execution hooks (`before_process_spawn`, `before_tool_call`,
//! `before_file_read`, `before_file_write`, `before_file_delete`,
//! `before_network_request`, `before_secret_access`, `after_action`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use edda_plugin_sdk::protocol::{
    AgentAuthorizeParams, AgentAuthorizeResult, AgentObserveParams, AgentObserveResult,
    AgentRegisterParams, AgentRegisterResult, AgentSessionAction, AgentSessionParams,
    AgentSessionResult, CoverageDomain, EffectiveProtection, ExecutionAction, ExecutionActor,
    ExecutionActorKind, ExecutionCapability, ExecutionContext, ExecutionCoverage,
    ExecutionCoverageParams, ExecutionCoverageResult, ExecutionDecision, ExecutionEvaluateParams,
    ExecutionHookKind, ExecutionIdentity, ExecutionOrigin, ExecutionRequest, ExecutionRequestId,
    ExecutionResource, ExecutionSessionId, ExecutionTarget, ExecutionVerdictResult,
    HostApplicationId, HostCapability, InitializeParamsV11, InitializeResult,
    METHOD_AGENT_AUTHORIZE, METHOD_AGENT_OBSERVE, METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION,
    PluginCapability, ProtectionOrigin, ProtectionOverride, RPC_PROTOCOL_VERSION_1_1, ResourceKind,
    RpcErrorObject, ScopeRef, ScopeTargetDigest, SensitivityTier, SessionCoverageSnapshot,
    sha256_hex,
};
use edda_plugin_sdk::testing::{FakeToolExecutor, ToolExecutionOutcome};
use edda_plugin_sdk::{AdapterClient, ClientError, PluginContext, PluginHandler};
use serde::{Deserialize, Serialize};

pub const ADAPTER_ID: &str = "com.edda.adapter.reference-harness";
pub const ADAPTER_SHORT_ID: &str = "reference-harness";
pub const AGENT_NAME: &str = "Edda Reference Execution Harness";
pub const METHOD_AGENT_CANCEL: &str = "agent/cancel";
pub const EDDA_ADAPTER_BRIDGE_ENV: &str = "EDDA_ADAPTER_BRIDGE";
pub const EDDA_EXECUTION_SESSION_ID_ENV: &str = "EDDA_EXECUTION_SESSION_ID";

/// Connects to Edda's authenticated local adapter bridge using `EDDA_ADAPTER_BRIDGE` (preferred)
/// or fallback `EDDA_ADAPTER_ENDPOINT` / `EDDA_ADAPTER_SOCKET` + `EDDA_ADAPTER_TOKEN`.
pub fn client_from_env() -> Result<AdapterClient, ClientError> {
    AdapterClient::from_env()
}

/// Resolves the bridge [`ExecutionSessionId`], preferring `EDDA_EXECUTION_SESSION_ID` when set
/// and non-empty so scoped bridge tokens match the host-minted session.
pub fn effective_session_id(profile_session_id: &str) -> ExecutionSessionId {
    effective_session_id_with(
        std::env::var(EDDA_EXECUTION_SESSION_ID_ENV).ok().as_deref(),
        profile_session_id,
    )
}

fn effective_session_id_with(
    env_override: Option<&str>,
    profile_session_id: &str,
) -> ExecutionSessionId {
    if let Some(env_sid) = env_override.map(str::trim).filter(|s| !s.is_empty()) {
        return ExecutionSessionId::new(env_sid);
    }
    ExecutionSessionId::new(profile_session_id)
}

/// Sends an `agent/cancel` request to clean up cancelled harness operations.
pub fn cancel_harness_step<B: BridgeRpcCaller>(
    bridge: &mut B,
    session_id: &str,
    pending_id: Option<&str>,
    reason: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    let effective_sid = effective_session_id(session_id);
    bridge.call_bridge(
        METHOD_AGENT_CANCEL,
        serde_json::json!({
            "adapter_id": ADAPTER_ID,
            "session_id": effective_sid,
            "pending_id": pending_id,
            "reason": reason,
        }),
    )
}

static REQUEST_SEQ: AtomicU64 = AtomicU64::new(1);

pub const HARNESS_HOOKS: [ExecutionHookKind; 8] = [
    ExecutionHookKind::BeforeProcessSpawn,
    ExecutionHookKind::BeforeToolCall,
    ExecutionHookKind::BeforeFileRead,
    ExecutionHookKind::BeforeFileWrite,
    ExecutionHookKind::BeforeFileDelete,
    ExecutionHookKind::BeforeNetworkRequest,
    ExecutionHookKind::BeforeSecretAccess,
    ExecutionHookKind::AfterAction,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SandboxPosture {
    /// Coupled with active OS sandbox (`ExecutionSandbox::Strict` on Linux).
    StrictOsEnforced,
    /// Sandbox is `Off` or `Observe` — pre-execution hooks gate via cooperative IPC only.
    #[default]
    ObserveOrOff,
    /// Sandbox or supervision channel lost.
    Degraded,
}

impl SandboxPosture {
    pub const fn effective_coverage(self, os_sandbox_enforced: bool) -> ExecutionCoverage {
        match self {
            Self::StrictOsEnforced if os_sandbox_enforced => ExecutionCoverage::Enforced,
            Self::StrictOsEnforced | Self::ObserveOrOff => ExecutionCoverage::Cooperative,
            Self::Degraded => ExecutionCoverage::Degraded,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostProfile {
    pub host_app_id: String,
    pub host_capabilities: Vec<String>,
    pub workspace_id: String,
    pub session_id: String,
    pub protected_scope: bool,
    pub sandbox_posture: SandboxPosture,
    #[serde(default)]
    pub os_sandbox_enforced: bool,
}

impl HostProfile {
    pub fn edda_preset(protected_scope: bool, sandbox_posture: SandboxPosture) -> Self {
        Self {
            host_app_id: "edda".to_owned(),
            host_capabilities: vec![
                HostCapability::WORKSPACE.to_owned(),
                HostCapability::SESSION.to_owned(),
                HostCapability::AGENT.to_owned(),
                HostCapability::TERMINAL.to_owned(),
                HostCapability::TAB.to_owned(),
                HostCapability::GROUP.to_owned(),
                HostCapability::PROCESS.to_owned(),
                HostCapability::PTY.to_owned(),
            ],
            workspace_id: "edda-ws-1".to_owned(),
            session_id: "ses-harness-edda-1".to_owned(),
            protected_scope,
            sandbox_posture,
            os_sandbox_enforced: false,
        }
    }

    pub fn headless_workspace_preset(
        protected_scope: bool,
        sandbox_posture: SandboxPosture,
    ) -> Self {
        Self {
            host_app_id: "headless-workspace-host".to_owned(),
            host_capabilities: vec![
                HostCapability::WORKSPACE.to_owned(),
                HostCapability::SESSION.to_owned(),
                HostCapability::AGENT.to_owned(),
                HostCapability::PROCESS.to_owned(),
            ],
            workspace_id: "space-prod-1".to_owned(),
            session_id: "ses-harness-ws-1".to_owned(),
            protected_scope,
            sandbox_posture,
            os_sandbox_enforced: false,
        }
    }

    pub const fn with_os_sandbox_enforced(mut self, enforced: bool) -> Self {
        self.os_sandbox_enforced = enforced;
        self
    }

    pub const fn reported_coverage(&self) -> ExecutionCoverage {
        self.sandbox_posture
            .effective_coverage(self.os_sandbox_enforced)
    }

    pub fn has_capability(&self, cap: &str) -> bool {
        self.host_capabilities.iter().any(|c| c == cap)
    }

    pub fn build_scopes(&self) -> Vec<ScopeRef> {
        let mut scopes = Vec::new();
        if self.has_capability(HostCapability::WORKSPACE) {
            scopes.push(ScopeRef::workspace(self.workspace_id.as_str()));
        }
        if self.has_capability(HostCapability::SESSION) {
            scopes.push(ScopeRef::session(self.session_id.as_str()));
        }
        if self.has_capability(HostCapability::AGENT) {
            scopes.push(ScopeRef::agent(ADAPTER_SHORT_ID));
        }
        if self.has_capability(HostCapability::TERMINAL) {
            scopes.push(ScopeRef::terminal("term-harness-1"));
        }
        if self.has_capability(HostCapability::TAB) {
            scopes.push(ScopeRef::tab("tab-harness-1"));
        }
        if self.has_capability(HostCapability::GROUP) {
            scopes.push(ScopeRef::group("grp-harness-1"));
        }
        if scopes.is_empty() {
            scopes.push(ScopeRef::application(self.host_app_id.as_str()));
        }
        scopes
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessLimitations {
    pub adapter_id: String,
    pub strict_sandbox_coverage: ExecutionCoverage,
    pub unsandboxed_coverage: ExecutionCoverage,
    pub post_action_coverage: ExecutionCoverage,
    pub limitations: Vec<String>,
}

pub fn honest_limitations() -> HarnessLimitations {
    HarnessLimitations {
        adapter_id: ADAPTER_ID.to_owned(),
        strict_sandbox_coverage: ExecutionCoverage::Enforced,
        unsandboxed_coverage: ExecutionCoverage::Cooperative,
        post_action_coverage: ExecutionCoverage::Observed,
        limitations: vec![
            "Reports Enforced strictly when coupled with an active OS sandbox (ExecutionSandbox::Strict on Linux).".to_owned(),
            "Reports Cooperative when sandbox is Off or Observe (pre-exec gating depends on cooperative harness/IPC compliance).".to_owned(),
            "after_action is strictly Observed (immutable outcome recording only; cannot reverse executed side effects).".to_owned(),
            "Works identically across Edda (terminal/tab/group) and non-Edda Workspace hosts (workspace/agent/process) via host_capabilities negotiation.".to_owned(),
        ],
    }
}

/// Abstract bridge transport matching `AdapterClient`.
pub trait BridgeRpcCaller {
    fn call_bridge(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError>;
}

impl BridgeRpcCaller for AdapterClient {
    fn call_bridge(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.call_raw(method, params)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HarnessStep {
    pub step_id: String,
    pub hook: ExecutionHookKind,
    pub tool_name: String,
    pub preview: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub scheme: Option<String>,
    #[serde(default)]
    pub program: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub secret_ref_id: Option<String>,
    #[serde(default)]
    pub args: serde_json::Value,
    #[serde(default)]
    pub human_confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessStepReport {
    pub step_id: String,
    pub hook: ExecutionHookKind,
    pub decision: ExecutionDecision,
    pub executed: bool,
    pub outcome_code: String,
    pub coverage: ExecutionCoverage,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessRunReport {
    pub host_app_id: String,
    pub session_id: String,
    pub reported_coverage: ExecutionCoverage,
    pub step_reports: Vec<HarnessStepReport>,
    pub executed_count: usize,
    pub blocked_count: usize,
    pub observed_count: usize,
}

pub fn build_execution_request(step: &HarnessStep, profile: &HostProfile) -> ExecutionRequest {
    let req_id = ExecutionRequestId(REQUEST_SEQ.fetch_add(1, Ordering::Relaxed));
    let scopes = profile.build_scopes();
    let active_scope = scopes.last().cloned();
    let protection = EffectiveProtection {
        protected: profile.protected_scope,
        origin: if profile.protected_scope {
            ProtectionOrigin::WorkspaceRule
        } else {
            ProtectionOrigin::None
        },
        override_mode: if profile.protected_scope {
            ProtectionOverride::Protected
        } else {
            ProtectionOverride::Inherit
        },
    };
    let digest_pairs: Vec<(ScopeRef, EffectiveProtection)> =
        scopes.iter().map(|s| (s.clone(), protection)).collect();
    let digest = ScopeTargetDigest::compute(1, &digest_pairs);

    let scope_for_res = active_scope
        .clone()
        .unwrap_or_else(|| ScopeRef::agent(ADAPTER_SHORT_ID));

    let (action, domain, required_cap, mut targets, mut resources) = match step.hook {
        ExecutionHookKind::BeforeCommand => {
            let prog = step.program.as_deref().unwrap_or(&step.tool_name);
            (
                ExecutionAction::ShellCommand,
                CoverageDomain::CommandExec,
                Some(ExecutionCapability::InvokeTool),
                Vec::new(),
                vec![ExecutionResource {
                    kind: ResourceKind::Tool,
                    uri_or_id: format!("harness://cmd/{prog}"),
                    scope: scope_for_res.clone(),
                    sensitivity: SensitivityTier::Internal,
                }],
            )
        }
        ExecutionHookKind::BeforeProcessSpawn => {
            let prog = step.program.as_deref().unwrap_or(&step.tool_name);
            let pid = step.pid.unwrap_or_else(std::process::id);
            (
                ExecutionAction::ProcessSpawn,
                CoverageDomain::ProcessTree,
                Some(ExecutionCapability::SpawnProcess),
                vec![ExecutionTarget::Process {
                    pid,
                    program: prog.to_owned(),
                }],
                vec![ExecutionResource {
                    kind: ResourceKind::Process,
                    uri_or_id: format!("proc://{prog}"),
                    scope: scope_for_res.clone(),
                    sensitivity: SensitivityTier::Confidential,
                }],
            )
        }
        ExecutionHookKind::BeforeFileRead => {
            let path = step.path.as_deref().unwrap_or("unspecified.txt");
            (
                ExecutionAction::FileRead,
                CoverageDomain::FileSystem,
                Some(ExecutionCapability::AccessFile),
                vec![ExecutionTarget::FilePath {
                    path: path.to_owned(),
                    resolved: None,
                }],
                vec![ExecutionResource {
                    kind: ResourceKind::File,
                    uri_or_id: path.to_owned(),
                    scope: scope_for_res.clone(),
                    sensitivity: SensitivityTier::Internal,
                }],
            )
        }
        ExecutionHookKind::BeforeFileWrite => {
            let path = step.path.as_deref().unwrap_or("unspecified.txt");
            (
                ExecutionAction::FileWrite,
                CoverageDomain::FileSystem,
                Some(ExecutionCapability::AccessFile),
                vec![ExecutionTarget::FilePath {
                    path: path.to_owned(),
                    resolved: None,
                }],
                vec![ExecutionResource {
                    kind: ResourceKind::File,
                    uri_or_id: path.to_owned(),
                    scope: scope_for_res.clone(),
                    sensitivity: SensitivityTier::Confidential,
                }],
            )
        }
        ExecutionHookKind::BeforeFileDelete => {
            let path = step.path.as_deref().unwrap_or("unspecified.txt");
            (
                ExecutionAction::FileDelete,
                CoverageDomain::FileSystem,
                Some(ExecutionCapability::AccessFile),
                vec![ExecutionTarget::FilePath {
                    path: path.to_owned(),
                    resolved: None,
                }],
                vec![ExecutionResource {
                    kind: ResourceKind::File,
                    uri_or_id: path.to_owned(),
                    scope: scope_for_res.clone(),
                    sensitivity: SensitivityTier::Protected,
                }],
            )
        }
        ExecutionHookKind::BeforeNetworkRequest => {
            let host = step.host.as_deref().unwrap_or("mock.local");
            let port = step.port.unwrap_or(443);
            let scheme = step.scheme.as_deref().unwrap_or("https");
            (
                ExecutionAction::NetworkRequest,
                CoverageDomain::Network,
                Some(ExecutionCapability::AccessNetwork),
                vec![ExecutionTarget::NetworkEndpoint {
                    host: host.to_owned(),
                    port,
                    scheme: scheme.to_owned(),
                }],
                vec![ExecutionResource {
                    kind: ResourceKind::NetworkEndpoint,
                    uri_or_id: format!("{scheme}://{host}:{port}"),
                    scope: scope_for_res.clone(),
                    sensitivity: SensitivityTier::Internal,
                }],
            )
        }
        ExecutionHookKind::BeforeSecretAccess => {
            let ref_id = step.secret_ref_id.as_deref().unwrap_or("secret-ref:demo");
            (
                ExecutionAction::SecretAccess,
                CoverageDomain::CredentialAccess,
                Some(ExecutionCapability::BrokerSecretRef),
                vec![ExecutionTarget::SecretRef {
                    ref_id: ref_id.to_owned(),
                    scope: scope_for_res.clone(),
                }],
                vec![ExecutionResource {
                    kind: ResourceKind::SecretRef,
                    uri_or_id: ref_id.to_owned(),
                    scope: scope_for_res.clone(),
                    sensitivity: SensitivityTier::Restricted,
                }],
            )
        }
        _ => (
            ExecutionAction::ToolCall,
            CoverageDomain::ToolCall,
            Some(ExecutionCapability::InvokeTool),
            Vec::new(),
            vec![ExecutionResource {
                kind: ResourceKind::Tool,
                uri_or_id: format!("harness://tool/{}", step.tool_name),
                scope: scope_for_res.clone(),
                sensitivity: SensitivityTier::Internal,
            }],
        ),
    };

    targets.push(ExecutionTarget::Scope {
        scope: scope_for_res,
        protection,
    });
    if resources.is_empty() {
        resources.push(ExecutionResource {
            kind: ResourceKind::Tool,
            uri_or_id: format!("harness://{}", step.tool_name),
            scope: ScopeRef::agent(ADAPTER_SHORT_ID),
            sensitivity: SensitivityTier::Internal,
        });
    }

    let mut identity = ExecutionIdentity::declared(
        format!("adapter:{ADAPTER_SHORT_ID}"),
        ExecutionActorKind::AgentAdapter,
    );
    identity.os_pid = Some(std::process::id());
    identity.adapter_id = Some(ADAPTER_ID.to_owned());
    identity.channel_id = Some("reference_harness".to_owned());

    let origin = if profile.host_app_id == "edda" {
        ExecutionOrigin::AgentHook
    } else {
        ExecutionOrigin::HeadlessHost
    };

    ExecutionRequest {
        request_id: req_id,
        hook: step.hook,
        action,
        session_id: effective_session_id(profile.session_id.as_str()),
        actor: ExecutionActor::new(
            format!("adapter:{ADAPTER_SHORT_ID}"),
            ExecutionActorKind::AgentAdapter,
        )
        .with_display_name(AGENT_NAME),
        identity,
        context: ExecutionContext {
            host_app_id: HostApplicationId::new(profile.host_app_id.as_str()),
            host_capabilities: profile.host_capabilities.clone(),
            origin,
            scopes,
            active_scope,
            scope_target_digest: digest,
            policy_epoch: 1,
            snapshot: None,
        },
        targets,
        resources,
        required_capability: required_cap,
        payload_hash: ExecutionRequest::hash_payload(step.preview.as_bytes()),
        payload_bytes: step.preview.len(),
        preview: Some(step.preview.clone()),
        coverage_domain: domain,
        observed_coverage: profile.reported_coverage(),
        policy_hash: sha256_hex(b"reference-harness-v1"),
        any_protected: profile.protected_scope,
        shell_capable_preexec: profile.sandbox_posture != SandboxPosture::Degraded,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    }
}

/// Executes a deterministic plan of harness steps against an authenticated Edda bridge
/// and an offline [`FakeToolExecutor`], mediating every step and emitting `after_action`
/// observations.
pub fn run_harness_plan<B: BridgeRpcCaller>(
    bridge: &mut B,
    profile: &HostProfile,
    steps: &[HarnessStep],
    executor: &mut FakeToolExecutor,
) -> Result<HarnessRunReport, ClientError> {
    let reported_cov = profile.reported_coverage();

    // 1. agent/register
    let reg_params = AgentRegisterParams {
        adapter_id: ADAPTER_ID.to_owned(),
        agent_name: AGENT_NAME.to_owned(),
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        supported_hooks: HARNESS_HOOKS.to_vec(),
        reported_coverage: reported_cov,
        capabilities: vec![
            PluginCapability::AgentRegister.as_str().to_owned(),
            PluginCapability::AgentSession.as_str().to_owned(),
            PluginCapability::AgentObserve.as_str().to_owned(),
            PluginCapability::AgentAuthorize.as_str().to_owned(),
            PluginCapability::AgentToolCall.as_str().to_owned(),
            PluginCapability::ExecutionEvaluate.as_str().to_owned(),
            PluginCapability::ExecutionCoverage.as_str().to_owned(),
        ],
        os_pid: Some(std::process::id()),
        executable_path: None,
    };
    let reg_raw = bridge.call_bridge(
        METHOD_AGENT_REGISTER,
        serde_json::to_value(&reg_params).map_err(|e| ClientError::Serialize(e.to_string()))?,
    )?;
    let _reg_res: AgentRegisterResult =
        serde_json::from_value(reg_raw).map_err(|e| ClientError::Deserialize(e.to_string()))?;

    // 2. agent/session (Start)
    let scopes = profile.build_scopes();
    let primary_scope = scopes
        .first()
        .cloned()
        .unwrap_or_else(|| ScopeRef::agent(ADAPTER_SHORT_ID));
    let mut identity = ExecutionIdentity::declared(
        format!("adapter:{ADAPTER_SHORT_ID}"),
        ExecutionActorKind::AgentAdapter,
    );
    identity.os_pid = Some(std::process::id());
    identity.adapter_id = Some(ADAPTER_ID.to_owned());

    let session_id = effective_session_id(profile.session_id.as_str());
    let start_params = AgentSessionParams {
        session_id: session_id.clone(),
        adapter_id: ADAPTER_ID.to_owned(),
        action: AgentSessionAction::Start,
        primary_scope: primary_scope.clone(),
        scopes: scopes.clone(),
        identity: identity.clone(),
        coverage: SessionCoverageSnapshot::with_uniform(reported_cov),
    };
    let start_raw = bridge.call_bridge(
        METHOD_AGENT_SESSION,
        serde_json::to_value(&start_params).map_err(|e| ClientError::Serialize(e.to_string()))?,
    )?;
    let _start_res: AgentSessionResult =
        serde_json::from_value(start_raw).map_err(|e| ClientError::Deserialize(e.to_string()))?;

    let mut step_reports = Vec::with_capacity(steps.len());
    let mut observed_count = 0usize;

    // 3. Mediate each step
    for step in steps {
        let req = build_execution_request(step, profile);

        if step.hook == ExecutionHookKind::AfterAction {
            let obs = AgentObserveParams {
                session_id: req.session_id.clone(),
                adapter_id: ADAPTER_ID.to_owned(),
                hook: ExecutionHookKind::AfterAction,
                action: req.action,
                summary: format!("harness {}: {}", step.step_id, step.preview),
                outcome_code: "observed".to_owned(),
                duration_ms: 1,
                coverage: ExecutionCoverage::Observed,
            };
            let obs_raw = bridge.call_bridge(
                METHOD_AGENT_OBSERVE,
                serde_json::to_value(&obs).map_err(|e| ClientError::Serialize(e.to_string()))?,
            )?;
            let obs_res: AgentObserveResult = serde_json::from_value(obs_raw)
                .map_err(|e| ClientError::Deserialize(e.to_string()))?;
            if obs_res.recorded {
                observed_count += 1;
            }
            step_reports.push(HarnessStepReport {
                step_id: step.step_id.clone(),
                hook: step.hook,
                decision: ExecutionDecision::Allow,
                executed: false,
                outcome_code: "observed_only".to_owned(),
                coverage: ExecutionCoverage::Observed,
                reason: Some("after_action is strictly Observed telemetry".to_owned()),
            });
            continue;
        }

        let auth_params = AgentAuthorizeParams {
            request: req.clone(),
            require_human_confirm: true,
        };
        let auth_val = serde_json::to_value(&auth_params)
            .map_err(|e| ClientError::Serialize(e.to_string()))?;

        let (decision, human_confirmed, cov_at_eval, reason) =
            match bridge.call_bridge(METHOD_AGENT_AUTHORIZE, auth_val) {
                Ok(raw) => {
                    let auth: AgentAuthorizeResult = serde_json::from_value(raw)
                        .map_err(|e| ClientError::Deserialize(e.to_string()))?;
                    let confirmed = match auth.decision {
                        ExecutionDecision::Allow => false,
                        ExecutionDecision::Confirm => auth.authorized,
                        ExecutionDecision::Deny => false,
                    };
                    (auth.decision, confirmed, auth.coverage, auth.reason)
                }
                Err(err) => {
                    // Fail closed on bridge timeout / disconnect / auth error!
                    (
                        ExecutionDecision::Deny,
                        false,
                        ExecutionCoverage::Degraded,
                        Some(format!("bridge error failed closed: {err}")),
                    )
                }
            };

        let outcome = executor.execute_with_decision(
            &req,
            decision,
            human_confirmed,
            &step.tool_name,
            step.args.clone(),
        );
        let outcome_code = match &outcome {
            ToolExecutionOutcome::Executed { .. } => "executed",
            ToolExecutionOutcome::Blocked { .. } => "blocked",
            ToolExecutionOutcome::AwaitingConfirmation { .. } => "awaiting_confirmation",
        };

        let obs = AgentObserveParams {
            session_id: req.session_id.clone(),
            adapter_id: ADAPTER_ID.to_owned(),
            hook: ExecutionHookKind::AfterAction,
            action: req.action,
            summary: format!("{}: {outcome_code}", step.tool_name),
            outcome_code: outcome_code.to_owned(),
            duration_ms: 1,
            coverage: ExecutionCoverage::Observed,
        };
        if let Ok(obs_val) = serde_json::to_value(&obs)
            && let Ok(obs_raw) = bridge.call_bridge(METHOD_AGENT_OBSERVE, obs_val)
            && let Ok(obs_res) = serde_json::from_value::<AgentObserveResult>(obs_raw)
            && obs_res.recorded
        {
            observed_count += 1;
        }

        step_reports.push(HarnessStepReport {
            step_id: step.step_id.clone(),
            hook: step.hook,
            decision,
            executed: outcome.was_executed(),
            outcome_code: outcome_code.to_owned(),
            coverage: cov_at_eval,
            reason,
        });
    }

    // 4. agent/session (Close)
    let close_params = AgentSessionParams {
        session_id: session_id.clone(),
        adapter_id: ADAPTER_ID.to_owned(),
        action: AgentSessionAction::Close,
        primary_scope,
        scopes,
        identity,
        coverage: SessionCoverageSnapshot::with_uniform(reported_cov),
    };
    let _ = bridge.call_bridge(
        METHOD_AGENT_SESSION,
        serde_json::to_value(&close_params).map_err(|e| ClientError::Serialize(e.to_string()))?,
    );

    Ok(HarnessRunReport {
        host_app_id: profile.host_app_id.clone(),
        session_id: session_id.as_str().to_owned(),
        reported_coverage: reported_cov,
        step_reports,
        executed_count: executor.executed_count(),
        blocked_count: executor.blocked_count(),
        observed_count,
    })
}

// ---------------------------------------------------------------------------
// `edda-plugin-rpc/1` "1.1" PluginHandler
// ---------------------------------------------------------------------------

pub struct ReferenceHarnessPlugin {
    host_app_id: Option<String>,
    host_capabilities: Vec<String>,
    sandbox_posture: SandboxPosture,
    os_sandbox_enforced: bool,
}

impl Default for ReferenceHarnessPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl ReferenceHarnessPlugin {
    pub fn new() -> Self {
        Self {
            host_app_id: None,
            host_capabilities: Vec::new(),
            sandbox_posture: SandboxPosture::ObserveOrOff,
            os_sandbox_enforced: false,
        }
    }

    pub fn with_sandbox_posture(mut self, posture: SandboxPosture) -> Self {
        self.sandbox_posture = posture;
        self
    }

    pub fn with_os_sandbox_enforced(mut self, enforced: bool) -> Self {
        self.os_sandbox_enforced = enforced;
        self
    }

    pub fn current_coverage(&self) -> ExecutionCoverage {
        self.sandbox_posture
            .effective_coverage(self.os_sandbox_enforced)
    }
}

impl PluginHandler for ReferenceHarnessPlugin {
    fn on_initialize_v11(
        &mut self,
        ctx: &PluginContext,
        params: &InitializeParamsV11,
    ) -> Result<InitializeResult, RpcErrorObject> {
        self.host_app_id = params.host_app_id.clone();
        self.host_capabilities = params.host_capabilities.clone();
        if let Some(strict) = params
            .settings
            .get("sandbox_strict")
            .and_then(|v| v.as_bool())
        {
            self.sandbox_posture = if strict {
                SandboxPosture::StrictOsEnforced
            } else {
                SandboxPosture::ObserveOrOff
            };
        }
        if let Some(attested) = params
            .settings
            .get("os_sandbox_enforced")
            .and_then(|v| v.as_bool())
        {
            self.os_sandbox_enforced = attested;
        }
        ctx.log_diag(&format!(
            "[reference-harness] initialized v1.1 (host={:?}, caps={:?}, os_sandbox_enforced={}, coverage={})",
            self.host_app_id,
            self.host_capabilities,
            self.os_sandbox_enforced,
            self.current_coverage()
        ));
        Ok(InitializeResult {
            protocol_version: Some(RPC_PROTOCOL_VERSION_1_1.to_owned()),
            name: Some(AGENT_NAME.to_owned()),
            version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            capabilities: vec![
                PluginCapability::CommandsRegister.as_str().to_owned(),
                PluginCapability::AgentRegister.as_str().to_owned(),
                PluginCapability::AgentSession.as_str().to_owned(),
                PluginCapability::AgentObserve.as_str().to_owned(),
                PluginCapability::AgentAuthorize.as_str().to_owned(),
                PluginCapability::AgentToolCall.as_str().to_owned(),
                PluginCapability::ExecutionEvaluate.as_str().to_owned(),
                PluginCapability::ExecutionCoverage.as_str().to_owned(),
            ],
            policies: HARNESS_HOOKS
                .iter()
                .map(|h| h.as_str().to_owned())
                .collect(),
        })
    }

    fn on_command(
        &mut self,
        _ctx: &PluginContext,
        command_id: &str,
        _args: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        match command_id {
            "status" => Ok(serde_json::json!({
                "adapter_id": ADAPTER_ID,
                "agent_name": AGENT_NAME,
                "host_app_id": self.host_app_id,
                "host_capabilities": self.host_capabilities,
                "sandbox_posture": self.sandbox_posture,
                "os_sandbox_enforced": self.os_sandbox_enforced,
                "coverage": self.current_coverage(),
                "nominal_coverage": self.current_coverage(),
                "supported_hooks": HARNESS_HOOKS,
            })),
            "limitations" => serde_json::to_value(honest_limitations())
                .map_err(|e| RpcErrorObject::internal(e.to_string())),
            "run_sample_plan" => {
                let mut exec = FakeToolExecutor::new();
                let profile = HostProfile::headless_workspace_preset(false, self.sandbox_posture)
                    .with_os_sandbox_enforced(self.os_sandbox_enforced);
                let step = HarnessStep {
                    step_id: "sample-1".to_owned(),
                    hook: ExecutionHookKind::BeforeToolCall,
                    tool_name: "echo".to_owned(),
                    preview: "echo synthetic-check".to_owned(),
                    path: None,
                    host: None,
                    port: None,
                    scheme: None,
                    program: None,
                    pid: None,
                    secret_ref_id: None,
                    args: serde_json::json!({"msg": "ok"}),
                    human_confirmed: false,
                };
                let req = build_execution_request(&step, &profile);
                let out = exec.execute_with_decision(
                    &req,
                    ExecutionDecision::Allow,
                    false,
                    &step.tool_name,
                    step.args,
                );
                Ok(serde_json::json!({
                    "executed": out.was_executed(),
                    "coverage": self.current_coverage(),
                    "host_app_id": self.host_app_id,
                }))
            }
            _ => Err(RpcErrorObject::method_not_found(command_id)),
        }
    }

    fn on_execution_evaluate(
        &mut self,
        _ctx: &PluginContext,
        params: &ExecutionEvaluateParams,
    ) -> Result<ExecutionVerdictResult, RpcErrorObject> {
        if params.request.hook == ExecutionHookKind::AfterAction {
            return Ok(ExecutionVerdictResult::allow().with_coverage(ExecutionCoverage::Observed));
        }
        if !params.request.observed_coverage.can_block_pre_exec() {
            return Ok(ExecutionVerdictResult::confirm(
                "Harness execution coverage cannot block pre-execution",
                "harness_coverage_insufficient",
            )
            .with_coverage(params.request.observed_coverage));
        }
        Ok(ExecutionVerdictResult::allow().with_coverage(self.current_coverage()))
    }

    fn on_execution_coverage(
        &mut self,
        _ctx: &PluginContext,
        params: &ExecutionCoverageParams,
    ) -> Result<ExecutionCoverageResult, RpcErrorObject> {
        let cov = self.current_coverage();
        let mut domains = BTreeMap::new();
        for domain in CoverageDomain::ALL {
            domains.insert(domain, cov);
        }
        let snapshot = SessionCoverageSnapshot { domains };
        let aggregate_coverage = snapshot.minimum_coverage();
        Ok(ExecutionCoverageResult {
            session_id: params.session_id.clone(),
            snapshot: Some(snapshot),
            aggregate_coverage,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_harness_supports_before_command_and_honest_cooperative_coverage() {
        let profile = HostProfile::edda_preset(false, SandboxPosture::ObserveOrOff);
        assert_eq!(profile.reported_coverage(), ExecutionCoverage::Cooperative);
        let step = HarnessStep {
            step_id: "cmd-1".to_owned(),
            hook: ExecutionHookKind::BeforeCommand,
            tool_name: "bash".to_owned(),
            preview: "echo hello".to_owned(),
            path: None,
            host: None,
            port: None,
            scheme: None,
            program: Some("bash".to_owned()),
            pid: None,
            secret_ref_id: None,
            args: serde_json::json!({"command": "echo hello"}),
            human_confirmed: false,
        };
        let req = build_execution_request(&step, &profile);
        assert_eq!(req.hook, ExecutionHookKind::BeforeCommand);
        assert_eq!(req.action, ExecutionAction::ShellCommand);
        assert_eq!(req.coverage_domain, CoverageDomain::CommandExec);
        assert_eq!(req.observed_coverage, ExecutionCoverage::Cooperative);
        assert_eq!(
            effective_session_id_with(Some("edda-exec-harness"), "ses-harness-edda-1"),
            ExecutionSessionId::new("edda-exec-harness")
        );
    }
}
