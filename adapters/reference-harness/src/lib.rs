//! Native host-agnostic `edda-adapter-harness` (`supervised_execution_backend`)
//! implementing full `edda-plugin-rpc/1` `"1.1"` + authenticated local bridge
//! across all 8 execution hooks (`before_process_spawn`, `before_tool_call`,
//! `before_file_read`, `before_file_write`, `before_file_delete`,
//! `before_network_request`, `before_secret_access`, `after_action`).

mod plan;
mod plugin;
mod request;

pub use plan::*;
pub use plugin::*;
pub use request::*;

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

#[cfg(test)]
mod tests;
