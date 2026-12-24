//! Google Gemini CLI official hook adapter (`BeforeTool`, `AfterTool`,
//! `BeforeAgent`, `AfterAgent`, `Notification`) + `edda-plugin-rpc/1` `"1.1"` plugin interface
//! + atomic consented `settings.json` installer/uninstaller.

mod hooks;
mod install;
mod request;

pub use hooks::*;
pub use install::*;
pub use request::*;

use edda_adapter_install::{FileError, atomic_replace_with_backup, validate_target_not_symlink};
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use edda_plugin_sdk::protocol::{
    AgentAuthorizeParams, AgentAuthorizeResult, AgentObserveParams, AgentObserveResult,
    AgentRegisterParams, AgentSessionAction, AgentSessionParams, AgentSessionResult,
    CoverageDomain, EffectiveProtection, ExecutionAction, ExecutionActor, ExecutionActorKind,
    ExecutionCapability, ExecutionContext, ExecutionCoverage, ExecutionCoverageParams,
    ExecutionCoverageResult, ExecutionDecision, ExecutionEvaluateParams, ExecutionHookKind,
    ExecutionIdentity, ExecutionOrigin, ExecutionRequest, ExecutionRequestId, ExecutionResource,
    ExecutionSessionId, ExecutionTarget, ExecutionVerdictResult, HostApplicationId, HostCapability,
    InitializeParamsV11, InitializeResult, METHOD_AGENT_AUTHORIZE, METHOD_AGENT_OBSERVE,
    METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION, PluginCapability, ProtectionOrigin,
    ProtectionOverride, RPC_PROTOCOL_VERSION_1_1, ResourceKind, RpcErrorObject, ScopeRef,
    ScopeTargetDigest, SensitivityTier, SessionCoverageSnapshot, sha256_hex,
};
use edda_plugin_sdk::{AdapterClient, ClientError, PluginContext, PluginHandler};
use serde::{Deserialize, Serialize};

pub const ADAPTER_ID: &str = "com.edda.adapter.gemini-cli";
pub const ADAPTER_SHORT_ID: &str = "gemini-cli";
pub const AGENT_NAME: &str = "Gemini CLI";
pub const EDDA_MANAGED_MARKER_KEY: &str = "edda_adapter_id";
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
pub fn effective_session_id(native_session_id: Option<&str>) -> ExecutionSessionId {
    effective_session_id_with(
        std::env::var(EDDA_EXECUTION_SESSION_ID_ENV).ok().as_deref(),
        native_session_id,
    )
}

fn effective_session_id_with(
    env_override: Option<&str>,
    native_session_id: Option<&str>,
) -> ExecutionSessionId {
    if let Some(env_sid) = env_override.map(str::trim).filter(|s| !s.is_empty()) {
        return ExecutionSessionId::new(env_sid);
    }
    let raw = native_session_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("gemini-session-default");
    ExecutionSessionId::new(raw)
}

fn is_not_registered_error(err: &ClientError) -> bool {
    matches!(
        err,
        ClientError::Remote(rpc_err)
            if rpc_err.message.to_ascii_lowercase().contains("not registered")
    )
}

fn register_adapter_with_bridge<B: BridgeRpcCaller>(bridge: &mut B) -> Result<(), ClientError> {
    let params = AgentRegisterParams {
        adapter_id: ADAPTER_ID.to_owned(),
        agent_name: AGENT_NAME.to_owned(),
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        supported_hooks: vec![
            ExecutionHookKind::BeforeCommand,
            ExecutionHookKind::BeforeFileRead,
            ExecutionHookKind::BeforeFileWrite,
            ExecutionHookKind::BeforeFileDelete,
            ExecutionHookKind::BeforeNetworkRequest,
            ExecutionHookKind::BeforeToolCall,
            ExecutionHookKind::AfterAction,
        ],
        reported_coverage: ExecutionCoverage::Cooperative,
        capabilities: vec![
            PluginCapability::AgentRegister.as_str().to_owned(),
            PluginCapability::AgentSession.as_str().to_owned(),
            PluginCapability::AgentObserve.as_str().to_owned(),
            PluginCapability::AgentAuthorize.as_str().to_owned(),
            PluginCapability::AgentToolCall.as_str().to_owned(),
            PluginCapability::ExecutionEvaluate.as_str().to_owned(),
        ],
        os_pid: Some(std::process::id()),
        executable_path: None,
    };
    let val = serde_json::to_value(&params).map_err(|e| ClientError::Serialize(e.to_string()))?;
    let _ = bridge.call_bridge(METHOD_AGENT_REGISTER, val)?;
    Ok(())
}

/// Sends an `agent/cancel` request to Edda's adapter bridge so pending operations can be
/// aborted cleanly when Gemini CLI cancels a turn or tool call.
pub fn send_cancel<B: BridgeRpcCaller>(
    bridge: &mut B,
    session_id: &str,
    pending_id: Option<&str>,
    reason: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    let effective_sid = effective_session_id(Some(session_id));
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

pub const GEMINI_HOOK_EVENTS: [&str; 4] = ["BeforeTool", "AfterTool", "BeforeAgent", "AfterAgent"];

static REQUEST_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeminiCliLimitations {
    pub adapter_id: String,
    pub nominal_coverage: ExecutionCoverage,
    pub post_tool_coverage: ExecutionCoverage,
    pub unhooked_or_remote_coverage: ExecutionCoverage,
    pub limitations: Vec<String>,
}

pub fn honest_limitations() -> GeminiCliLimitations {
    GeminiCliLimitations {
        adapter_id: ADAPTER_ID.to_owned(),
        nominal_coverage: ExecutionCoverage::Cooperative,
        post_tool_coverage: ExecutionCoverage::Observed,
        unhooked_or_remote_coverage: ExecutionCoverage::Unavailable,
        limitations: vec![
            "Cooperative when BeforeTool hook is installed and bridged to Edda's local authenticated IPC.".to_owned(),
            "AfterTool and AfterAgent are strictly Observed (post-execution logging/telemetry only; cannot reverse executed tools).".to_owned(),
            "Stdout must contain strictly valid JSON on exit 0; any non-JSON stdout breaks Gemini CLI hook parsing.".to_owned(),
            "\"ask\" decision overrides --yolo and allowlists inside Gemini CLI CoreToolScheduler.".to_owned(),
            "Unhooked or remote invocations degrade to Observed / Unavailable.".to_owned(),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GeminiHookEventKind {
    BeforeTool,
    AfterTool,
    BeforeAgent,
    AfterAgent,
    Notification,
    SessionStart,
    SessionEnd,
}

impl GeminiHookEventKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "BeforeTool" => Some(Self::BeforeTool),
            "AfterTool" => Some(Self::AfterTool),
            "BeforeAgent" => Some(Self::BeforeAgent),
            "AfterAgent" => Some(Self::AfterAgent),
            "Notification" => Some(Self::Notification),
            "SessionStart" => Some(Self::SessionStart),
            "SessionEnd" => Some(Self::SessionEnd),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BeforeTool => "BeforeTool",
            Self::AfterTool => "AfterTool",
            Self::BeforeAgent => "BeforeAgent",
            Self::AfterAgent => "AfterAgent",
            Self::Notification => "Notification",
            Self::SessionStart => "SessionStart",
            Self::SessionEnd => "SessionEnd",
        }
    }
}

/// Official Gemini CLI hook stdin JSON payload.
/// Accepts both `tool_input` and `args` (Gemini CLI docs / CoreToolScheduler).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeminiHookInput {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    pub hook_event_name: String,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub tool_input: Option<serde_json::Value>,
    #[serde(default)]
    pub args: Option<serde_json::Value>,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub tool_response: Option<serde_json::Value>,
}

impl GeminiHookInput {
    pub fn effective_tool_args(&self) -> serde_json::Value {
        self.tool_input
            .clone()
            .or_else(|| self.args.clone())
            .unwrap_or(serde_json::Value::Null)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeminiDecision {
    Allow,
    Deny,
    Ask,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeminiToolDecisionOutput {
    pub decision: GeminiDecision,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeminiHookOutcome {
    pub exit_code: i32,
    pub stdout_json: serde_json::Value,
    pub stderr_message: Option<String>,
    pub coverage: ExecutionCoverage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeminiHookOptions {
    pub host_app_id: String,
    pub host_capabilities: Vec<String>,
    pub protected_scope: bool,
}

impl Default for GeminiHookOptions {
    fn default() -> Self {
        Self {
            host_app_id: "edda".to_owned(),
            host_capabilities: vec![
                HostCapability::WORKSPACE.to_owned(),
                HostCapability::SESSION.to_owned(),
                HostCapability::AGENT.to_owned(),
                HostCapability::PROCESS.to_owned(),
            ],
            protected_scope: false,
        }
    }
}

pub struct GeminiCliPlugin {
    host_app_id: Option<String>,
    host_capabilities: Vec<String>,
    coverage: ExecutionCoverage,
}

impl Default for GeminiCliPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl GeminiCliPlugin {
    pub fn new() -> Self {
        Self {
            host_app_id: None,
            host_capabilities: Vec::new(),
            coverage: ExecutionCoverage::Cooperative,
        }
    }
}

impl PluginHandler for GeminiCliPlugin {
    fn on_initialize_v11(
        &mut self,
        ctx: &PluginContext,
        params: &InitializeParamsV11,
    ) -> Result<InitializeResult, RpcErrorObject> {
        self.host_app_id = params.host_app_id.clone();
        self.host_capabilities = params.host_capabilities.clone();
        ctx.log_diag(&format!(
            "[gemini-cli] initialized v1.1 (host={:?}, caps={:?})",
            self.host_app_id, self.host_capabilities
        ));
        Ok(InitializeResult {
            protocol_version: Some(RPC_PROTOCOL_VERSION_1_1.to_owned()),
            name: Some("Gemini CLI Adapter".to_owned()),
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
            policies: Vec::new(),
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
                "coverage": self.coverage,
                "nominal_coverage": self.coverage,
                "post_tool_coverage": ExecutionCoverage::Observed,
                "supported_hooks": GEMINI_HOOK_EVENTS,
            })),
            "limitations" => serde_json::to_value(honest_limitations())
                .map_err(|e| RpcErrorObject::internal(e.to_string())),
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
                "Gemini CLI session lacks active BeforeTool hook coverage",
                "gemini_coverage_insufficient",
            )
            .with_coverage(params.request.observed_coverage));
        }
        Ok(ExecutionVerdictResult::allow().with_coverage(self.coverage))
    }

    fn on_execution_coverage(
        &mut self,
        _ctx: &PluginContext,
        params: &ExecutionCoverageParams,
    ) -> Result<ExecutionCoverageResult, RpcErrorObject> {
        let mut domains = BTreeMap::new();
        domains.insert(CoverageDomain::ToolCall, self.coverage);
        domains.insert(CoverageDomain::CommandExec, self.coverage);
        domains.insert(CoverageDomain::FileSystem, self.coverage);
        domains.insert(CoverageDomain::Network, self.coverage);
        domains.insert(CoverageDomain::ProcessTree, ExecutionCoverage::Observed);
        domains.insert(
            CoverageDomain::CredentialAccess,
            ExecutionCoverage::Observed,
        );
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
mod tests;
