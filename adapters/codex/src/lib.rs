//! OpenAI Codex CLI adapter supporting:
//! 1. `codex app-server` JSON-RPC 2.0 bidirectional approval bridge
//!    (`item/commandExecution/requestApproval`, `item/fileChange/requestApproval`,
//!    `item/tool/requestApproval` -> `BeforeCommand` / `BeforeFileWrite` / `BeforeToolCall`).
//! 2. `hooks.json` (`SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`) stdin/stdout + exit code 2.
//! 3. `edda-plugin-rpc/1` `"1.1"` plugin interface (`--plugin-rpc`).
//! 4. Atomic consented `hooks.json` & `config.toml` snippet installer/uninstaller.

use std::collections::BTreeMap;
use std::io::{BufReader, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};

use edda_plugin_sdk::protocol::{
    AgentAuthorizeParams, AgentAuthorizeResult, AgentObserveParams, AgentObserveResult,
    AgentRegisterParams, AgentSessionAction, AgentSessionParams, AgentSessionResult,
    CoverageDomain, EffectiveProtection, ExecutionAction, ExecutionActor, ExecutionActorKind,
    ExecutionCapability, ExecutionContext, ExecutionCoverage, ExecutionCoverageParams,
    ExecutionCoverageResult, ExecutionDecision, ExecutionEvaluateParams, ExecutionHookKind,
    ExecutionIdentity, ExecutionOrigin, ExecutionRequest, ExecutionRequestId, ExecutionResource,
    ExecutionSessionId, ExecutionTarget, ExecutionVerdictResult, HostApplicationId, HostCapability,
    InitializeParamsV11, InitializeResult, JSONRPC_VERSION, MAX_FRAME_BYTES,
    METHOD_AGENT_AUTHORIZE, METHOD_AGENT_OBSERVE, METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION,
    PluginCapability, ProtectionOrigin, ProtectionOverride, RPC_PROTOCOL_VERSION_1_1, ResourceKind,
    RpcErrorObject, RpcId, RpcResponse, ScopeRef, ScopeTargetDigest, SensitivityTier,
    SessionCoverageSnapshot, encode_ndjson_frame, read_ndjson_line_bounded, sha256_hex,
};
use edda_plugin_sdk::turn::{
    EddaSessionEnv, build_session_start_additional_context, build_session_start_hook_output,
};
use edda_plugin_sdk::{AdapterClient, ClientError, PluginContext, PluginHandler};
use serde::{Deserialize, Serialize};

pub const ADAPTER_ID: &str = "com.edda.adapter.codex";
pub const ADAPTER_SHORT_ID: &str = "codex";
pub const AGENT_NAME: &str = "OpenAI Codex CLI";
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
        .unwrap_or("codex-session-default");
    ExecutionSessionId::new(raw)
}

fn is_not_registered_error(err: &ClientError) -> bool {
    matches!(
        err,
        ClientError::Remote(rpc_err)
            if rpc_err.message.to_ascii_lowercase().contains("not registered")
    )
}

fn register_adapter_with_bridge<B: BridgeRpcCaller>(
    bridge: &mut B,
    reported_coverage: ExecutionCoverage,
) -> Result<(), ClientError> {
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
        reported_coverage,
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

/// Sends an `agent/cancel` notification/request to clean up aborted Codex operations.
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

pub fn classify_codex_tool(tool: &str) -> (ExecutionHookKind, ExecutionAction, CoverageDomain) {
    match tool.trim().to_ascii_lowercase().as_str() {
        "bash" | "shell" | "command" | "local_shell" | "exec" | "run_shell_command" => (
            ExecutionHookKind::BeforeCommand,
            ExecutionAction::ShellCommand,
            CoverageDomain::CommandExec,
        ),
        "write" | "edit" | "write_file" | "edit_file" | "apply_patch" | "filechange" => (
            ExecutionHookKind::BeforeFileWrite,
            ExecutionAction::FileWrite,
            CoverageDomain::FileSystem,
        ),
        "read" | "read_file" | "glob" | "grep" | "view_file" | "ls" => (
            ExecutionHookKind::BeforeFileRead,
            ExecutionAction::FileRead,
            CoverageDomain::FileSystem,
        ),
        "delete" | "delete_file" | "remove_file" | "rm" => (
            ExecutionHookKind::BeforeFileDelete,
            ExecutionAction::FileDelete,
            CoverageDomain::FileSystem,
        ),
        "webfetch" | "web_fetch" | "websearch" | "fetch" | "http_request" => (
            ExecutionHookKind::BeforeNetworkRequest,
            ExecutionAction::NetworkRequest,
            CoverageDomain::Network,
        ),
        _ => (
            ExecutionHookKind::BeforeToolCall,
            ExecutionAction::ToolCall,
            CoverageDomain::ToolCall,
        ),
    }
}

const TOML_SNIPPET_BEGIN: &str = "# BEGIN EDDA CODEX ADAPTER";
const TOML_SNIPPET_END: &str = "# END EDDA CODEX ADAPTER";

pub const CODEX_HOOK_EVENTS: [&str; 5] = [
    "SessionStart",
    "PreToolUse",
    "PostToolUse",
    "Stop",
    "UserPromptSubmit",
];

static REQUEST_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CodexApprovalPolicy {
    #[default]
    OnRequest,
    Never,
    Granular,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodexLimitations {
    pub adapter_id: String,
    pub nominal_coverage: ExecutionCoverage,
    pub post_tool_coverage: ExecutionCoverage,
    pub untrusted_dir_coverage: ExecutionCoverage,
    pub plain_tui_coverage: ExecutionCoverage,
    pub limitations: Vec<String>,
}

pub fn honest_limitations() -> CodexLimitations {
    CodexLimitations {
        adapter_id: ADAPTER_ID.to_owned(),
        nominal_coverage: ExecutionCoverage::Cooperative,
        post_tool_coverage: ExecutionCoverage::Observed,
        untrusted_dir_coverage: ExecutionCoverage::Unavailable,
        plain_tui_coverage: ExecutionCoverage::Observed,
        limitations: vec![
            "Cooperative when launched via `codex app-server` JSON-RPC 2.0 or with trusted hooks.json.".to_owned(),
            "Project-local .codex/hooks.json and .codex/config.toml are disabled by Codex CLI in untrusted directories unless explicitly trusted/reviewed (/hooks).".to_owned(),
            "Under approval_policy = \"never\", unhandled approvals fail/cancel rather than prompting; the adapter never auto-accepts.".to_owned(),
            "Plain TUI `codex` without `app-server` or installed hooks degrades to Observed / Unavailable.".to_owned(),
            "PostToolUse and Stop hooks are strictly Observed (post-hoc audit only; cannot reverse executed commands or file changes).".to_owned(),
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexBridgeOptions {
    pub host_app_id: String,
    pub host_capabilities: Vec<String>,
    pub protected_scope: bool,
    pub directory_trusted: bool,
    pub approval_policy: CodexApprovalPolicy,
}

impl Default for CodexBridgeOptions {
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
            directory_trusted: true,
            approval_policy: CodexApprovalPolicy::OnRequest,
        }
    }
}

impl CodexBridgeOptions {
    pub fn effective_pre_exec_coverage(&self) -> ExecutionCoverage {
        if !self.directory_trusted {
            ExecutionCoverage::Unavailable
        } else {
            ExecutionCoverage::Cooperative
        }
    }
}

mod app_server;
mod hooks;
mod install;
mod plugin;

pub use app_server::*;
pub use hooks::*;
pub use install::*;
pub use plugin::*;

#[cfg(test)]
mod tests;
