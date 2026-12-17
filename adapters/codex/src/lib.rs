//! OpenAI Codex CLI adapter supporting:
//! 1. `codex app-server` JSON-RPC 2.0 bidirectional approval bridge
//!    (`item/commandExecution/requestApproval`, `item/fileChange/requestApproval`,
//!    `item/tool/requestApproval` -> `BeforeCommand` / `BeforeFileWrite` / `BeforeToolCall`).
//! 2. `hooks.json` (`SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`) stdin/stdout + exit code 2.
//! 3. `edda-plugin-rpc/1` `"1.1"` plugin interface (`--plugin-rpc`).
//! 4. Atomic consented `hooks.json` & `config.toml` snippet installer/uninstaller.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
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

pub const CODEX_HOOK_EVENTS: [&str; 4] = ["SessionStart", "PreToolUse", "PostToolUse", "Stop"];

static REQUEST_SEQ: AtomicU64 = AtomicU64::new(1);
static INSTALL_SEQ: AtomicU64 = AtomicU64::new(1);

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

// ---------------------------------------------------------------------------
// 1. `codex app-server` JSON-RPC 2.0 Bidirectional Approval Bridge
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppServerDecision {
    Accept,
    Decline,
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppServerApprovalResponse {
    pub decision: AppServerDecision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct IncomingAppServerFrame {
    #[serde(default)]
    pub jsonrpc: Option<String>,
    #[serde(default)]
    pub id: Option<RpcId>,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

fn extract_command_preview(params: &serde_json::Value) -> String {
    if let Some(cmd_str) = params.get("command").and_then(|v| v.as_str()) {
        return cmd_str.to_owned();
    }
    if let Some(arr) = params.get("command").and_then(|v| v.as_array()) {
        let joined: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
        if !joined.is_empty() {
            return joined.join(" ");
        }
    }
    if let Some(parsed) = params.get("parsedCmd").and_then(|v| v.as_str()) {
        return parsed.to_owned();
    }
    params.to_string()
}

fn extract_file_paths(params: &serde_json::Value) -> Vec<String> {
    let mut paths = Vec::new();
    if let Some(p) = params.get("path").and_then(|v| v.as_str()) {
        paths.push(p.to_owned());
    }
    if let Some(root) = params.get("grantRoot").and_then(|v| v.as_str())
        && paths.is_empty()
    {
        paths.push(root.to_owned());
    }
    if let Some(arr) = params.get("changes").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(p) = item
                .get("path")
                .or_else(|| item.get("file"))
                .and_then(|v| v.as_str())
            {
                paths.push(p.to_owned());
            }
        }
    }
    if let Some(arr) = params.get("files").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(p) = item.as_str() {
                paths.push(p.to_owned());
            }
        }
    }
    paths
}

fn build_codex_execution_request(
    hook: ExecutionHookKind,
    action: ExecutionAction,
    domain: CoverageDomain,
    session_id_raw: &str,
    preview: String,
    file_paths: &[String],
    opts: &CodexBridgeOptions,
) -> ExecutionRequest {
    let req_id = ExecutionRequestId(REQUEST_SEQ.fetch_add(1, Ordering::Relaxed));
    let session_id = effective_session_id(if session_id_raw.trim().is_empty() {
        None
    } else {
        Some(session_id_raw)
    });
    let agent_scope = ScopeRef::agent(ADAPTER_SHORT_ID);
    let protection = EffectiveProtection {
        protected: opts.protected_scope,
        origin: if opts.protected_scope {
            ProtectionOrigin::WorkspaceRule
        } else {
            ProtectionOrigin::None
        },
        override_mode: if opts.protected_scope {
            ProtectionOverride::Protected
        } else {
            ProtectionOverride::Inherit
        },
    };

    let mut targets = Vec::new();
    let mut resources = Vec::new();
    for path in file_paths {
        targets.push(ExecutionTarget::FilePath {
            path: path.clone(),
            resolved: None,
        });
        resources.push(ExecutionResource {
            kind: ResourceKind::File,
            uri_or_id: path.clone(),
            scope: agent_scope.clone(),
            sensitivity: SensitivityTier::Confidential,
        });
    }
    targets.push(ExecutionTarget::Scope {
        scope: agent_scope.clone(),
        protection,
    });
    if resources.is_empty() {
        resources.push(ExecutionResource {
            kind: ResourceKind::Tool,
            uri_or_id: format!("codex://{}", hook.as_str()),
            scope: agent_scope.clone(),
            sensitivity: SensitivityTier::Internal,
        });
    }

    let mut identity = ExecutionIdentity::declared(
        format!("adapter:{ADAPTER_SHORT_ID}"),
        ExecutionActorKind::AgentAdapter,
    );
    identity.os_pid = Some(std::process::id());
    identity.adapter_id = Some(ADAPTER_ID.to_owned());
    identity.channel_id = Some("codex_bridge".to_owned());

    let scopes = vec![ScopeRef::session(session_id.as_str()), agent_scope.clone()];
    let digest = ScopeTargetDigest::compute(
        1,
        &[
            (ScopeRef::session(session_id.as_str()), protection),
            (agent_scope.clone(), protection),
        ],
    );

    let payload_bytes = preview.len();
    let payload_hash = ExecutionRequest::hash_payload(preview.as_bytes());
    let required_capability = match action {
        ExecutionAction::FileWrite | ExecutionAction::FileRead | ExecutionAction::FileDelete => {
            Some(ExecutionCapability::AccessFile)
        }
        _ => Some(ExecutionCapability::InvokeTool),
    };

    ExecutionRequest {
        request_id: req_id,
        hook,
        action,
        session_id,
        actor: ExecutionActor::new(
            format!("adapter:{ADAPTER_SHORT_ID}"),
            ExecutionActorKind::AgentAdapter,
        )
        .with_display_name(AGENT_NAME),
        identity,
        context: ExecutionContext {
            host_app_id: HostApplicationId::new(opts.host_app_id.as_str()),
            host_capabilities: opts.host_capabilities.clone(),
            origin: ExecutionOrigin::AgentHook,
            scopes,
            active_scope: Some(agent_scope),
            scope_target_digest: digest,
            policy_epoch: 1,
            snapshot: None,
        },
        targets,
        resources,
        required_capability,
        payload_hash,
        payload_bytes,
        preview: Some(preview),
        coverage_domain: domain,
        observed_coverage: opts.effective_pre_exec_coverage(),
        policy_hash: sha256_hex(b"codex-adapter-v1"),
        any_protected: opts.protected_scope,
        shell_capable_preexec: opts.directory_trusted,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    }
}

/// Handles a single `codex app-server` JSON-RPC 2.0 request or notification line,
/// returning an optional JSON-RPC response frame to write back to `codex app-server`.
pub fn handle_app_server_line<B: BridgeRpcCaller>(
    bridge: &mut B,
    line: &[u8],
    opts: &CodexBridgeOptions,
) -> Result<Option<RpcResponse>, RpcErrorObject> {
    let raw_str = std::str::from_utf8(line)
        .map_err(|e| RpcErrorObject::new(-32700, format!("invalid UTF-8: {e}")))?;
    let frame: IncomingAppServerFrame = serde_json::from_str(raw_str)
        .map_err(|e| RpcErrorObject::new(-32700, format!("invalid JSON: {e}")))?;

    if let Some(ver) = &frame.jsonrpc
        && ver != JSONRPC_VERSION
    {
        return Err(RpcErrorObject::new(
            -32600,
            format!("unsupported jsonrpc version '{ver}'"),
        ));
    }

    let Some(id) = frame.id else {
        let sid = frame
            .params
            .get("threadId")
            .or_else(|| frame.params.get("sessionId"))
            .and_then(|v| v.as_str())
            .unwrap_or("codex-app-server");
        if matches!(frame.method.as_str(), "turn/aborted" | "item/cancelled") {
            let pending_id = frame
                .params
                .get("itemId")
                .or_else(|| frame.params.get("pending_id"))
                .and_then(|v| v.as_str());
            if send_cancel(bridge, sid, pending_id, Some(frame.method.as_str())).is_err() {
                let obs = AgentObserveParams {
                    session_id: ExecutionSessionId::new(sid),
                    adapter_id: ADAPTER_ID.to_owned(),
                    hook: ExecutionHookKind::AfterAction,
                    action: ExecutionAction::AgentAction,
                    summary: format!("codex app-server cancelled {}", frame.method),
                    outcome_code: "cancelled".to_owned(),
                    duration_ms: 0,
                    coverage: ExecutionCoverage::Observed,
                };
                if let Ok(val) = serde_json::to_value(&obs) {
                    let _ = bridge.call_bridge(METHOD_AGENT_OBSERVE, val);
                }
            }
            return Ok(None);
        }
        // Notification path (`item/completed`, `turn/completed`, etc.) -> Observed telemetry.
        if matches!(
            frame.method.as_str(),
            "item/completed" | "turn/completed" | "execCommand/completed"
        ) {
            let effective_sid = effective_session_id(Some(sid));
            let native_suffix = if effective_sid.as_str() == sid {
                String::new()
            } else {
                format!(" (native_session={sid})")
            };
            let obs = AgentObserveParams {
                session_id: effective_sid,
                adapter_id: ADAPTER_ID.to_owned(),
                hook: ExecutionHookKind::AfterAction,
                action: ExecutionAction::ToolCall,
                summary: format!(
                    "codex app-server notification {}{native_suffix}",
                    frame.method
                ),
                outcome_code: "observed".to_owned(),
                duration_ms: 0,
                coverage: ExecutionCoverage::Observed,
            };
            if let Ok(val) = serde_json::to_value(&obs) {
                match bridge.call_bridge(METHOD_AGENT_OBSERVE, val.clone()) {
                    Ok(_) => {}
                    Err(err) if is_not_registered_error(&err) => {
                        if register_adapter_with_bridge(bridge, opts.effective_pre_exec_coverage())
                            .is_ok()
                        {
                            let _ = bridge.call_bridge(METHOD_AGENT_OBSERVE, val);
                        }
                    }
                    Err(_) => {}
                }
            }
        }
        return Ok(None);
    };

    let session_raw = frame
        .params
        .get("threadId")
        .or_else(|| frame.params.get("sessionId"))
        .and_then(|v| v.as_str())
        .unwrap_or("codex-app-server");

    let req = match frame.method.as_str() {
        "item/commandExecution/requestApproval" | "execCommandApproval" => {
            let preview = extract_command_preview(&frame.params);
            build_codex_execution_request(
                ExecutionHookKind::BeforeCommand,
                ExecutionAction::ShellCommand,
                CoverageDomain::CommandExec,
                session_raw,
                preview,
                &[],
                opts,
            )
        }
        "item/fileChange/requestApproval" | "applyPatchApproval" => {
            let files = extract_file_paths(&frame.params);
            let preview = if files.is_empty() {
                format!("fileChange {}", frame.params)
            } else {
                format!("fileChange {}", files.join(", "))
            };
            build_codex_execution_request(
                ExecutionHookKind::BeforeFileWrite,
                ExecutionAction::FileWrite,
                CoverageDomain::FileSystem,
                session_raw,
                preview,
                &files,
                opts,
            )
        }
        "item/tool/requestApproval" | "item/mcpToolCall/requestApproval" | "tool/call" => {
            let tool = frame
                .params
                .get("toolName")
                .or_else(|| frame.params.get("tool"))
                .and_then(|v| v.as_str())
                .unwrap_or("tool");
            let (hook, action, domain) = classify_codex_tool(tool);
            let files = extract_file_paths(&frame.params);
            let preview = format!("{tool} {}", frame.params);
            build_codex_execution_request(hook, action, domain, session_raw, preview, &files, opts)
        }
        other => {
            return Ok(Some(RpcResponse::err(
                id,
                RpcErrorObject::method_not_found(other),
            )));
        }
    };

    let resp_payload = evaluate_app_server_approval(bridge, req, opts);
    let val =
        serde_json::to_value(&resp_payload).map_err(|e| RpcErrorObject::internal(e.to_string()))?;
    Ok(Some(RpcResponse::ok(id, val)))
}

fn evaluate_app_server_approval<B: BridgeRpcCaller>(
    bridge: &mut B,
    req: ExecutionRequest,
    opts: &CodexBridgeOptions,
) -> AppServerApprovalResponse {
    if opts.approval_policy == CodexApprovalPolicy::Never {
        return AppServerApprovalResponse {
            decision: AppServerDecision::Cancel,
            reason: Some(
                "codex approval_policy=\"never\" cancels unhandled interactive approvals (failing closed)"
                    .to_owned(),
            ),
        };
    }

    let auth_params = AgentAuthorizeParams {
        request: req,
        require_human_confirm: true,
    };
    let Ok(params_val) = serde_json::to_value(&auth_params) else {
        return AppServerApprovalResponse {
            decision: AppServerDecision::Cancel,
            reason: Some("serialization error (failing closed)".to_owned()),
        };
    };

    let raw = match bridge.call_bridge(METHOD_AGENT_AUTHORIZE, params_val) {
        Ok(v) => v,
        Err(err) => {
            return AppServerApprovalResponse {
                decision: AppServerDecision::Cancel,
                reason: Some(format!("Edda security bridge failed closed ({err})")),
            };
        }
    };

    let Ok(auth) = serde_json::from_value::<AgentAuthorizeResult>(raw) else {
        return AppServerApprovalResponse {
            decision: AppServerDecision::Cancel,
            reason: Some("malformed authorization payload from Edda bridge".to_owned()),
        };
    };

    match auth.decision {
        ExecutionDecision::Allow => AppServerApprovalResponse {
            decision: AppServerDecision::Accept,
            reason: auth.reason,
        },
        ExecutionDecision::Confirm if auth.authorized => AppServerApprovalResponse {
            decision: AppServerDecision::Accept,
            reason: auth.reason,
        },
        ExecutionDecision::Confirm => AppServerApprovalResponse {
            decision: AppServerDecision::Decline,
            reason: auth
                .reason
                .or_else(|| Some("Requires explicit human confirmation".to_owned())),
        },
        ExecutionDecision::Deny => AppServerApprovalResponse {
            decision: AppServerDecision::Decline,
            reason: auth
                .reason
                .or_else(|| Some("Blocked by Edda execution policy".to_owned())),
        },
    }
}

/// Runs the bidirectional `codex app-server` NDJSON bridge loop over `reader`/`writer`.
pub fn run_app_server_bridge_io<R: Read, W: Write, B: BridgeRpcCaller>(
    reader: R,
    mut writer: W,
    bridge: &mut B,
    opts: &CodexBridgeOptions,
) -> Result<(), String> {
    let mut buf = BufReader::new(reader);
    loop {
        let line = match read_ndjson_line_bounded(&mut buf) {
            Ok(Some(l)) => l,
            Ok(None) => return Ok(()),
            Err(err) => return Err(format!("app-server read error: {err}")),
        };
        if line.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        match handle_app_server_line(bridge, &line, opts) {
            Ok(Some(resp)) => {
                let encoded = encode_ndjson_frame(&resp).map_err(|e| e.to_string())?;
                if encoded.len() > MAX_FRAME_BYTES {
                    return Err("app-server response exceeded 1 MiB frame limit".to_owned());
                }
                writer
                    .write_all(&encoded)
                    .and_then(|()| writer.flush())
                    .map_err(|e| format!("app-server write error: {e}"))?;
            }
            Ok(None) => {}
            Err(rpc_err) => {
                let resp = RpcResponse::err(RpcId::Number(0), rpc_err);
                let encoded = encode_ndjson_frame(&resp).map_err(|e| e.to_string())?;
                writer
                    .write_all(&encoded)
                    .and_then(|()| writer.flush())
                    .map_err(|e| format!("app-server write error: {e}"))?;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. `hooks.json` (`SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CodexHookEventKind {
    SessionStart,
    PreToolUse,
    PostToolUse,
    Stop,
}

impl CodexHookEventKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "SessionStart" => Some(Self::SessionStart),
            "PreToolUse" => Some(Self::PreToolUse),
            "PostToolUse" => Some(Self::PostToolUse),
            "Stop" => Some(Self::Stop),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionStart => "SessionStart",
            Self::PreToolUse => "PreToolUse",
            Self::PostToolUse => "PostToolUse",
            Self::Stop => "Stop",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CodexHookInput {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    pub hook_event_name: String,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub tool_input: serde_json::Value,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub directory_trusted: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexHookOutcome {
    pub exit_code: i32,
    pub stdout_json: serde_json::Value,
    pub stderr_message: Option<String>,
    pub coverage: ExecutionCoverage,
}

pub fn process_codex_hook<B: BridgeRpcCaller>(
    bridge: &mut B,
    input: &CodexHookInput,
    base_opts: &CodexBridgeOptions,
) -> CodexHookOutcome {
    let mut opts = base_opts.clone();
    if let Some(trusted) = input.directory_trusted {
        opts.directory_trusted = trusted;
    }

    let Some(kind) = CodexHookEventKind::parse(&input.hook_event_name) else {
        let reason = format!(
            "unsupported Codex hook_event_name '{}'",
            input.hook_event_name
        );
        return CodexHookOutcome {
            exit_code: 2,
            stdout_json: serde_json::json!({ "decision": "deny", "reason": reason }),
            stderr_message: Some(reason),
            coverage: ExecutionCoverage::Unsupported,
        };
    };

    let session_id = effective_session_id(input.session_id.as_deref());
    let session_raw = session_id.as_str();

    match kind {
        CodexHookEventKind::SessionStart => {
            let mut cov = opts.effective_pre_exec_coverage();
            let mut identity = ExecutionIdentity::declared(
                format!("adapter:{ADAPTER_SHORT_ID}"),
                ExecutionActorKind::AgentAdapter,
            );
            identity.os_pid = Some(std::process::id());
            identity.adapter_id = Some(ADAPTER_ID.to_owned());
            let mut scopes = vec![
                ScopeRef::session(session_raw),
                ScopeRef::agent(ADAPTER_SHORT_ID),
            ];
            if let Some(native) = input
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != session_raw)
            {
                scopes.push(ScopeRef::session(native));
            }
            let params = AgentSessionParams {
                session_id: session_id.clone(),
                adapter_id: ADAPTER_ID.to_owned(),
                action: AgentSessionAction::Start,
                primary_scope: ScopeRef::agent(ADAPTER_SHORT_ID),
                scopes,
                identity,
                coverage: SessionCoverageSnapshot::with_uniform(cov),
            };
            let mut warn = None;
            if let Err(err) = register_adapter_with_bridge(bridge, cov) {
                cov = ExecutionCoverage::Degraded;
                warn = Some(format!("[codex] SessionStart register notice: {err}"));
            } else if let Ok(val) = serde_json::to_value(&params) {
                match bridge.call_bridge(METHOD_AGENT_SESSION, val) {
                    Ok(raw) => {
                        if let Ok(parsed) = serde_json::from_value::<AgentSessionResult>(raw)
                            && parsed.aggregate_coverage == ExecutionCoverage::Degraded
                        {
                            cov = ExecutionCoverage::Degraded;
                        }
                    }
                    Err(err) => {
                        cov = ExecutionCoverage::Degraded;
                        warn = Some(format!("[codex] SessionStart bridge notice: {err}"));
                    }
                }
            }
            CodexHookOutcome {
                exit_code: 0,
                stdout_json: serde_json::json!({
                    "continue": true,
                    "coverage": cov,
                    "directory_trusted": opts.directory_trusted,
                }),
                stderr_message: warn,
                coverage: cov,
            }
        }
        CodexHookEventKind::PreToolUse => {
            if !opts.directory_trusted {
                let reason = "Codex project directory is untrusted: .codex/hooks.json cannot guarantee pre-execution enforcement (failing closed)".to_owned();
                return CodexHookOutcome {
                    exit_code: 2,
                    stdout_json: serde_json::json!({ "decision": "deny", "reason": reason }),
                    stderr_message: Some(reason),
                    coverage: ExecutionCoverage::Unavailable,
                };
            }

            let tool = input.tool_name.as_deref().unwrap_or("shell");
            let (hook, action, domain) = classify_codex_tool(tool);

            let preview = input
                .command
                .clone()
                .or_else(|| {
                    input
                        .tool_input
                        .get("command")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| format!("{tool} {}", input.tool_input));

            let mut file_paths = Vec::new();
            if let Some(p) = input
                .path
                .as_deref()
                .or_else(|| input.tool_input.get("path").and_then(|v| v.as_str()))
                .or_else(|| input.tool_input.get("file_path").and_then(|v| v.as_str()))
            {
                file_paths.push(p.to_owned());
            }

            let req = build_codex_execution_request(
                hook,
                action,
                domain,
                session_raw,
                preview,
                &file_paths,
                &opts,
            );
            let auth_params = AgentAuthorizeParams {
                request: req,
                require_human_confirm: true,
            };
            let Ok(val) = serde_json::to_value(&auth_params) else {
                let reason = "Codex hook serialization error (failing closed)".to_owned();
                return CodexHookOutcome {
                    exit_code: 2,
                    stdout_json: serde_json::json!({ "decision": "deny", "reason": reason }),
                    stderr_message: Some(reason),
                    coverage: ExecutionCoverage::Degraded,
                };
            };

            let raw = match bridge.call_bridge(METHOD_AGENT_AUTHORIZE, val) {
                Ok(v) => v,
                Err(err) => {
                    let coverage = match err {
                        ClientError::Timeout | ClientError::TransportClosed => {
                            ExecutionCoverage::Degraded
                        }
                        _ => ExecutionCoverage::Unavailable,
                    };
                    let reason = format!("Edda bridge failed closed during PreToolUse: {err}");
                    return CodexHookOutcome {
                        exit_code: 2,
                        stdout_json: serde_json::json!({ "decision": "deny", "reason": reason }),
                        stderr_message: Some(reason),
                        coverage,
                    };
                }
            };

            let Ok(auth) = serde_json::from_value::<AgentAuthorizeResult>(raw) else {
                let reason = "Malformed authorization payload from Edda bridge".to_owned();
                return CodexHookOutcome {
                    exit_code: 2,
                    stdout_json: serde_json::json!({ "decision": "deny", "reason": reason }),
                    stderr_message: Some(reason),
                    coverage: ExecutionCoverage::Degraded,
                };
            };

            match auth.decision {
                ExecutionDecision::Allow => CodexHookOutcome {
                    exit_code: 0,
                    stdout_json: serde_json::json!({
                        "decision": "allow",
                        "reason": auth.reason.unwrap_or_else(|| "Allowed by Edda execution policy".to_owned()),
                    }),
                    stderr_message: None,
                    coverage: auth.coverage,
                },
                ExecutionDecision::Confirm if auth.authorized => CodexHookOutcome {
                    exit_code: 0,
                    stdout_json: serde_json::json!({
                        "decision": "allow",
                        "reason": auth.reason.unwrap_or_else(|| "Approved via host authorization".to_owned()),
                    }),
                    stderr_message: None,
                    coverage: auth.coverage,
                },
                ExecutionDecision::Confirm => {
                    let reason = auth
                        .reason
                        .unwrap_or_else(|| "Requires explicit human confirmation".to_owned());
                    CodexHookOutcome {
                        exit_code: 0,
                        stdout_json: serde_json::json!({
                            "decision": "ask",
                            "reason": reason,
                        }),
                        stderr_message: None,
                        coverage: auth.coverage,
                    }
                }
                ExecutionDecision::Deny => {
                    let reason = auth
                        .reason
                        .unwrap_or_else(|| "Blocked by Edda execution policy".to_owned());
                    CodexHookOutcome {
                        exit_code: 2,
                        stdout_json: serde_json::json!({
                            "decision": "deny",
                            "reason": reason,
                        }),
                        stderr_message: Some(reason),
                        coverage: auth.coverage,
                    }
                }
            }
        }
        CodexHookEventKind::PostToolUse | CodexHookEventKind::Stop => {
            let tool = input.tool_name.as_deref().unwrap_or(kind.as_str());
            let native_suffix = input
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != session_id.as_str())
                .map(|native| format!(" (native_session={native})"))
                .unwrap_or_default();
            let obs = AgentObserveParams {
                session_id: session_id.clone(),
                adapter_id: ADAPTER_ID.to_owned(),
                hook: ExecutionHookKind::AfterAction,
                action: if kind == CodexHookEventKind::PostToolUse {
                    classify_codex_tool(tool).1
                } else {
                    ExecutionAction::AgentAction
                },
                summary: format!("codex {}: {tool}{native_suffix}", kind.as_str()),
                outcome_code: "observed".to_owned(),
                duration_ms: 0,
                coverage: ExecutionCoverage::Observed,
            };
            let mut warn = None;
            if let Ok(val) = serde_json::to_value(&obs) {
                match bridge.call_bridge(METHOD_AGENT_OBSERVE, val.clone()) {
                    Ok(raw) => {
                        let _parsed: Result<AgentObserveResult, _> = serde_json::from_value(raw);
                    }
                    Err(err) if is_not_registered_error(&err) => {
                        if let Err(reg_err) =
                            register_adapter_with_bridge(bridge, opts.effective_pre_exec_coverage())
                        {
                            warn = Some(format!("[codex] post-hoc register warning: {reg_err}"));
                        } else if let Err(retry_err) = bridge.call_bridge(METHOD_AGENT_OBSERVE, val)
                        {
                            warn = Some(format!("[codex] post-hoc observe warning: {retry_err}"));
                        }
                    }
                    Err(err) => {
                        warn = Some(format!("[codex] post-hoc observe warning: {err}"));
                    }
                }
            }
            CodexHookOutcome {
                exit_code: 0,
                stdout_json: serde_json::json!({
                    "continue": true,
                    "coverage": ExecutionCoverage::Observed,
                }),
                stderr_message: warn,
                coverage: ExecutionCoverage::Observed,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3. `edda-plugin-rpc/1` "1.1" PluginHandler
// ---------------------------------------------------------------------------

pub struct CodexPlugin {
    host_app_id: Option<String>,
    host_capabilities: Vec<String>,
    coverage: ExecutionCoverage,
}

impl Default for CodexPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl CodexPlugin {
    pub fn new() -> Self {
        Self {
            host_app_id: None,
            host_capabilities: Vec::new(),
            coverage: ExecutionCoverage::Cooperative,
        }
    }
}

impl PluginHandler for CodexPlugin {
    fn on_initialize_v11(
        &mut self,
        ctx: &PluginContext,
        params: &InitializeParamsV11,
    ) -> Result<InitializeResult, RpcErrorObject> {
        self.host_app_id = params.host_app_id.clone();
        self.host_capabilities = params.host_capabilities.clone();
        ctx.log_diag(&format!(
            "[codex] initialized v1.1 (host={:?}, caps={:?})",
            self.host_app_id, self.host_capabilities
        ));
        Ok(InitializeResult {
            protocol_version: Some(RPC_PROTOCOL_VERSION_1_1.to_owned()),
            name: Some("OpenAI Codex CLI Adapter".to_owned()),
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
                "mechanisms": ["codex app-server", "hooks.json"],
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
                "Codex session lacks trusted hooks.json or app-server approval coverage",
                "codex_coverage_insufficient",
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
        domains.insert(CoverageDomain::CommandExec, self.coverage);
        domains.insert(CoverageDomain::FileSystem, self.coverage);
        domains.insert(CoverageDomain::ToolCall, self.coverage);
        domains.insert(CoverageDomain::Network, ExecutionCoverage::Observed);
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

// ---------------------------------------------------------------------------
// 4. Atomic Consented `hooks.json` & `config.toml` Installer / Uninstaller
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallConsent {
    pub approved: bool,
    pub allow_overwrite: bool,
}

impl InstallConsent {
    pub const fn denied() -> Self {
        Self {
            approved: false,
            allow_overwrite: false,
        }
    }

    pub const fn install_only() -> Self {
        Self {
            approved: true,
            allow_overwrite: false,
        }
    }

    pub const fn allow_update() -> Self {
        Self {
            approved: true,
            allow_overwrite: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallError {
    ConsentRequired,
    OverwriteRequiresConsent(String),
    UnsafeTargetPath(String),
    ParseError(String),
    Io(String),
}

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConsentRequired => {
                f.write_str("explicit user consent is required to modify Codex configuration")
            }
            Self::OverwriteRequiresConsent(msg) => {
                write!(
                    f,
                    "existing adapter entry requires overwrite consent: {msg}"
                )
            }
            Self::UnsafeTargetPath(msg) => write!(f, "unsafe config target path: {msg}"),
            Self::ParseError(msg) => write!(f, "config parse error: {msg}"),
            Self::Io(msg) => write!(f, "config I/O error: {msg}"),
        }
    }
}

impl std::error::Error for InstallError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomicInstallResult {
    pub target_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub modified: bool,
}

fn validate_target_not_symlink(target_path: &Path) -> Result<(), InstallError> {
    if let Ok(meta) = std::fs::symlink_metadata(target_path)
        && meta.file_type().is_symlink()
    {
        return Err(InstallError::UnsafeTargetPath(format!(
            "refusing to modify symlinked config file {}",
            target_path.display()
        )));
    }
    Ok(())
}

fn ensure_parent_dir(parent: &Path) -> Result<(), InstallError> {
    std::fs::create_dir_all(parent)
        .map_err(|e| InstallError::Io(format!("create parent dir {}: {e}", parent.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| InstallError::Io(format!("chmod 0700 {}: {e}", parent.display())))?;
    }
    Ok(())
}

fn atomic_replace_with_backup(
    target_path: &Path,
    new_bytes: &[u8],
) -> Result<Option<PathBuf>, InstallError> {
    validate_target_not_symlink(target_path)?;
    let parent = target_path
        .parent()
        .ok_or_else(|| InstallError::UnsafeTargetPath("target path has no parent".to_owned()))?;
    ensure_parent_dir(parent)?;

    let seq = INSTALL_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");

    let backup_path = if target_path.exists() {
        let bak = parent.join(format!(".{file_name}.edda-bak.{pid}.{seq}"));
        std::fs::copy(target_path, &bak)
            .map_err(|e| InstallError::Io(format!("create backup {}: {e}", bak.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&bak, std::fs::Permissions::from_mode(0o600));
        }
        Some(bak)
    } else {
        None
    };

    let tmp_path = parent.join(format!(".{file_name}.edda-tmp.{pid}.{seq}"));
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut tmp_file: File = opts
        .open(&tmp_path)
        .map_err(|e| InstallError::Io(format!("open temp {}: {e}", tmp_path.display())))?;
    if let Err(err) = tmp_file
        .write_all(new_bytes)
        .and_then(|()| tmp_file.sync_all())
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(InstallError::Io(format!(
            "write/sync temp {}: {err}",
            tmp_path.display()
        )));
    }
    drop(tmp_file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }

    if let Err(err) = std::fs::rename(&tmp_path, target_path) {
        let _ = std::fs::remove_file(&tmp_path);
        if let Some(bak) = &backup_path {
            let _ = std::fs::copy(bak, target_path);
        }
        return Err(InstallError::Io(format!(
            "atomic rename to {}: {err}",
            target_path.display()
        )));
    }

    Ok(backup_path)
}

fn build_codex_hook_entry(hook_command: &str, event: &str) -> serde_json::Value {
    let mut entry = serde_json::json!({
        "hooks": [
            {
                "type": "command",
                "command": hook_command
            }
        ],
        EDDA_MANAGED_MARKER_KEY: ADAPTER_ID
    });
    if matches!(event, "PreToolUse" | "PostToolUse")
        && let Some(obj) = entry.as_object_mut()
    {
        obj.insert(
            "matcher".to_owned(),
            serde_json::Value::String("*".to_owned()),
        );
    }
    entry
}

/// Atomically installs Edda hooks into a caller-supplied Codex `hooks.json` file.
pub fn install_codex_hooks_json(
    target_path: &Path,
    adapter_binary_command: &str,
    consent: &InstallConsent,
) -> Result<AtomicInstallResult, InstallError> {
    if !consent.approved {
        return Err(InstallError::ConsentRequired);
    }
    validate_target_not_symlink(target_path)?;

    let mut root: serde_json::Value = if target_path.exists() {
        let raw = std::fs::read_to_string(target_path)
            .map_err(|e| InstallError::Io(format!("read {}: {e}", target_path.display())))?;
        if raw.trim().is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(&raw).map_err(|e| InstallError::ParseError(e.to_string()))?
        }
    } else {
        serde_json::json!({})
    };

    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| InstallError::ParseError("root JSON value must be an object".to_owned()))?;
    let hooks_obj = root_obj
        .entry("hooks")
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
        .as_object_mut()
        .ok_or_else(|| {
            InstallError::ParseError("'hooks' field must be a JSON object".to_owned())
        })?;

    let hook_cmd = format!("{adapter_binary_command} hook");
    let mut changed = false;

    for event in CODEX_HOOK_EVENTS {
        let desired = build_codex_hook_entry(&hook_cmd, event);
        let list = hooks_obj
            .entry(event.to_owned())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| InstallError::ParseError(format!("'hooks.{event}' must be an array")))?;

        let existing_idx = list.iter().position(|item| {
            item.get(EDDA_MANAGED_MARKER_KEY).and_then(|v| v.as_str()) == Some(ADAPTER_ID)
        });
        match existing_idx {
            Some(idx) => {
                if list[idx] != desired {
                    if !consent.allow_overwrite {
                        return Err(InstallError::OverwriteRequiresConsent(format!(
                            "{ADAPTER_ID} under hooks.{event}"
                        )));
                    }
                    list[idx] = desired;
                    changed = true;
                }
            }
            None => {
                list.push(desired);
                changed = true;
            }
        }
    }

    if !changed {
        return Ok(AtomicInstallResult {
            target_path: target_path.to_path_buf(),
            backup_path: None,
            modified: false,
        });
    }

    let mut encoded =
        serde_json::to_vec_pretty(&root).map_err(|e| InstallError::ParseError(e.to_string()))?;
    encoded.push(b'\n');
    let backup_path = atomic_replace_with_backup(target_path, &encoded)?;
    Ok(AtomicInstallResult {
        target_path: target_path.to_path_buf(),
        backup_path,
        modified: true,
    })
}

/// Atomically removes only Edda-managed entries from a caller-supplied Codex `hooks.json` file.
pub fn uninstall_codex_hooks_json(
    target_path: &Path,
    consent: &InstallConsent,
) -> Result<AtomicInstallResult, InstallError> {
    if !consent.approved {
        return Err(InstallError::ConsentRequired);
    }
    validate_target_not_symlink(target_path)?;
    if !target_path.exists() {
        return Ok(AtomicInstallResult {
            target_path: target_path.to_path_buf(),
            backup_path: None,
            modified: false,
        });
    }

    let raw = std::fs::read_to_string(target_path)
        .map_err(|e| InstallError::Io(format!("read {}: {e}", target_path.display())))?;
    let mut root: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| InstallError::ParseError(e.to_string()))?;
    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| InstallError::ParseError("root JSON value must be an object".to_owned()))?;

    let mut removed = false;
    if let Some(hooks_obj) = root_obj.get_mut("hooks").and_then(|v| v.as_object_mut()) {
        for event in CODEX_HOOK_EVENTS {
            if let Some(list) = hooks_obj.get_mut(event).and_then(|v| v.as_array_mut()) {
                let before = list.len();
                list.retain(|item| {
                    item.get(EDDA_MANAGED_MARKER_KEY).and_then(|v| v.as_str()) != Some(ADAPTER_ID)
                });
                if list.len() != before {
                    removed = true;
                }
            }
        }
    }

    if !removed {
        return Ok(AtomicInstallResult {
            target_path: target_path.to_path_buf(),
            backup_path: None,
            modified: false,
        });
    }

    let mut encoded =
        serde_json::to_vec_pretty(&root).map_err(|e| InstallError::ParseError(e.to_string()))?;
    encoded.push(b'\n');
    let backup_path = atomic_replace_with_backup(target_path, &encoded)?;
    Ok(AtomicInstallResult {
        target_path: target_path.to_path_buf(),
        backup_path,
        modified: true,
    })
}

fn format_codex_toml_snippet(adapter_binary_command: &str) -> String {
    let escaped = adapter_binary_command
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    format!(
        "{TOML_SNIPPET_BEGIN}\n[hooks.edda]\nedda_adapter_id = \"{ADAPTER_ID}\"\ncommand = \"{escaped} hook\"\nevents = [\"SessionStart\", \"PreToolUse\", \"PostToolUse\", \"Stop\"]\n{TOML_SNIPPET_END}\n"
    )
}

fn find_toml_snippet_range(raw: &str) -> Result<Option<(usize, usize)>, InstallError> {
    let Some(start) = raw.find(TOML_SNIPPET_BEGIN) else {
        return Ok(None);
    };
    let rest = &raw[start..];
    let Some(rel_end) = rest.find(TOML_SNIPPET_END) else {
        return Err(InstallError::ParseError(
            "unterminated Edda Codex TOML snippet block".to_owned(),
        ));
    };
    let mut end = start + rel_end + TOML_SNIPPET_END.len();
    if raw[end..].starts_with("\r\n") {
        end += 2;
    } else if raw[end..].starts_with('\n') {
        end += 1;
    }
    Ok(Some((start, end)))
}

/// Atomically installs or updates Edda's `[hooks.edda]` snippet inside a caller-supplied
/// Codex `config.toml` file, preserving all existing user settings and comments.
pub fn install_codex_config_toml_snippet(
    target_path: &Path,
    adapter_binary_command: &str,
    consent: &InstallConsent,
) -> Result<AtomicInstallResult, InstallError> {
    if !consent.approved {
        return Err(InstallError::ConsentRequired);
    }
    validate_target_not_symlink(target_path)?;

    let existing = if target_path.exists() {
        std::fs::read_to_string(target_path)
            .map_err(|e| InstallError::Io(format!("read {}: {e}", target_path.display())))?
    } else {
        String::new()
    };

    let desired = format_codex_toml_snippet(adapter_binary_command);
    let updated = match find_toml_snippet_range(&existing)? {
        Some((start, end)) => {
            let current_block = &existing[start..end];
            if current_block == desired {
                return Ok(AtomicInstallResult {
                    target_path: target_path.to_path_buf(),
                    backup_path: None,
                    modified: false,
                });
            }
            if !consent.allow_overwrite {
                return Err(InstallError::OverwriteRequiresConsent(
                    "TOML snippet [hooks.edda]".to_owned(),
                ));
            }
            let mut out = String::with_capacity(existing.len() + desired.len());
            out.push_str(&existing[..start]);
            out.push_str(&desired);
            out.push_str(&existing[end..]);
            out
        }
        None => {
            let mut out = existing;
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&desired);
            out
        }
    };

    let backup_path = atomic_replace_with_backup(target_path, updated.as_bytes())?;
    Ok(AtomicInstallResult {
        target_path: target_path.to_path_buf(),
        backup_path,
        modified: true,
    })
}

/// Atomically removes only Edda's `[hooks.edda]` snippet from a caller-supplied Codex `config.toml`.
pub fn uninstall_codex_config_toml_snippet(
    target_path: &Path,
    consent: &InstallConsent,
) -> Result<AtomicInstallResult, InstallError> {
    if !consent.approved {
        return Err(InstallError::ConsentRequired);
    }
    validate_target_not_symlink(target_path)?;
    if !target_path.exists() {
        return Ok(AtomicInstallResult {
            target_path: target_path.to_path_buf(),
            backup_path: None,
            modified: false,
        });
    }

    let existing = std::fs::read_to_string(target_path)
        .map_err(|e| InstallError::Io(format!("read {}: {e}", target_path.display())))?;
    let Some((start, end)) = find_toml_snippet_range(&existing)? else {
        return Ok(AtomicInstallResult {
            target_path: target_path.to_path_buf(),
            backup_path: None,
            modified: false,
        });
    };

    let mut out = String::with_capacity(existing.len());
    out.push_str(existing[..start].trim_end_matches('\n'));
    let suffix = &existing[end..];
    if !out.is_empty() && !suffix.is_empty() {
        out.push('\n');
    }
    out.push_str(suffix);
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }

    let backup_path = atomic_replace_with_backup(target_path, out.as_bytes())?;
    Ok(AtomicInstallResult {
        target_path: target_path.to_path_buf(),
        backup_path,
        modified: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RecordingBridge {
        calls: Vec<(String, serde_json::Value)>,
    }

    impl BridgeRpcCaller for RecordingBridge {
        fn call_bridge(
            &mut self,
            method: &str,
            params: serde_json::Value,
        ) -> Result<serde_json::Value, ClientError> {
            self.calls.push((method.to_owned(), params));
            Ok(serde_json::json!({ "cancelled": true }))
        }
    }

    #[test]
    fn classify_codex_tool_covers_command_fs_delete_network_and_tool_call() {
        assert_eq!(
            classify_codex_tool("Bash"),
            (
                ExecutionHookKind::BeforeCommand,
                ExecutionAction::ShellCommand,
                CoverageDomain::CommandExec
            )
        );
        assert_eq!(
            classify_codex_tool("Read"),
            (
                ExecutionHookKind::BeforeFileRead,
                ExecutionAction::FileRead,
                CoverageDomain::FileSystem
            )
        );
        assert_eq!(
            classify_codex_tool("apply_patch"),
            (
                ExecutionHookKind::BeforeFileWrite,
                ExecutionAction::FileWrite,
                CoverageDomain::FileSystem
            )
        );
        assert_eq!(
            classify_codex_tool("delete_file"),
            (
                ExecutionHookKind::BeforeFileDelete,
                ExecutionAction::FileDelete,
                CoverageDomain::FileSystem
            )
        );
        assert_eq!(
            classify_codex_tool("WebFetch"),
            (
                ExecutionHookKind::BeforeNetworkRequest,
                ExecutionAction::NetworkRequest,
                CoverageDomain::Network
            )
        );
    }

    #[test]
    fn app_server_cancellation_notification_emits_agent_cancel() {
        let mut bridge = RecordingBridge { calls: Vec::new() };
        let line = br#"{"jsonrpc":"2.0","method":"turn/aborted","params":{"threadId":"thr-1","itemId":"itm-9"}}"#;
        let out = handle_app_server_line(&mut bridge, line, &CodexBridgeOptions::default())
            .expect("handled cleanly");
        assert!(out.is_none());
        assert_eq!(bridge.calls[0].0, METHOD_AGENT_CANCEL);
        assert_eq!(bridge.calls[0].1["session_id"], "thr-1");
        assert_eq!(bridge.calls[0].1["pending_id"], "itm-9");
    }

    #[test]
    fn codex_effective_session_id_prefers_env_override() {
        assert_eq!(
            effective_session_id_with(Some("edda-exec-codex"), Some("thr-native")),
            ExecutionSessionId::new("edda-exec-codex")
        );
        assert_eq!(
            effective_session_id_with(None, Some("thr-native")),
            ExecutionSessionId::new("thr-native")
        );
    }
}
