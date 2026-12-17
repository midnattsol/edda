//! Authenticated local Agent Adapter Bridge (zero open HTTP listeners).
//!
//! - **Unix (Linux / macOS)**: Private `0700` runtime directory + `0600` Unix domain socket
//!   at `<runtime_dir>/<socket_prefix>-<pid>-<seq>.sock`, verifying kernel peer credentials
//!   (`SO_PEERCRED` on Linux, `getpeereid` / `LOCAL_PEERCRED` on macOS) AND a 256-bit CSPRNG
//!   per-session bearer token (`EDDA_ADAPTER_TOKEN`).
//! - **Windows**: Named pipe `\\.\pipe\<socket_prefix>-<pid>-<seq>` with an owner-only
//!   DACL, `PIPE_REJECT_REMOTE_CLIENTS`, `GetNamedPipeClientProcessId`, AND the 256-bit
//!   CSPRNG bearer token.

mod tokens;
pub use tokens::*;
#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix::*;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::*;
mod backend;
pub use backend::*;
mod handler;
use handler::*;
mod dispatch;

use std::collections::HashMap;
use std::fmt;
use std::io::{BufReader, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use edda_security_core::execution::{
    AuthorizationId, CoverageDomain, ExecutionAction, ExecutionCapability, ExecutionContext,
    ExecutionCoordinator, ExecutionCoverage, ExecutionDecision, ExecutionEvaluationVerdict,
    ExecutionHookKind, ExecutionOrigin, ExecutionPluginEvaluator, ExecutionPolicy,
    ExecutionRequest, ExecutionRequestId, ExecutionResource, ExecutionSessionId, ExecutionTarget,
};
use edda_security_core::identity::{
    ActorId, ExecutionActor, ExecutionActorKind, ExecutionIdentity, IdentityTrust,
};
use edda_security_core::policy::ScopedPolicyRule;
use edda_security_core::protection::{ScopeTargetDigest, sha256_hex};
use edda_security_core::scopes::{HostContextSnapshot, ScopeRef};
use serde::{Deserialize, Serialize};

use crate::adapters::registry::AdapterRegistry;
use crate::bus::{AdapterLifecyclePhase, PluginEventBus, PluginEventKind, PluginEventPayload};
use crate::capabilities::PluginCapability;
use crate::host_profile::HostAppConfig;
#[cfg(unix)]
use crate::host_profile::ensure_dir_private;
use crate::manifest::PluginKind;
#[cfg(windows)]
use crate::rpc::MAX_FRAME_BYTES;
use crate::rpc::{
    AgentAuthorizeParams, AgentAuthorizeResult, AgentObserveParams, AgentObserveResult,
    AgentRegisterParams, AgentSessionAction, AgentSessionParams, AgentToolCallParams,
    AgentToolCallResult, ERR_CAPABILITY_DENIED, ERR_FRAME_TOO_LARGE, ERR_INTERNAL,
    ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, ERR_PARSE,
    ExecutionCoverageParams, ExecutionCoverageResult, FrameReadError, JSONRPC_VERSION,
    METHOD_AGENT_AUTHORIZE, METHOD_AGENT_OBSERVE, METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION,
    METHOD_AGENT_TOOL_CALL, METHOD_EXECUTION_COVERAGE, RpcErrorObject, RpcId, RpcResponse,
    encode_ndjson_frame, read_ndjson_line_bounded,
};
use crate::supervisor::PluginHost;

pub const EDDA_ADAPTER_TOKEN_ENV: &str = "EDDA_ADAPTER_TOKEN";
pub const METHOD_AGENT_CANCEL: &str = "agent/cancel";
pub const METHOD_AGENT_COMPLETE: &str = "agent/complete";
pub const METHOD_AGENT_CONFIRM_STATUS: &str = "agent/confirm_status";
pub const ADAPTER_BRIDGE_TIMEOUT: Duration = Duration::from_millis(1_500);
pub const DEFAULT_SCOPED_TOKEN_TTL: Duration = Duration::from_secs(12 * 3600);
pub const MAX_BRIDGE_INFLIGHT: usize = 32;

static BRIDGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generates a 256-bit CSPRNG per-session bearer token (64 lowercase hex characters)
/// using OS-backed `getrandom`.
pub fn generate_adapter_token() -> Result<String, AdapterBridgeError> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw)
        .map_err(|e| AdapterBridgeError::Io(format!("getrandom failed: {e}")))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in raw {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

/// Constant-time byte slice equality check for bearer tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeEndpoint {
    UnixSocket(PathBuf),
    WindowsNamedPipe(String),
}

impl fmt::Display for BridgeEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnixSocket(p) => write!(f, "{}", p.display()),
            Self::WindowsNamedPipe(name) => f.write_str(name),
        }
    }
}

/// Kernel-verified identity of a local adapter peer connected to `AdapterBridge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgePeerIdentity {
    pub os_uid: Option<u32>,
    pub os_pid: Option<u32>,
    pub trust: IdentityTrust,
}

/// Single authenticated NDJSON request frame sent by a local adapter shim over UDS / Named Pipe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BridgeRequestFrame {
    pub jsonrpc: String,
    pub id: RpcId,
    pub token: String,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterBridgeError {
    Io(String),
    Unauthorized(String),
    Timeout,
    Backpressure,
    Protocol(String),
    RemoteError(RpcErrorObject),
}

impl fmt::Display for AdapterBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "adapter bridge I/O error: {msg}"),
            Self::Unauthorized(msg) => write!(f, "adapter bridge unauthorized: {msg}"),
            Self::Timeout => f.write_str("adapter bridge request timed out"),
            Self::Backpressure => f.write_str("adapter bridge backpressure limit reached"),
            Self::Protocol(msg) => write!(f, "adapter bridge protocol error: {msg}"),
            Self::RemoteError(err) => write!(f, "RPC error {}: {}", err.code, err.message),
        }
    }
}

impl std::error::Error for AdapterBridgeError {}

/// Host callback invoked for each authenticated adapter bridge request.
pub trait AdapterBridgeHandler: Send + Sync + 'static {
    fn handle_bridge_request(
        &self,
        peer: &BridgePeerIdentity,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject>;

    /// Authenticated dispatch receiving the verified [`ScopedTokenGrant`] when the client
    /// authenticated with a per-`(adapter_id, session_id)` ephemeral token.
    fn handle_authenticated_request(
        &self,
        peer: &BridgePeerIdentity,
        auth: Option<&ScopedTokenGrant>,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let _ = auth;
        self.handle_bridge_request(peer, method, params)
    }
}

/// Authenticated local IPC listener bridging external agent shims into `PluginHost`.
///
/// Guarantees zero open HTTP listeners and automatic cleanup on `Drop`.
pub struct AdapterBridge {
    endpoint: BridgeEndpoint,
    token: String,
    token_registry: Arc<ScopedAdapterTokenRegistry>,
    shutdown: Arc<AtomicBool>,
    inflight: Arc<AtomicUsize>,
    accept_thread: Mutex<Option<JoinHandle<()>>>,
}

impl AdapterBridge {
    /// Starts an authenticated local adapter bridge using `host_config`'s isolated
    /// `runtime_dir` and `socket_prefix`.
    pub fn start(
        host_config: &HostAppConfig,
        handler: Arc<dyn AdapterBridgeHandler>,
    ) -> Result<Self, AdapterBridgeError> {
        let token = generate_adapter_token()?;
        let token_registry = Arc::new(ScopedAdapterTokenRegistry::new());
        Self::start_inner(host_config, token, true, token_registry, handler)
    }

    /// Starts an authenticated local adapter bridge enforcing strictly per-`(adapter_id, session_id)`
    /// ephemeral tokens issued in `token_registry` (no global shared bearer token).
    pub fn start_scoped(
        host_config: &HostAppConfig,
        token_registry: Arc<ScopedAdapterTokenRegistry>,
        handler: Arc<dyn AdapterBridgeHandler>,
    ) -> Result<Self, AdapterBridgeError> {
        Self::start_inner(host_config, String::new(), false, token_registry, handler)
    }

    /// Removes dead Unix domain sockets left behind by crashed processes in `host_config.runtime_dir`
    /// while leaving live listening sockets and symlinks untouched.
    pub fn cleanup_stale_sockets(host_config: &HostAppConfig) {
        #[cfg(unix)]
        {
            let Ok(entries) = std::fs::read_dir(&host_config.runtime_dir) else {
                return;
            };
            let prefix = format!("{}-", host_config.socket_prefix);
            let compact_prefix = format!(
                "a-{}-",
                &sha256_hex(host_config.socket_prefix.as_bytes())[..8]
            );
            for entry in entries.filter_map(Result::ok) {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if !name.ends_with(".sock")
                    || (!name.starts_with(&prefix) && !name.starts_with(&compact_prefix))
                {
                    continue;
                }
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if let Err(err) = std::os::unix::net::UnixStream::connect(&path)
                    && err.kind() == std::io::ErrorKind::ConnectionRefused
                {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = host_config;
        }
    }

    fn start_inner(
        host_config: &HostAppConfig,
        token: String,
        allow_legacy_token: bool,
        token_registry: Arc<ScopedAdapterTokenRegistry>,
        handler: Arc<dyn AdapterBridgeHandler>,
    ) -> Result<Self, AdapterBridgeError> {
        let pid = std::process::id();
        let seq = BRIDGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let shutdown = Arc::new(AtomicBool::new(false));
        let inflight = Arc::new(AtomicUsize::new(0));

        #[cfg(unix)]
        {
            ensure_dir_private(&host_config.runtime_dir)
                .map_err(|e| AdapterBridgeError::Io(format!("runtime_dir: {e}")))?;
            Self::cleanup_stale_sockets(host_config);
            let sock_path = host_config.adapter_socket_path(pid, seq);
            if let Ok(meta) = std::fs::symlink_metadata(&sock_path) {
                if meta.file_type().is_symlink() {
                    return Err(AdapterBridgeError::Io(format!(
                        "refusing symlink at socket path {}",
                        sock_path.display()
                    )));
                }
                let _ = std::fs::remove_file(&sock_path);
            }

            let listener = std::os::unix::net::UnixListener::bind(&sock_path).map_err(|e| {
                AdapterBridgeError::Io(format!("bind {}: {e}", sock_path.display()))
            })?;
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| AdapterBridgeError::Io(format!("chmod 0600 socket: {e}")))?;
            }

            let ep = BridgeEndpoint::UnixSocket(sock_path.clone());
            let tok = token.clone();
            let reg = Arc::clone(&token_registry);
            let sd = Arc::clone(&shutdown);
            let inf = Arc::clone(&inflight);
            let handle = thread::Builder::new()
                .name(format!("edda-adp-br-{seq}"))
                .spawn(move || {
                    unix_accept_loop(listener, tok, allow_legacy_token, reg, sd, inf, handler);
                })
                .map_err(|e| AdapterBridgeError::Io(format!("spawn bridge thread: {e}")))?;

            Ok(Self {
                endpoint: ep,
                token,
                token_registry,
                shutdown,
                inflight,
                accept_thread: Mutex::new(Some(handle)),
            })
        }

        #[cfg(windows)]
        {
            let pipe_name = host_config.adapter_pipe_name(pid, seq);
            let ep = BridgeEndpoint::WindowsNamedPipe(pipe_name.clone());
            let tok = token.clone();
            let reg = Arc::clone(&token_registry);
            let sd = Arc::clone(&shutdown);
            let inf = Arc::clone(&inflight);
            let handle = thread::Builder::new()
                .name(format!("edda-adp-br-{seq}"))
                .spawn(move || {
                    win_pipe_accept_loop(pipe_name, tok, allow_legacy_token, reg, sd, inf, handler);
                })
                .map_err(|e| AdapterBridgeError::Io(format!("spawn bridge thread: {e}")))?;

            Ok(Self {
                endpoint: ep,
                token,
                token_registry,
                shutdown,
                inflight,
                accept_thread: Mutex::new(Some(handle)),
            })
        }
    }

    pub fn endpoint(&self) -> &BridgeEndpoint {
        &self.endpoint
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn token_registry(&self) -> &Arc<ScopedAdapterTokenRegistry> {
        &self.token_registry
    }

    pub fn is_scoped_only(&self) -> bool {
        self.token.is_empty()
    }

    pub fn inflight_count(&self) -> usize {
        self.inflight.load(Ordering::Acquire)
    }

    /// Gracefully stops the bridge listener, revokes scoped tokens, and removes any Unix socket file.
    pub fn shutdown(&self) {
        if self.shutdown.swap(true, Ordering::AcqRel) {
            return;
        }
        self.token_registry.revoke_all();
        match &self.endpoint {
            BridgeEndpoint::UnixSocket(path) => {
                #[cfg(unix)]
                {
                    let _ = std::os::unix::net::UnixStream::connect(path);
                }
                let _ = path;
            }
            BridgeEndpoint::WindowsNamedPipe(pipe_name) => {
                #[cfg(windows)]
                win_wake_pipe_server(pipe_name);
                let _ = pipe_name;
            }
        }

        let handle = {
            let mut guard = self
                .accept_thread
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.take()
        };
        if let Some(h) = handle {
            let _ = h.join();
        }
        if let BridgeEndpoint::UnixSocket(path) = &self.endpoint {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for AdapterBridge {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Client helper used by adapters and integration tests to invoke `AdapterBridge` over UDS / Pipe.
pub struct AdapterBridgeClient;

impl AdapterBridgeClient {
    pub fn call(
        endpoint: &BridgeEndpoint,
        token: &str,
        method: &str,
        params: serde_json::Value,
        timeout: Duration,
    ) -> Result<serde_json::Value, AdapterBridgeError> {
        let req = BridgeRequestFrame {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: RpcId::Number(1),
            token: token.to_owned(),
            method: method.to_owned(),
            params,
        };
        let frame = encode_ndjson_frame(&req).map_err(AdapterBridgeError::RemoteError)?;

        match endpoint {
            BridgeEndpoint::UnixSocket(path) => {
                #[cfg(unix)]
                {
                    let mut stream = std::os::unix::net::UnixStream::connect(path)
                        .map_err(|e| AdapterBridgeError::Io(e.to_string()))?;
                    let _ = stream.set_read_timeout(Some(timeout));
                    let _ = stream.set_write_timeout(Some(timeout));
                    stream
                        .write_all(&frame)
                        .and_then(|()| stream.flush())
                        .map_err(|e| AdapterBridgeError::Io(e.to_string()))?;
                    let mut reader = BufReader::new(stream);
                    let line = read_ndjson_line_bounded(&mut reader)
                        .map_err(|e| AdapterBridgeError::Protocol(format!("{e:?}")))?
                        .ok_or_else(|| {
                            AdapterBridgeError::Io("empty bridge response".to_owned())
                        })?;
                    let resp: RpcResponse = serde_json::from_slice(&line)
                        .map_err(|e| AdapterBridgeError::Protocol(e.to_string()))?;
                    if let Some(err) = resp.error {
                        return Err(AdapterBridgeError::RemoteError(err));
                    }
                    Ok(resp.result.unwrap_or(serde_json::Value::Null))
                }
                #[cfg(not(unix))]
                {
                    let _ = (path, frame, timeout);
                    Err(AdapterBridgeError::Io(
                        "unix domain sockets unavailable on this OS".to_owned(),
                    ))
                }
            }
            BridgeEndpoint::WindowsNamedPipe(pipe_name) => {
                #[cfg(windows)]
                {
                    win_call_pipe(pipe_name, &frame, timeout)
                }
                #[cfg(not(windows))]
                {
                    let _ = (pipe_name, frame, timeout);
                    Err(AdapterBridgeError::Io(
                        "windows named pipes unavailable on this OS".to_owned(),
                    ))
                }
            }
        }
    }
}

struct InflightGuard(Arc<AtomicUsize>);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

mod stream;
use stream::process_bridge_stream;

/// Reusable, host-agnostic [`AdapterBridgeHandler`] implementing full R3 adapter lifecycle,
/// scoped token binding, self-approval/policy-mutation denial, `BeforeAdapterActivation`,
/// multi-hook evaluation, honest coverage accounting, and cancellation/completion.
pub struct HostAdapterBridgeHandler<B: BridgeHostBackend> {
    backend: B,
    token_registry: Option<Arc<ScopedAdapterTokenRegistry>>,
    require_scoped_token: bool,
}

#[cfg(test)]
mod tests;
