//! Authenticated local Agent Adapter Bridge (zero open HTTP listeners).
//!
//! - **Unix (Linux / macOS)**: Private `0700` runtime directory + `0600` Unix domain socket
//!   at `<runtime_dir>/<socket_prefix>-<pid>-<seq>.sock`, verifying kernel peer credentials
//!   (`SO_PEERCRED` on Linux, `getpeereid` / `LOCAL_PEERCRED` on macOS) AND a 256-bit CSPRNG
//!   per-session bearer token (`EDDA_ADAPTER_TOKEN`).
//! - **Windows**: Named pipe `\\.\pipe\<socket_prefix>-<pid>-<seq>` with an owner-only
//!   DACL, `PIPE_REJECT_REMOTE_CLIENTS`, `GetNamedPipeClientProcessId`, AND the 256-bit
//!   CSPRNG bearer token.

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

/// Specification for issuing an ephemeral per-`(adapter_id, session_id)` adapter bridge token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedTokenSpec {
    pub adapter_id: String,
    pub session_id: ExecutionSessionId,
    pub expected_peer_uid: Option<u32>,
    pub optional_expected_pid_tree: Option<Vec<u32>>,
    pub allow_pid_descendants: bool,
    pub granted_capabilities: Vec<PluginCapability>,
    pub ttl: Duration,
}

impl ScopedTokenSpec {
    pub fn for_session(
        adapter_id: impl Into<String>,
        session_id: impl Into<ExecutionSessionId>,
        granted_capabilities: Vec<PluginCapability>,
    ) -> Self {
        #[cfg(unix)]
        let expected_peer_uid = Some(unsafe { libc::geteuid() });
        #[cfg(not(unix))]
        let expected_peer_uid = None;

        Self {
            adapter_id: adapter_id.into(),
            session_id: session_id.into(),
            expected_peer_uid,
            optional_expected_pid_tree: None,
            allow_pid_descendants: true,
            granted_capabilities,
            ttl: DEFAULT_SCOPED_TOKEN_TTL,
        }
    }

    pub fn with_pid_tree_root(mut self, root_pid: u32) -> Self {
        self.optional_expected_pid_tree = Some(vec![root_pid]);
        self
    }

    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }
}

/// Ephemeral bearer token returned to the launcher; redacts raw token in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct IssuedAdapterToken {
    pub token_id: String,
    pub adapter_id: String,
    pub session_id: ExecutionSessionId,
    pub expires_at: Instant,
    raw_token: String,
}

impl IssuedAdapterToken {
    /// Exposes the raw 256-bit CSPRNG token solely for injection into a consented adapter
    /// child environment (`EDDA_ADAPTER_TOKEN`). Never log or serialize this value.
    pub fn expose_token(&self) -> &str {
        &self.raw_token
    }
}

impl fmt::Debug for IssuedAdapterToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedAdapterToken")
            .field("token_id", &self.token_id)
            .field("adapter_id", &self.adapter_id)
            .field("session_id", &self.session_id)
            .field("expires_at", &self.expires_at)
            .field("raw_token", &"[REDACTED]")
            .finish()
    }
}

/// Verified non-secret grant metadata attached to an authenticated bridge request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedTokenGrant {
    pub token_id: String,
    pub adapter_id: String,
    pub session_id: ExecutionSessionId,
    pub expected_peer_uid: Option<u32>,
    pub optional_expected_pid_tree: Option<Vec<u32>>,
    pub granted_capabilities: Vec<PluginCapability>,
    pub expires_at: Instant,
    pub revoked: bool,
}

#[derive(Debug, Clone)]
struct ScopedTokenRecord {
    token_id: String,
    token_hash: String,
    adapter_id: String,
    session_id: ExecutionSessionId,
    expected_peer_uid: Option<u32>,
    optional_expected_pid_tree: Option<Vec<u32>>,
    allow_pid_descendants: bool,
    granted_capabilities: Vec<PluginCapability>,
    expires_at: Instant,
    revoked: bool,
}

/// Registry of ephemeral CSPRNG tokens scoped to `(adapter_id, session_id)` pairs,
/// bound to OS peer UID, optional process-tree roots, capabilities, TTL, and revocation state.
///
/// Stores only SHA-256 token digests in memory so raw bearer tokens are never retained
/// server-side.
#[derive(Debug, Default)]
pub struct ScopedAdapterTokenRegistry {
    records: Mutex<HashMap<String, ScopedTokenRecord>>,
}

impl ScopedAdapterTokenRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Issues a 256-bit CSPRNG token bound to `(adapter_id, session_id)` and peer invariants.
    pub fn issue_token(
        &self,
        spec: ScopedTokenSpec,
    ) -> Result<IssuedAdapterToken, AdapterBridgeError> {
        if spec.adapter_id.trim().is_empty() {
            return Err(AdapterBridgeError::Unauthorized(
                "adapter_id cannot be empty".to_owned(),
            ));
        }
        if spec.session_id.as_str().trim().is_empty() {
            return Err(AdapterBridgeError::Unauthorized(
                "session_id cannot be empty".to_owned(),
            ));
        }
        let raw_token = generate_adapter_token()?;
        let token_hash = sha256_hex(raw_token.as_bytes());
        let token_id = token_hash[..16].to_owned();
        let now = Instant::now();
        let expires_at = now + spec.ttl;

        let record = ScopedTokenRecord {
            token_id: token_id.clone(),
            token_hash: token_hash.clone(),
            adapter_id: spec.adapter_id.clone(),
            session_id: spec.session_id.clone(),
            expected_peer_uid: spec.expected_peer_uid,
            optional_expected_pid_tree: spec.optional_expected_pid_tree,
            allow_pid_descendants: spec.allow_pid_descendants,
            granted_capabilities: spec.granted_capabilities,
            expires_at,
            revoked: false,
        };

        let mut guard = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|_, rec| !rec.revoked && now <= rec.expires_at);
        guard.insert(token_hash, record);

        Ok(IssuedAdapterToken {
            token_id,
            adapter_id: spec.adapter_id,
            session_id: spec.session_id,
            expires_at,
            raw_token,
        })
    }

    /// Verifies bearer token, expiry, revocation, OS peer credentials, process tree,
    /// optional claimed `(adapter_id, session_id)`, and optional required capability.
    pub fn verify_token(
        &self,
        raw_token: &str,
        peer: &BridgePeerIdentity,
        claimed_adapter_id: Option<&str>,
        claimed_session_id: Option<&ExecutionSessionId>,
        required_capability: Option<PluginCapability>,
    ) -> Result<ScopedTokenGrant, RpcErrorObject> {
        self.verify_token_at(
            raw_token,
            peer,
            claimed_adapter_id,
            claimed_session_id,
            required_capability,
            Instant::now(),
        )
    }

    pub fn verify_token_at(
        &self,
        raw_token: &str,
        peer: &BridgePeerIdentity,
        claimed_adapter_id: Option<&str>,
        claimed_session_id: Option<&ExecutionSessionId>,
        required_capability: Option<PluginCapability>,
        now: Instant,
    ) -> Result<ScopedTokenGrant, RpcErrorObject> {
        if raw_token.trim().is_empty() {
            return Err(RpcErrorObject::new(
                ERR_CAPABILITY_DENIED,
                "missing adapter bearer token",
            ));
        }

        let digest = sha256_hex(raw_token.as_bytes());
        let record = {
            let guard = self
                .records
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.get(&digest).cloned()
        };
        let Some(rec) = record else {
            return Err(RpcErrorObject::new(
                ERR_CAPABILITY_DENIED,
                "invalid adapter bearer token",
            ));
        };
        if !constant_time_eq(rec.token_hash.as_bytes(), digest.as_bytes()) {
            return Err(RpcErrorObject::new(
                ERR_CAPABILITY_DENIED,
                "invalid adapter bearer token",
            ));
        }
        if rec.revoked {
            return Err(RpcErrorObject::new(
                ERR_CAPABILITY_DENIED,
                "adapter bearer token has been revoked",
            ));
        }
        if now > rec.expires_at {
            return Err(RpcErrorObject::new(
                ERR_CAPABILITY_DENIED,
                "adapter bearer token has expired",
            ));
        }
        #[cfg(unix)]
        if !peer.trust.is_verified() {
            return Err(RpcErrorObject::new(
                ERR_CAPABILITY_DENIED,
                "missing kernel-verified OS peer identity",
            ));
        }
        if let Some(expected_uid) = rec.expected_peer_uid
            && peer.os_uid != Some(expected_uid)
        {
            return Err(RpcErrorObject::new(
                ERR_CAPABILITY_DENIED,
                "peer UID does not match scoped adapter token",
            ));
        }
        if let Some(roots) = &rec.optional_expected_pid_tree
            && !roots.is_empty()
        {
            let Some(peer_pid) = peer.os_pid else {
                return Err(RpcErrorObject::new(
                    ERR_CAPABILITY_DENIED,
                    "missing peer OS PID for scoped process-tree check",
                ));
            };
            if !is_pid_in_expected_tree(peer_pid, roots, rec.allow_pid_descendants) {
                return Err(RpcErrorObject::new(
                    ERR_CAPABILITY_DENIED,
                    "peer PID is outside scoped adapter process tree",
                ));
            }
        }
        if let Some(claimed_adapter) = claimed_adapter_id
            && claimed_adapter != rec.adapter_id
        {
            return Err(RpcErrorObject::new(
                ERR_CAPABILITY_DENIED,
                "adapter_id does not match scoped token binding",
            ));
        }
        if let Some(claimed_session) = claimed_session_id
            && claimed_session != &rec.session_id
        {
            return Err(RpcErrorObject::new(
                ERR_CAPABILITY_DENIED,
                "session_id does not match scoped token binding",
            ));
        }
        if let Some(cap) = required_capability
            && !rec.granted_capabilities.contains(&cap)
        {
            return Err(RpcErrorObject::new(
                ERR_CAPABILITY_DENIED,
                format!("scoped token lacks required capability '{}'", cap.as_str()),
            ));
        }

        Ok(ScopedTokenGrant {
            token_id: rec.token_id,
            adapter_id: rec.adapter_id,
            session_id: rec.session_id,
            expected_peer_uid: rec.expected_peer_uid,
            optional_expected_pid_tree: rec.optional_expected_pid_tree,
            granted_capabilities: rec.granted_capabilities,
            expires_at: rec.expires_at,
            revoked: rec.revoked,
        })
    }

    pub fn revoke_token_by_id(&self, token_id: &str) -> bool {
        let mut guard = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut revoked_any = false;
        for rec in guard.values_mut() {
            if rec.token_id == token_id && !rec.revoked {
                rec.revoked = true;
                revoked_any = true;
            }
        }
        revoked_any
    }

    pub fn revoke_session(
        &self,
        adapter_id: Option<&str>,
        session_id: &ExecutionSessionId,
    ) -> usize {
        let mut guard = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut count = 0usize;
        for rec in guard.values_mut() {
            if !rec.revoked
                && &rec.session_id == session_id
                && adapter_id.is_none_or(|aid| aid == rec.adapter_id)
            {
                rec.revoked = true;
                count += 1;
            }
        }
        count
    }

    pub fn revoke_adapter(&self, adapter_id: &str) -> usize {
        let mut guard = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut count = 0usize;
        for rec in guard.values_mut() {
            if !rec.revoked && rec.adapter_id == adapter_id {
                rec.revoked = true;
                count += 1;
            }
        }
        count
    }

    pub fn revoke_all(&self) {
        let mut guard = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for rec in guard.values_mut() {
            rec.revoked = true;
        }
    }

    pub fn prune_expired(&self) -> usize {
        let now = Instant::now();
        let mut guard = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = guard.len();
        guard.retain(|_, rec| !rec.revoked && now <= rec.expires_at);
        before.saturating_sub(guard.len())
    }

    pub fn active_count(&self) -> usize {
        let now = Instant::now();
        let guard = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .values()
            .filter(|rec| !rec.revoked && now <= rec.expires_at)
            .count()
    }
}

fn is_pid_in_expected_tree(peer_pid: u32, roots: &[u32], allow_descendants: bool) -> bool {
    if roots.contains(&peer_pid) {
        return true;
    }
    if !allow_descendants {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let mut cur = peer_pid;
        for _ in 0..64 {
            let Some(ppid) = linux_parent_pid(cur) else {
                return false;
            };
            if ppid == 0 || ppid == cur {
                return false;
            }
            if roots.contains(&ppid) {
                return true;
            }
            cur = ppid;
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (peer_pid, roots);
        // On non-Linux OSes where `/proc/<pid>/stat` is unavailable, OS UID + 256-bit CSPRNG
        // `(adapter_id, session_id)` token binding remains enforced without rejecting legitimate
        // child hook subprocesses inside PTY sessions.
        true
    }
}

#[cfg(target_os = "linux")]
fn linux_parent_pid(pid: u32) -> Option<u32> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = raw.rfind(')')?;
    let rest = raw.get(rparen + 2..)?;
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse::<u32>().ok()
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

fn process_bridge_stream<R: Read, W: Write>(
    reader_stream: R,
    writer_stream: &mut W,
    peer: &BridgePeerIdentity,
    expected_token: &str,
    allow_legacy_token: bool,
    token_registry: &Arc<ScopedAdapterTokenRegistry>,
    handler: &Arc<dyn AdapterBridgeHandler>,
) {
    let mut reader = BufReader::new(reader_stream);
    let line = match read_ndjson_line_bounded(&mut reader) {
        Ok(Some(l)) => l,
        Ok(None) => return,
        Err(FrameReadError::FrameTooLarge { bytes_seen }) => {
            let resp = RpcResponse::err(
                RpcId::Number(0),
                RpcErrorObject::frame_too_large(bytes_seen),
            );
            if let Ok(frame) = encode_ndjson_frame(&resp) {
                let _ = writer_stream.write_all(&frame);
                let _ = writer_stream.flush();
            }
            return;
        }
        Err(FrameReadError::Io(_)) => return,
    };

    let req: BridgeRequestFrame = match serde_json::from_slice(&line) {
        Ok(r) => r,
        Err(err) => {
            let resp = RpcResponse::err(
                RpcId::Number(0),
                RpcErrorObject::new(ERR_PARSE, format!("invalid bridge frame: {err}")),
            );
            if let Ok(frame) = encode_ndjson_frame(&resp) {
                let _ = writer_stream.write_all(&frame);
                let _ = writer_stream.flush();
            }
            return;
        }
    };

    if req.jsonrpc != JSONRPC_VERSION {
        let resp = RpcResponse::err(
            req.id,
            RpcErrorObject::new(ERR_INVALID_REQUEST, "expected jsonrpc \"2.0\""),
        );
        if let Ok(frame) = encode_ndjson_frame(&resp) {
            let _ = writer_stream.write_all(&frame);
            let _ = writer_stream.flush();
        }
        return;
    }

    let scoped_grant = match token_registry.verify_token(&req.token, peer, None, None, None) {
        Ok(grant) => Some(grant),
        Err(err) => {
            if allow_legacy_token
                && !expected_token.is_empty()
                && constant_time_eq(req.token.as_bytes(), expected_token.as_bytes())
            {
                None
            } else {
                let resp = RpcResponse::err(req.id, err);
                if let Ok(frame) = encode_ndjson_frame(&resp) {
                    let _ = writer_stream.write_all(&frame);
                    let _ = writer_stream.flush();
                }
                return;
            }
        }
    };

    let resp = match handler.handle_authenticated_request(
        peer,
        scoped_grant.as_ref(),
        &req.method,
        req.params,
    ) {
        Ok(val) => RpcResponse::ok(req.id, val),
        Err(err) => RpcResponse::err(req.id, err),
    };
    match encode_ndjson_frame(&resp) {
        Ok(frame) => {
            let _ = writer_stream.write_all(&frame);
            let _ = writer_stream.flush();
        }
        Err(_) => {
            let fallback = RpcResponse::err(
                resp.id,
                RpcErrorObject::new(ERR_FRAME_TOO_LARGE, "FrameTooLarge"),
            );
            if let Ok(frame) = encode_ndjson_frame(&fallback) {
                let _ = writer_stream.write_all(&frame);
                let _ = writer_stream.flush();
            }
        }
    }
}

#[cfg(unix)]
fn verify_unix_peer_credentials(
    stream: &std::os::unix::net::UnixStream,
) -> Result<BridgePeerIdentity, String> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let expected_uid = unsafe { libc::geteuid() };

    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &raw mut len,
            )
        };
        if rc != 0 {
            return Err(format!(
                "SO_PEERCRED failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if cred.uid != expected_uid {
            return Err(format!(
                "unauthorized peer UID {} (expected {expected_uid})",
                cred.uid
            ));
        }
        let os_pid = (cred.pid > 0).then_some(cred.pid as u32);
        Ok(BridgePeerIdentity {
            os_uid: Some(cred.uid),
            os_pid,
            trust: IdentityTrust::VerifiedOs,
        })
    }

    #[cfg(not(target_os = "linux"))]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        let rc = unsafe { libc::getpeereid(fd, &raw mut uid, &raw mut gid) };
        if rc != 0 {
            return Err(format!(
                "getpeereid failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if uid != expected_uid {
            return Err(format!(
                "unauthorized peer UID {uid} (expected {expected_uid})"
            ));
        }
        #[cfg(target_os = "macos")]
        let os_pid = {
            let mut pid: libc::pid_t = 0;
            let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
            // SOL_LOCAL = 0, LOCAL_PEERPID = 0x002 on macOS
            let pid_rc =
                unsafe { libc::getsockopt(fd, 0, 0x002, (&raw mut pid).cast(), &raw mut pid_len) };
            if pid_rc == 0 && pid > 0 {
                Some(pid as u32)
            } else {
                None
            }
        };
        #[cfg(not(target_os = "macos"))]
        let os_pid = None;

        Ok(BridgePeerIdentity {
            os_uid: Some(uid),
            os_pid,
            trust: IdentityTrust::VerifiedOs,
        })
    }
}

#[cfg(unix)]
fn unix_accept_loop(
    listener: std::os::unix::net::UnixListener,
    expected_token: String,
    allow_legacy_token: bool,
    token_registry: Arc<ScopedAdapterTokenRegistry>,
    shutdown: Arc<AtomicBool>,
    inflight: Arc<AtomicUsize>,
    handler: Arc<dyn AdapterBridgeHandler>,
) {
    while !shutdown.load(Ordering::Acquire) {
        let Ok((mut stream, _addr)) = listener.accept() else {
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            continue;
        };
        if shutdown.load(Ordering::Acquire) {
            break;
        }

        let prev = inflight.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_BRIDGE_INFLIGHT {
            inflight.fetch_sub(1, Ordering::AcqRel);
            let busy = RpcResponse::err(
                RpcId::Number(0),
                RpcErrorObject::new(ERR_INTERNAL, "adapter bridge backpressure limit reached"),
            );
            if let Ok(frame) = encode_ndjson_frame(&busy) {
                let _ = stream.write_all(&frame);
                let _ = stream.flush();
            }
            continue;
        }

        let guard = InflightGuard(Arc::clone(&inflight));
        let tok = expected_token.clone();
        let reg = Arc::clone(&token_registry);
        let h = Arc::clone(&handler);
        let spawned = thread::Builder::new()
            .name("edda-adp-conn".to_owned())
            .spawn(move || {
                let _guard = guard;
                let _ = stream.set_read_timeout(Some(ADAPTER_BRIDGE_TIMEOUT));
                let _ = stream.set_write_timeout(Some(ADAPTER_BRIDGE_TIMEOUT));
                let peer = match verify_unix_peer_credentials(&stream) {
                    Ok(p) => p,
                    Err(reason) => {
                        let resp = RpcResponse::err(
                            RpcId::Number(0),
                            RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason),
                        );
                        if let Ok(frame) = encode_ndjson_frame(&resp) {
                            let _ = stream.write_all(&frame);
                            let _ = stream.flush();
                        }
                        return;
                    }
                };
                let Ok(reader_clone) = stream.try_clone() else {
                    return;
                };
                process_bridge_stream(
                    reader_clone,
                    &mut stream,
                    &peer,
                    &tok,
                    allow_legacy_token,
                    &reg,
                    &h,
                );
            });
        if spawned.is_err() {
            // `guard` drops here and decrements `inflight`.
        }
    }
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
struct WinOwnerSecurityDescriptor {
    raw_sd: *mut core::ffi::c_void,
}

#[cfg(windows)]
impl Drop for WinOwnerSecurityDescriptor {
    fn drop(&mut self) {
        if !self.raw_sd.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::LocalFree(self.raw_sd);
            }
        }
    }
}

#[cfg(windows)]
fn build_owner_only_pipe_sd() -> Result<WinOwnerSecurityDescriptor, String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    };
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token_handle = core::ptr::null_mut();
    let ok_tok =
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token_handle) };
    if ok_tok == 0 {
        return Err(format!(
            "OpenProcessToken failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(
            token_handle,
            TokenUser,
            core::ptr::null_mut(),
            0,
            &raw mut needed,
        );
    }
    if needed == 0 {
        unsafe { CloseHandle(token_handle) };
        return Err("GetTokenInformation size query returned 0".to_owned());
    }
    let mut buf = vec![0u8; needed as usize];
    let ok_info = unsafe {
        GetTokenInformation(
            token_handle,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        )
    };
    unsafe { CloseHandle(token_handle) };
    if ok_info == 0 {
        return Err(format!(
            "GetTokenInformation failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let mut sid_wstr: *mut u16 = core::ptr::null_mut();
    let ok_sid = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &raw mut sid_wstr) };
    if ok_sid == 0 || sid_wstr.is_null() {
        return Err(format!(
            "ConvertSidToStringSidW failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let sid_len = unsafe {
        let mut len = 0usize;
        while *sid_wstr.add(len) != 0 {
            len += 1;
        }
        len
    };
    let sid_slice = unsafe { core::slice::from_raw_parts(sid_wstr, sid_len) };
    let sid_string = String::from_utf16_lossy(sid_slice);
    unsafe {
        LocalFree(sid_wstr.cast());
    }

    // Protected DACL granting Generic All strictly to the current user SID.
    let sddl = format!("D:P(A;;GA;;;{sid_string})");
    let sddl_w = to_wide_null(&sddl);
    let mut sd = core::ptr::null_mut();
    let mut sd_size: u32 = 0;
    let ok_sd = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            1, // SDDL_REVISION_1
            &raw mut sd,
            &raw mut sd_size,
        )
    };
    if ok_sd == 0 || sd.is_null() {
        return Err(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(WinOwnerSecurityDescriptor { raw_sd: sd })
}

#[cfg(windows)]
struct WinPipeStream(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Read for WinPipeStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let to_read = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let mut read_bytes: u32 = 0;
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::ReadFile(
                self.0,
                buf.as_mut_ptr(),
                to_read,
                &raw mut read_bytes,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            // ERROR_BROKEN_PIPE (109) indicates EOF on Windows named pipes.
            if err.raw_os_error() == Some(109) {
                return Ok(0);
            }
            return Err(err);
        }
        Ok(read_bytes as usize)
    }
}

#[cfg(windows)]
impl Write for WinPipeStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let to_write = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let mut written: u32 = 0;
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::WriteFile(
                self.0,
                buf.as_ptr(),
                to_write,
                &raw mut written,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(written as usize)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let ok = unsafe { windows_sys::Win32::Storage::FileSystem::FlushFileBuffers(self.0) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(windows)]
fn win_wake_pipe_server(pipe_name: &str) {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE, OPEN_EXISTING,
    };
    let name_w = to_wide_null(pipe_name);
    let h = unsafe {
        CreateFileW(
            name_w.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            0,
            core::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            core::ptr::null_mut(),
        )
    };
    if h != INVALID_HANDLE_VALUE && !h.is_null() {
        unsafe {
            CloseHandle(h);
        }
    }
}

#[cfg(windows)]
fn win_call_pipe(
    pipe_name: &str,
    frame: &[u8],
    _timeout: Duration,
) -> Result<serde_json::Value, AdapterBridgeError> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE, OPEN_EXISTING,
    };
    let name_w = to_wide_null(pipe_name);
    let handle = unsafe {
        CreateFileW(
            name_w.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            0,
            core::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            core::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(AdapterBridgeError::Io(format!(
            "CreateFileW pipe failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut stream = WinPipeStream(handle);
    let res = (|| {
        stream
            .write_all(frame)
            .and_then(|()| stream.flush())
            .map_err(|e| AdapterBridgeError::Io(e.to_string()))?;
        let mut reader = BufReader::new(WinPipeStream(handle));
        let line = read_ndjson_line_bounded(&mut reader)
            .map_err(|e| AdapterBridgeError::Protocol(format!("{e:?}")))?
            .ok_or_else(|| AdapterBridgeError::Io("empty pipe response".to_owned()))?;
        let resp: RpcResponse = serde_json::from_slice(&line)
            .map_err(|e| AdapterBridgeError::Protocol(e.to_string()))?;
        if let Some(err) = resp.error {
            return Err(AdapterBridgeError::RemoteError(err));
        }
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    })();
    unsafe {
        CloseHandle(handle);
    }
    res
}

#[cfg(windows)]
fn win_pipe_accept_loop(
    pipe_name: String,
    expected_token: String,
    allow_legacy_token: bool,
    token_registry: Arc<ScopedAdapterTokenRegistry>,
    shutdown: Arc<AtomicBool>,
    inflight: Arc<AtomicUsize>,
    handler: Arc<dyn AdapterBridgeHandler>,
) {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
        PIPE_WAIT,
    };

    let Ok(sd) = build_owner_only_pipe_sd() else {
        return;
    };
    let name_w = to_wide_null(&pipe_name);

    while !shutdown.load(Ordering::Acquire) {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.raw_sd,
            bInheritHandle: 0,
        };
        let handle = unsafe {
            CreateNamedPipeW(
                name_w.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                MAX_FRAME_BYTES as u32,
                MAX_FRAME_BYTES as u32,
                ADAPTER_BRIDGE_TIMEOUT.as_millis() as u32,
                &raw const sa,
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            break;
        }
        let connected = unsafe { ConnectNamedPipe(handle, core::ptr::null_mut()) };
        if connected == 0 {
            let last_err = std::io::Error::last_os_error().raw_os_error();
            if last_err != Some(ERROR_PIPE_CONNECTED as i32) {
                unsafe {
                    CloseHandle(handle);
                }
                continue;
            }
        }
        if shutdown.load(Ordering::Acquire) {
            unsafe {
                DisconnectNamedPipe(handle);
                CloseHandle(handle);
            }
            break;
        }

        let prev = inflight.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_BRIDGE_INFLIGHT {
            inflight.fetch_sub(1, Ordering::AcqRel);
            let mut writer = WinPipeStream(handle);
            let busy = RpcResponse::err(
                RpcId::Number(0),
                RpcErrorObject::new(ERR_INTERNAL, "adapter bridge backpressure limit reached"),
            );
            if let Ok(frame) = encode_ndjson_frame(&busy) {
                let _ = writer.write_all(&frame);
                let _ = writer.flush();
            }
            unsafe {
                DisconnectNamedPipe(handle);
                CloseHandle(handle);
            }
            continue;
        }

        let guard = InflightGuard(Arc::clone(&inflight));
        let tok = expected_token.clone();
        let reg = Arc::clone(&token_registry);
        let h = Arc::clone(&handler);
        let mut client_pid: u32 = 0;
        let ok_pid = unsafe { GetNamedPipeClientProcessId(handle, &raw mut client_pid) };
        let peer = BridgePeerIdentity {
            os_uid: None,
            os_pid: (ok_pid != 0 && client_pid > 0).then_some(client_pid),
            trust: if ok_pid != 0 && client_pid > 0 {
                IdentityTrust::VerifiedOs
            } else {
                IdentityTrust::VerifiedChannel
            },
        };
        let handle_addr = handle as usize;
        let spawned = thread::Builder::new()
            .name("edda-adp-win".to_owned())
            .spawn(move || {
                let _guard = guard;
                let h_pipe = handle_addr as windows_sys::Win32::Foundation::HANDLE;
                let reader_stream = WinPipeStream(h_pipe);
                let mut writer_stream = WinPipeStream(h_pipe);
                process_bridge_stream(
                    reader_stream,
                    &mut writer_stream,
                    &peer,
                    &tok,
                    allow_legacy_token,
                    &reg,
                    &h,
                );
                unsafe {
                    DisconnectNamedPipe(h_pipe);
                    CloseHandle(h_pipe);
                }
            });
        if spawned.is_err() {
            unsafe {
                DisconnectNamedPipe(handle);
                CloseHandle(handle);
            }
        }
    }
}

/// Parameters for `agent/cancel` (adapter cancels a pending or in-flight operation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCancelParams {
    pub adapter_id: String,
    pub session_id: ExecutionSessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Response returned by `agent/cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCancelResult {
    pub cancelled: bool,
    pub session_id: ExecutionSessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_id: Option<String>,
}

/// Parameters for `agent/complete` (adapter notifies completion of an operation or session).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCompleteParams {
    pub adapter_id: String,
    pub session_id: ExecutionSessionId,
    #[serde(default = "default_complete_outcome")]
    pub outcome_code: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub close_session: bool,
    #[serde(default)]
    pub revoke_token: bool,
}

fn default_complete_outcome() -> String {
    "completed".to_owned()
}

/// Response returned by `agent/complete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCompleteResult {
    pub completed: bool,
    pub session_closed: bool,
    pub token_revoked: bool,
}

/// Parameters for `agent/confirm_status` (non-blocking poll of a pending human confirmation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConfirmStatusParams {
    pub adapter_id: String,
    pub session_id: ExecutionSessionId,
    pub pending_id: String,
}

/// Response returned by `agent/confirm_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConfirmStatusResult {
    pub pending_id: String,
    pub status: String,
    pub decision: ExecutionDecision,
    pub authorized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_id: Option<AuthorizationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

/// Resolution returned by [`BridgeHostBackend::handle_confirm`] when a request evaluates to
/// `ExecutionDecision::Confirm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeConfirmResolution {
    /// Non-interactive or unconfirmable host: fail closed (`authorized/allowed = false`,
    /// `code = "confirmation_required"`).
    FailClosed { reason: Option<String> },
    /// Interactive host queued a bounded pending confirmation (`PendingOperation::AdapterToolCall`)
    /// returning `pending_id` and `code = "confirmation_required"`.
    Pending {
        pending_id: String,
        reason: Option<String>,
    },
    /// Interactive host obtained and consumed a real host-issued `HumanAuthorizationToken`.
    Approved {
        authorization_id: Option<AuthorizationId>,
        reason: Option<String>,
    },
    /// Interactive host rejected or expired the confirmation.
    Denied {
        reason: String,
        code: Option<String>,
    },
}

/// Audit event emitted by [`HostAdapterBridgeHandler`] to host audit sinks.
#[derive(Debug, Clone)]
pub enum BridgeAuditEvent<'a> {
    AdapterRegistered {
        adapter_id: &'a str,
        kind: PluginKind,
        coverage: ExecutionCoverage,
        decision: ExecutionDecision,
        reason: Option<&'a str>,
    },
    SessionLifecycle {
        adapter_id: &'a str,
        session_id: &'a ExecutionSessionId,
        action: AgentSessionAction,
        coverage: ExecutionCoverage,
    },
    ExecutionEvaluated {
        request: &'a ExecutionRequest,
        decision: ExecutionDecision,
        coverage: ExecutionCoverage,
        reason: Option<&'a str>,
        outcome_code: Option<&'a str>,
        pending_id: Option<&'a str>,
    },
    OperationCancelled {
        adapter_id: &'a str,
        session_id: &'a ExecutionSessionId,
        pending_id: Option<&'a str>,
        reason: Option<&'a str>,
    },
    ObservationRecorded {
        adapter_id: &'a str,
        session_id: &'a ExecutionSessionId,
        hook: ExecutionHookKind,
        action: ExecutionAction,
        summary: &'a str,
        outcome_code: &'a str,
        coverage: ExecutionCoverage,
    },
    AuthRejected {
        peer_uid: Option<u32>,
        peer_pid: Option<u32>,
        adapter_id: Option<&'a str>,
        session_id: Option<&'a ExecutionSessionId>,
        method: &'a str,
        reason: &'a str,
    },
}

/// Host-agnostic backend interface powering [`HostAdapterBridgeHandler`] across Edda and
/// standalone hosts (`edda-headless-host` / Cynamon).
pub trait BridgeHostBackend: Send + Sync + 'static {
    fn host_app_config(&self) -> &HostAppConfig;
    fn coordinator(&self) -> Arc<ExecutionCoordinator>;
    fn adapter_registry(&self) -> &AdapterRegistry;
    fn event_bus(&self) -> &PluginEventBus;
    fn host_snapshot(&self) -> HostContextSnapshot;
    fn plugin_evaluator(&self) -> Option<&dyn ExecutionPluginEvaluator>;

    fn collect_policies_and_rules(
        &self,
        _req: &ExecutionRequest,
    ) -> (Vec<ExecutionPolicy>, Vec<ScopedPolicyRule>) {
        (Vec::new(), Vec::new())
    }

    fn is_adapter_consented(&self, _adapter_id: &str) -> bool {
        true
    }

    fn handle_confirm(
        &self,
        _req: &ExecutionRequest,
        _verdict: &ExecutionEvaluationVerdict,
    ) -> BridgeConfirmResolution {
        BridgeConfirmResolution::FailClosed { reason: None }
    }

    fn check_confirm_status(
        &self,
        _adapter_id: &str,
        _session_id: &ExecutionSessionId,
        pending_id: &str,
    ) -> BridgeConfirmResolution {
        BridgeConfirmResolution::Pending {
            pending_id: pending_id.to_owned(),
            reason: Some("confirmation pending".to_owned()),
        }
    }

    fn on_cancel_operation(
        &self,
        _adapter_id: &str,
        _session_id: &ExecutionSessionId,
        _pending_id: Option<&str>,
        _reason: Option<&str>,
    ) {
    }

    fn on_bridge_audit(&self, _event: BridgeAuditEvent<'_>) {}
}

impl BridgeHostBackend for &'static PluginHost {
    fn host_app_config(&self) -> &HostAppConfig {
        self.app_config()
    }

    fn coordinator(&self) -> Arc<ExecutionCoordinator> {
        self.execution_coordinator()
    }

    fn adapter_registry(&self) -> &AdapterRegistry {
        self.adapters()
    }

    fn event_bus(&self) -> &PluginEventBus {
        PluginHost::event_bus(self)
    }

    fn host_snapshot(&self) -> HostContextSnapshot {
        PluginHost::host_snapshot(self)
    }

    fn plugin_evaluator(&self) -> Option<&dyn ExecutionPluginEvaluator> {
        Some(*self as &dyn ExecutionPluginEvaluator)
    }
}

impl BridgeHostBackend for Arc<PluginHost> {
    fn host_app_config(&self) -> &HostAppConfig {
        self.app_config()
    }

    fn coordinator(&self) -> Arc<ExecutionCoordinator> {
        self.execution_coordinator()
    }

    fn adapter_registry(&self) -> &AdapterRegistry {
        self.adapters()
    }

    fn event_bus(&self) -> &PluginEventBus {
        PluginHost::event_bus(self.as_ref())
    }

    fn host_snapshot(&self) -> HostContextSnapshot {
        PluginHost::host_snapshot(self)
    }

    fn plugin_evaluator(&self) -> Option<&dyn ExecutionPluginEvaluator> {
        Some(self.as_ref() as &dyn ExecutionPluginEvaluator)
    }
}

/// Maps an adapter tool name (e.g. `Bash`, `Read`, `Edit`, `Write`, `Delete`, `WebFetch`)
/// to its primary [`ExecutionHookKind`], [`ExecutionAction`], [`CoverageDomain`], and
/// [`ExecutionCapability`].
pub fn classify_tool_call_hooks(
    tool_name: &str,
    targets: &[ExecutionTarget],
    resources: &[ExecutionResource],
) -> (
    ExecutionHookKind,
    ExecutionAction,
    CoverageDomain,
    Option<ExecutionCapability>,
) {
    let lower = tool_name.trim().to_ascii_lowercase();
    match lower.as_str() {
        "bash" | "shell" | "shell_exec" | "run_shell_command" | "command" | "local_shell"
        | "exec" => (
            ExecutionHookKind::BeforeCommand,
            ExecutionAction::ShellCommand,
            CoverageDomain::CommandExec,
            Some(ExecutionCapability::InvokeTool),
        ),
        "read" | "read_file" | "glob" | "grep" | "grep_search" | "list_directory" | "view_file"
        | "ls" => (
            ExecutionHookKind::BeforeFileRead,
            ExecutionAction::FileRead,
            CoverageDomain::FileSystem,
            Some(ExecutionCapability::AccessFile),
        ),
        "write" | "write_file" | "edit" | "edit_file" | "multiedit" | "notebookedit"
        | "replace" | "apply_patch" | "filechange" => (
            ExecutionHookKind::BeforeFileWrite,
            ExecutionAction::FileWrite,
            CoverageDomain::FileSystem,
            Some(ExecutionCapability::AccessFile),
        ),
        "delete" | "delete_file" | "remove_file" | "rm" => (
            ExecutionHookKind::BeforeFileDelete,
            ExecutionAction::FileDelete,
            CoverageDomain::FileSystem,
            Some(ExecutionCapability::AccessFile),
        ),
        "webfetch" | "web_fetch" | "websearch" | "google_web_search" | "http_request" | "fetch"
        | "curl" | "network" => (
            ExecutionHookKind::BeforeNetworkRequest,
            ExecutionAction::NetworkRequest,
            CoverageDomain::Network,
            Some(ExecutionCapability::AccessNetwork),
        ),
        _ => {
            if targets
                .iter()
                .any(|t| matches!(t, ExecutionTarget::NetworkEndpoint { .. }))
                || resources
                    .iter()
                    .any(|r| r.kind == edda_security_core::execution::ResourceKind::NetworkEndpoint)
            {
                (
                    ExecutionHookKind::BeforeNetworkRequest,
                    ExecutionAction::NetworkRequest,
                    CoverageDomain::Network,
                    Some(ExecutionCapability::AccessNetwork),
                )
            } else {
                (
                    ExecutionHookKind::BeforeToolCall,
                    ExecutionAction::ToolCall,
                    CoverageDomain::ToolCall,
                    Some(ExecutionCapability::InvokeTool),
                )
            }
        }
    }
}

/// Reusable, host-agnostic [`AdapterBridgeHandler`] implementing full R3 adapter lifecycle,
/// scoped token binding, self-approval/policy-mutation denial, `BeforeAdapterActivation`,
/// multi-hook evaluation, honest coverage accounting, and cancellation/completion.
pub struct HostAdapterBridgeHandler<B: BridgeHostBackend> {
    backend: B,
    token_registry: Option<Arc<ScopedAdapterTokenRegistry>>,
    require_scoped_token: bool,
}

impl<B: BridgeHostBackend> HostAdapterBridgeHandler<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            token_registry: None,
            require_scoped_token: false,
        }
    }

    pub fn with_scoped_tokens(backend: B, token_registry: Arc<ScopedAdapterTokenRegistry>) -> Self {
        Self {
            backend,
            token_registry: Some(token_registry),
            require_scoped_token: true,
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    fn verify_peer_and_scope(
        &self,
        peer: &BridgePeerIdentity,
        auth: Option<&ScopedTokenGrant>,
        method: &str,
        claimed_adapter_id: Option<&str>,
        claimed_session_id: Option<&ExecutionSessionId>,
        accepted_caps: &[PluginCapability],
    ) -> Result<(), RpcErrorObject> {
        #[cfg(unix)]
        if peer.os_uid.is_none() || peer.os_pid.is_none() || !peer.trust.is_verified() {
            let reason = "missing verified OS peer credentials";
            self.backend
                .on_bridge_audit(BridgeAuditEvent::AuthRejected {
                    peer_uid: peer.os_uid,
                    peer_pid: peer.os_pid,
                    adapter_id: claimed_adapter_id,
                    session_id: claimed_session_id,
                    method,
                    reason,
                });
            return Err(RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason));
        }

        let Some(grant) = auth else {
            if self.require_scoped_token {
                let reason = "scoped adapter token required";
                self.backend
                    .on_bridge_audit(BridgeAuditEvent::AuthRejected {
                        peer_uid: peer.os_uid,
                        peer_pid: peer.os_pid,
                        adapter_id: claimed_adapter_id,
                        session_id: claimed_session_id,
                        method,
                        reason,
                    });
                return Err(RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason));
            }
            return Ok(());
        };

        if grant.revoked || Instant::now() > grant.expires_at {
            let reason = "scoped adapter token expired or revoked";
            self.backend
                .on_bridge_audit(BridgeAuditEvent::AuthRejected {
                    peer_uid: peer.os_uid,
                    peer_pid: peer.os_pid,
                    adapter_id: claimed_adapter_id,
                    session_id: claimed_session_id,
                    method,
                    reason,
                });
            return Err(RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason));
        }

        if let Some(adapter_id) = claimed_adapter_id
            && adapter_id != grant.adapter_id
        {
            let reason = "adapter_id mismatch against scoped token";
            self.backend
                .on_bridge_audit(BridgeAuditEvent::AuthRejected {
                    peer_uid: peer.os_uid,
                    peer_pid: peer.os_pid,
                    adapter_id: Some(adapter_id),
                    session_id: claimed_session_id,
                    method,
                    reason,
                });
            return Err(RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason));
        }

        if let Some(session_id) = claimed_session_id
            && session_id != &grant.session_id
        {
            let reason = "session_id mismatch against scoped token";
            self.backend
                .on_bridge_audit(BridgeAuditEvent::AuthRejected {
                    peer_uid: peer.os_uid,
                    peer_pid: peer.os_pid,
                    adapter_id: claimed_adapter_id,
                    session_id: Some(session_id),
                    method,
                    reason,
                });
            return Err(RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason));
        }

        if !accepted_caps.is_empty()
            && !accepted_caps
                .iter()
                .any(|cap| grant.granted_capabilities.contains(cap))
        {
            let reason = "scoped token lacks required adapter capability";
            self.backend
                .on_bridge_audit(BridgeAuditEvent::AuthRejected {
                    peer_uid: peer.os_uid,
                    peer_pid: peer.os_pid,
                    adapter_id: claimed_adapter_id,
                    session_id: claimed_session_id,
                    method,
                    reason,
                });
            return Err(RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason));
        }

        Ok(())
    }

    fn normalize_execution_request(
        &self,
        peer: &BridgePeerIdentity,
        auth: Option<&ScopedTokenGrant>,
        mut req: ExecutionRequest,
    ) -> ExecutionRequest {
        let host_cfg = self.backend.host_app_config();
        let host_snap = self.backend.host_snapshot();
        let coord = self.backend.coordinator();

        let effective_adapter_id = auth
            .map(|g| g.adapter_id.clone())
            .or_else(|| req.identity.adapter_id.clone())
            .unwrap_or_else(|| req.actor.id.as_str().to_owned());
        if let Some(grant) = auth {
            req.session_id = grant.session_id.clone();
        }

        req.actor = ExecutionActor::new(
            format!("adapter:{effective_adapter_id}"),
            ExecutionActorKind::AgentAdapter,
        );
        req.identity = ExecutionIdentity {
            actor_id: ActorId::new(format!("adapter:{effective_adapter_id}")),
            actor_kind: ExecutionActorKind::AgentAdapter,
            trust: peer.trust,
            os_pid: peer.os_pid,
            process_start_time: None,
            parent_pid: None,
            executable_path: None,
            channel_id: req.identity.channel_id.clone(),
            adapter_id: Some(effective_adapter_id.clone()),
        };

        let mut scopes: Vec<ScopeRef> = host_snap.scopes.iter().map(|n| n.scope.clone()).collect();
        let session_scope = ScopeRef::session(req.session_id.as_str());
        if !scopes.contains(&session_scope) {
            scopes.push(session_scope);
        }
        let agent_scope = ScopeRef::agent(&effective_adapter_id);
        if !scopes.contains(&agent_scope) {
            scopes.push(agent_scope);
        }

        let target_protected = req.targets.iter().any(|t| {
            matches!(
                t,
                ExecutionTarget::Scope { protection, .. }
                    | ExecutionTarget::Pane { protection, .. }
                    if protection.protected
            )
        });
        req.any_protected = host_snap.any_protected() || target_protected;
        req.context = ExecutionContext {
            host_app_id: host_cfg.app_id.clone(),
            host_capabilities: host_cfg.host_capabilities.clone(),
            origin: ExecutionOrigin::AgentHook,
            scopes,
            active_scope: host_snap.active_scope.clone(),
            scope_target_digest: host_snap.scope_digest(),
            policy_epoch: host_snap.policy_epoch,
            snapshot: Some(host_snap),
        };

        let reg_cov = coord
            .coverage_registry()
            .snapshot(&req.session_id)
            .get(req.coverage_domain);
        req.observed_coverage = if reg_cov != ExecutionCoverage::Unknown {
            reg_cov
        } else if req.observed_coverage == ExecutionCoverage::Enforced {
            ExecutionCoverage::Cooperative
        } else {
            req.observed_coverage
        };
        req.is_protection_downgrade = false;
        req
    }

    fn evaluate_with_secondary_tool_hook(
        &self,
        req: &ExecutionRequest,
    ) -> ExecutionEvaluationVerdict {
        let coord = self.backend.coordinator();
        let evaluator = self.backend.plugin_evaluator();
        let (policies, rules) = self.backend.collect_policies_and_rules(req);
        let primary = coord.evaluate(req, &policies, &rules, evaluator);

        let should_also_check_tool_call = req.hook == ExecutionHookKind::BeforeCommand
            || (req.hook != ExecutionHookKind::BeforeToolCall
                && coord.is_hook_interested(ExecutionHookKind::BeforeToolCall));

        if !should_also_check_tool_call {
            return primary;
        }

        let mut secondary_req = req.clone();
        secondary_req.request_id = ExecutionRequestId::next();
        secondary_req.hook = ExecutionHookKind::BeforeToolCall;
        secondary_req.action = ExecutionAction::ToolCall;
        secondary_req.coverage_domain = CoverageDomain::ToolCall;
        let (sec_policies, sec_rules) = self.backend.collect_policies_and_rules(&secondary_req);
        let secondary = coord.evaluate(&secondary_req, &sec_policies, &sec_rules, evaluator);

        fold_bridge_verdicts(primary, secondary)
    }
}

fn fold_bridge_verdicts(
    mut primary: ExecutionEvaluationVerdict,
    secondary: ExecutionEvaluationVerdict,
) -> ExecutionEvaluationVerdict {
    primary.decision = primary.decision.max(secondary.decision);
    primary.host_decision = primary.host_decision.max(secondary.host_decision);
    primary.blocked_by_host_mandatory |= secondary.blocked_by_host_mandatory;
    primary.coverage_deficit |= secondary.coverage_deficit;
    if secondary.coverage_at_eval.strength_rank() < primary.coverage_at_eval.strength_rank() {
        primary.coverage_at_eval = secondary.coverage_at_eval;
    }
    primary.reasons.extend(secondary.reasons);
    primary
}

fn is_forbidden_adapter_method(method: &str) -> bool {
    let m = method.trim().to_ascii_lowercase();
    m.starts_with("policy.")
        || m.starts_with("policy/")
        || m.starts_with("config.")
        || m.starts_with("config/")
        || m.starts_with("protection.")
        || m.starts_with("protection/")
        || m.starts_with("credential.")
        || m.starts_with("credential/")
        || m.starts_with("authorization.")
        || m.starts_with("authorization/")
        || matches!(
            m.as_str(),
            "terminal.write" | "terminal.send" | "terminal.propose_send" | "reload_config"
        )
}

fn is_forbidden_adapter_hook(hook: ExecutionHookKind) -> bool {
    matches!(
        hook,
        ExecutionHookKind::BeforePolicyChange
            | ExecutionHookKind::BeforeProtectionChange
            | ExecutionHookKind::BeforePrivilegeChange
    )
}

impl<B: BridgeHostBackend> AdapterBridgeHandler for HostAdapterBridgeHandler<B> {
    fn handle_bridge_request(
        &self,
        peer: &BridgePeerIdentity,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        self.handle_authenticated_request(peer, None, method, params)
    }

    fn handle_authenticated_request(
        &self,
        peer: &BridgePeerIdentity,
        auth: Option<&ScopedTokenGrant>,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let method_trimmed = method.trim();
        if is_forbidden_adapter_method(method_trimmed) {
            return Err(RpcErrorObject::new(
                ERR_CAPABILITY_DENIED,
                format!(
                    "adapters cannot invoke privileged or policy-mutating method '{method_trimmed}'"
                ),
            ));
        }

        match method_trimmed {
            METHOD_AGENT_REGISTER | "agent.register" => {
                let req: AgentRegisterParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                self.verify_peer_and_scope(
                    peer,
                    auth,
                    method_trimmed,
                    Some(&req.adapter_id),
                    None,
                    &[PluginCapability::AgentRegister],
                )?;

                if !self.backend.is_adapter_consented(&req.adapter_id) {
                    let reason = format!("adapter '{}' lacks host consent", req.adapter_id);
                    self.backend
                        .on_bridge_audit(BridgeAuditEvent::AdapterRegistered {
                            adapter_id: &req.adapter_id,
                            kind: PluginKind::Adapter,
                            coverage: ExecutionCoverage::Unavailable,
                            decision: ExecutionDecision::Deny,
                            reason: Some(&reason),
                        });
                    return Err(RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason));
                }

                let host_cfg = self.backend.host_app_config();
                let host_snap = self.backend.host_snapshot();
                let coord = self.backend.coordinator();
                let mut scopes: Vec<ScopeRef> =
                    host_snap.scopes.iter().map(|n| n.scope.clone()).collect();
                scopes.push(ScopeRef::agent(&req.adapter_id));
                let activation_req = ExecutionRequest {
                    request_id: ExecutionRequestId::next(),
                    hook: ExecutionHookKind::BeforeAdapterActivation,
                    action: ExecutionAction::AdapterActivation,
                    session_id: auth.map(|g| g.session_id.clone()).unwrap_or_else(|| {
                        ExecutionSessionId::new(format!("register:{}", req.adapter_id))
                    }),
                    actor: ExecutionActor::new(
                        format!("adapter:{}", req.adapter_id),
                        ExecutionActorKind::AgentAdapter,
                    ),
                    identity: ExecutionIdentity {
                        actor_id: ActorId::new(format!("adapter:{}", req.adapter_id)),
                        actor_kind: ExecutionActorKind::AgentAdapter,
                        trust: peer.trust,
                        os_pid: peer.os_pid,
                        process_start_time: None,
                        parent_pid: None,
                        executable_path: None,
                        channel_id: Some("adapter_bridge".to_owned()),
                        adapter_id: Some(req.adapter_id.clone()),
                    },
                    context: ExecutionContext {
                        host_app_id: host_cfg.app_id.clone(),
                        host_capabilities: host_cfg.host_capabilities.clone(),
                        origin: ExecutionOrigin::AgentHook,
                        scopes,
                        active_scope: host_snap.active_scope.clone(),
                        scope_target_digest: host_snap.scope_digest(),
                        policy_epoch: host_snap.policy_epoch,
                        snapshot: Some(host_snap),
                    },
                    targets: vec![ExecutionTarget::Adapter {
                        adapter_id: req.adapter_id.clone(),
                    }],
                    resources: vec![],
                    required_capability: Some(ExecutionCapability::RegisterAdapter),
                    payload_hash: ExecutionRequest::hash_payload(req.adapter_id.as_bytes()),
                    payload_bytes: req.adapter_id.len(),
                    preview: Some(format!("{} ({})", req.agent_name, req.adapter_id)),
                    coverage_domain: CoverageDomain::ToolCall,
                    observed_coverage: if req.reported_coverage == ExecutionCoverage::Enforced {
                        ExecutionCoverage::Cooperative
                    } else {
                        req.reported_coverage
                    },
                    policy_hash: String::new(),
                    any_protected: false,
                    shell_capable_preexec: true,
                    is_protection_downgrade: false,
                    legacy_policy_request: None,
                };
                let (policies, rules) = self.backend.collect_policies_and_rules(&activation_req);
                let verdict = coord.evaluate(
                    &activation_req,
                    &policies,
                    &rules,
                    self.backend.plugin_evaluator(),
                );
                if verdict.decision != ExecutionDecision::Allow {
                    let reason = verdict
                        .reasons
                        .first()
                        .map(|r| r.reason.clone())
                        .unwrap_or_else(|| {
                            format!(
                                "BeforeAdapterActivation blocked registration for '{}' ({:?})",
                                req.adapter_id, verdict.decision
                            )
                        });
                    self.backend
                        .on_bridge_audit(BridgeAuditEvent::AdapterRegistered {
                            adapter_id: &req.adapter_id,
                            kind: PluginKind::Adapter,
                            coverage: verdict.coverage_at_eval,
                            decision: verdict.decision,
                            reason: Some(&reason),
                        });
                    return Err(RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason));
                }

                let mut negotiated_req = req.clone();
                if let Some(grant) = auth {
                    let allowed_names: Vec<String> = grant
                        .granted_capabilities
                        .iter()
                        .map(|c| c.as_str().to_owned())
                        .collect();
                    if negotiated_req.capabilities.is_empty() {
                        negotiated_req.capabilities = allowed_names;
                    } else {
                        negotiated_req
                            .capabilities
                            .retain(|c| allowed_names.iter().any(|a| a == c));
                    }
                }

                let res = self
                    .backend
                    .adapter_registry()
                    .register_adapter(PluginKind::Adapter, &negotiated_req)
                    .map_err(|e| RpcErrorObject::new(ERR_CAPABILITY_DENIED, e.to_string()))?;
                let host_app_id = host_cfg.app_id.as_str().to_owned();
                self.backend.event_bus().publish_with(
                    PluginEventKind::AdapterLifecycleChanged,
                    || PluginEventPayload::AdapterLifecycleChanged {
                        schema_version: 1,
                        host_app_id,
                        adapter_id: negotiated_req.adapter_id.clone(),
                        session_id: auth.map(|g| g.session_id.as_str().to_owned()),
                        phase: AdapterLifecyclePhase::Registered,
                        coverage: res.coverage,
                        detail: None,
                    },
                );
                self.backend
                    .on_bridge_audit(BridgeAuditEvent::AdapterRegistered {
                        adapter_id: &negotiated_req.adapter_id,
                        kind: PluginKind::Adapter,
                        coverage: res.coverage,
                        decision: ExecutionDecision::Allow,
                        reason: None,
                    });
                serde_json::to_value(&res)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            METHOD_AGENT_SESSION | "agent.session" => {
                let req: AgentSessionParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                self.verify_peer_and_scope(
                    peer,
                    auth,
                    method_trimmed,
                    Some(&req.adapter_id),
                    Some(&req.session_id),
                    &[PluginCapability::AgentSession],
                )?;

                let coord = self.backend.coordinator();
                let cov_reg = coord.coverage_registry();
                let (res, cov_events) = self
                    .backend
                    .adapter_registry()
                    .handle_session(&req, cov_reg)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;

                let host_app_id = self.backend.host_app_config().app_id.as_str().to_owned();
                for ev in cov_events {
                    self.backend.event_bus().publish_with(
                        PluginEventKind::ExecutionCoverageChanged,
                        || PluginEventPayload::ExecutionCoverageChanged {
                            schema_version: 1,
                            host_app_id: host_app_id.clone(),
                            session_id: ev.session_id.as_str().to_owned(),
                            domain: ev.transition.domain,
                            previous: ev.transition.previous,
                            current: ev.transition.current,
                            is_downgrade: ev.transition.is_downgrade,
                            reason: ev.transition.reason,
                        },
                    );
                }

                let phase = match req.action {
                    AgentSessionAction::Start | AgentSessionAction::Update => {
                        AdapterLifecyclePhase::SessionStarted
                    }
                    AgentSessionAction::Close => AdapterLifecyclePhase::SessionClosed,
                };
                self.backend.event_bus().publish_with(
                    PluginEventKind::AdapterLifecycleChanged,
                    || PluginEventPayload::AdapterLifecycleChanged {
                        schema_version: 1,
                        host_app_id,
                        adapter_id: req.adapter_id.clone(),
                        session_id: Some(req.session_id.as_str().to_owned()),
                        phase,
                        coverage: res.aggregate_coverage,
                        detail: None,
                    },
                );

                if req.action == AgentSessionAction::Close
                    && let Some(reg) = &self.token_registry
                {
                    let _ = reg.revoke_session(Some(&req.adapter_id), &req.session_id);
                }

                self.backend
                    .on_bridge_audit(BridgeAuditEvent::SessionLifecycle {
                        adapter_id: &req.adapter_id,
                        session_id: &req.session_id,
                        action: req.action,
                        coverage: res.aggregate_coverage,
                    });

                serde_json::to_value(&res)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            METHOD_AGENT_OBSERVE | "agent.observe" => {
                let req: AgentObserveParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                self.verify_peer_and_scope(
                    peer,
                    auth,
                    method_trimmed,
                    Some(&req.adapter_id),
                    Some(&req.session_id),
                    &[PluginCapability::AgentObserve],
                )?;

                let coord = self.backend.coordinator();
                let cov_ev = self
                    .backend
                    .adapter_registry()
                    .record_observation_with_coverage(
                        &req.adapter_id,
                        &req.session_id,
                        coord.coverage_registry(),
                    )
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                let host_app_id = self.backend.host_app_config().app_id.as_str().to_owned();
                if let Some(ev) = cov_ev {
                    self.backend.event_bus().publish_with(
                        PluginEventKind::ExecutionCoverageChanged,
                        || PluginEventPayload::ExecutionCoverageChanged {
                            schema_version: 1,
                            host_app_id: host_app_id.clone(),
                            session_id: ev.session_id.as_str().to_owned(),
                            domain: ev.transition.domain,
                            previous: ev.transition.previous,
                            current: ev.transition.current,
                            is_downgrade: ev.transition.is_downgrade,
                            reason: ev.transition.reason,
                        },
                    );
                }
                self.backend.event_bus().publish_with(
                    PluginEventKind::ExecutionDecisionRecorded,
                    || PluginEventPayload::ExecutionDecisionRecorded {
                        schema_version: 1,
                        host_app_id,
                        request_id: 0,
                        hook: req.hook,
                        action: req.action,
                        decision: ExecutionDecision::Allow,
                        coverage_at_eval: ExecutionCoverage::Observed,
                        outcome_code: req.outcome_code.clone(),
                    },
                );
                self.backend
                    .on_bridge_audit(BridgeAuditEvent::ObservationRecorded {
                        adapter_id: &req.adapter_id,
                        session_id: &req.session_id,
                        hook: req.hook,
                        action: req.action,
                        summary: &req.summary,
                        outcome_code: &req.outcome_code,
                        coverage: ExecutionCoverage::Observed,
                    });
                serde_json::to_value(&AgentObserveResult { recorded: true })
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            METHOD_AGENT_AUTHORIZE | "agent.authorize" => {
                let req: AgentAuthorizeParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                if is_forbidden_adapter_hook(req.request.hook)
                    || req.request.is_protection_downgrade
                {
                    return Err(RpcErrorObject::new(
                        ERR_CAPABILITY_DENIED,
                        "adapters cannot evaluate policy, protection, or privilege mutation hooks",
                    ));
                }
                let claimed_adapter = req.request.identity.adapter_id.as_deref();
                self.verify_peer_and_scope(
                    peer,
                    auth,
                    method_trimmed,
                    claimed_adapter,
                    Some(&req.request.session_id),
                    &[PluginCapability::AgentAuthorize],
                )?;

                let mut norm_req = self.normalize_execution_request(peer, auth, req.request);
                if norm_req.hook == ExecutionHookKind::BeforeToolCall
                    && norm_req.action == ExecutionAction::ShellCommand
                {
                    norm_req.hook = ExecutionHookKind::BeforeCommand;
                    norm_req.coverage_domain = CoverageDomain::CommandExec;
                }
                let verdict = self.evaluate_with_secondary_tool_hook(&norm_req);

                let mut pending_id: Option<String> = None;
                let (decision, authorized, authorization_id, reason, code) = match verdict.decision
                {
                    ExecutionDecision::Allow => (
                        ExecutionDecision::Allow,
                        true,
                        None,
                        verdict.reasons.first().map(|r| r.reason.clone()),
                        verdict.reasons.first().and_then(|r| r.code.clone()),
                    ),
                    ExecutionDecision::Deny => (
                        ExecutionDecision::Deny,
                        false,
                        None,
                        verdict
                            .reasons
                            .first()
                            .map(|r| r.reason.clone())
                            .or_else(|| {
                                Some("Blocked by Edda execution security policy".to_owned())
                            }),
                        verdict
                            .reasons
                            .first()
                            .and_then(|r| r.code.clone())
                            .or_else(|| Some("policy_denied".to_owned())),
                    ),
                    ExecutionDecision::Confirm => {
                        match self.backend.handle_confirm(&norm_req, &verdict) {
                            BridgeConfirmResolution::Approved {
                                authorization_id,
                                reason,
                            } => (
                                ExecutionDecision::Confirm,
                                true,
                                authorization_id,
                                reason
                                    .or_else(|| verdict.reasons.first().map(|r| r.reason.clone())),
                                Some("human_authorized".to_owned()),
                            ),
                            BridgeConfirmResolution::Pending {
                                pending_id: pid,
                                reason,
                            } => {
                                pending_id = Some(pid);
                                (
                                    ExecutionDecision::Confirm,
                                    false,
                                    None,
                                    reason.or_else(|| {
                                        verdict.reasons.first().map(|r| r.reason.clone())
                                    }),
                                    Some("confirmation_required".to_owned()),
                                )
                            }
                            BridgeConfirmResolution::Denied { reason, code } => (
                                ExecutionDecision::Deny,
                                false,
                                None,
                                Some(reason),
                                code.or_else(|| Some("confirmation_denied".to_owned())),
                            ),
                            BridgeConfirmResolution::FailClosed { reason } => (
                                ExecutionDecision::Confirm,
                                false,
                                None,
                                reason
                                    .or_else(|| verdict.reasons.first().map(|r| r.reason.clone())),
                                Some("confirmation_required".to_owned()),
                            ),
                        }
                    }
                };

                self.backend
                    .on_bridge_audit(BridgeAuditEvent::ExecutionEvaluated {
                        request: &norm_req,
                        decision,
                        coverage: verdict.coverage_at_eval,
                        reason: reason.as_deref(),
                        outcome_code: code.as_deref(),
                        pending_id: pending_id.as_deref(),
                    });

                let res = AgentAuthorizeResult {
                    decision,
                    authorized,
                    authorization_id,
                    reason,
                    code,
                    coverage: verdict.coverage_at_eval,
                };
                let mut val = serde_json::to_value(&res)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))?;
                if let (Some(pid), Some(obj)) = (pending_id, val.as_object_mut()) {
                    obj.insert("pending_id".to_owned(), serde_json::Value::String(pid));
                }
                Ok(val)
            }
            METHOD_AGENT_TOOL_CALL | "agent.tool_call" => {
                let req: AgentToolCallParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                self.verify_peer_and_scope(
                    peer,
                    auth,
                    method_trimmed,
                    Some(&req.adapter_id),
                    Some(&req.session_id),
                    &[PluginCapability::AgentToolCall],
                )?;

                let _permit = self
                    .backend
                    .adapter_registry()
                    .try_acquire_request_slot(&req.adapter_id)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))?;

                let (hook, action, domain, required_cap) =
                    classify_tool_call_hooks(&req.tool_name, &req.targets, &req.resources);

                let raw_req = ExecutionRequest {
                    request_id: ExecutionRequestId::next(),
                    hook,
                    action,
                    session_id: req.session_id.clone(),
                    actor: ExecutionActor::new(
                        format!("adapter:{}", req.adapter_id),
                        ExecutionActorKind::AgentAdapter,
                    ),
                    identity: ExecutionIdentity::declared(
                        format!("adapter:{}", req.adapter_id),
                        ExecutionActorKind::AgentAdapter,
                    ),
                    context: ExecutionContext {
                        host_app_id: self.backend.host_app_config().app_id.clone(),
                        host_capabilities: self.backend.host_app_config().host_capabilities.clone(),
                        origin: ExecutionOrigin::AgentHook,
                        scopes: Vec::new(),
                        active_scope: None,
                        scope_target_digest: ScopeTargetDigest::compute(0, &[]),
                        policy_epoch: 0,
                        snapshot: None,
                    },
                    targets: req.targets,
                    resources: req.resources,
                    required_capability: required_cap,
                    payload_hash: req.payload_hash,
                    payload_bytes: req.payload_bytes,
                    preview: Some(format!("{}: {}", req.tool_name, req.arguments_preview)),
                    coverage_domain: domain,
                    observed_coverage: req.coverage,
                    policy_hash: String::new(),
                    any_protected: false,
                    shell_capable_preexec: true,
                    is_protection_downgrade: false,
                    legacy_policy_request: None,
                };
                let norm_req = self.normalize_execution_request(peer, auth, raw_req);
                let verdict = self.evaluate_with_secondary_tool_hook(&norm_req);

                let mut pending_id: Option<String> = None;
                let (decision, allowed, reason, code) = match verdict.decision {
                    ExecutionDecision::Allow => (
                        ExecutionDecision::Allow,
                        true,
                        verdict.reasons.first().map(|r| r.reason.clone()),
                        verdict.reasons.first().and_then(|r| r.code.clone()),
                    ),
                    ExecutionDecision::Deny => (
                        ExecutionDecision::Deny,
                        false,
                        verdict
                            .reasons
                            .first()
                            .map(|r| r.reason.clone())
                            .or_else(|| {
                                Some("Blocked by Edda execution security policy".to_owned())
                            }),
                        verdict
                            .reasons
                            .first()
                            .and_then(|r| r.code.clone())
                            .or_else(|| Some("policy_denied".to_owned())),
                    ),
                    ExecutionDecision::Confirm => {
                        match self.backend.handle_confirm(&norm_req, &verdict) {
                            BridgeConfirmResolution::Approved { reason, .. } => (
                                ExecutionDecision::Confirm,
                                true,
                                reason
                                    .or_else(|| verdict.reasons.first().map(|r| r.reason.clone())),
                                Some("human_authorized".to_owned()),
                            ),
                            BridgeConfirmResolution::Pending {
                                pending_id: pid,
                                reason,
                            } => {
                                pending_id = Some(pid);
                                (
                                    ExecutionDecision::Confirm,
                                    false,
                                    reason.or_else(|| {
                                        verdict.reasons.first().map(|r| r.reason.clone())
                                    }),
                                    Some("confirmation_required".to_owned()),
                                )
                            }
                            BridgeConfirmResolution::Denied { reason, code } => (
                                ExecutionDecision::Deny,
                                false,
                                Some(reason),
                                code.or_else(|| Some("confirmation_denied".to_owned())),
                            ),
                            BridgeConfirmResolution::FailClosed { reason } => (
                                ExecutionDecision::Confirm,
                                false,
                                reason
                                    .or_else(|| verdict.reasons.first().map(|r| r.reason.clone())),
                                Some("confirmation_required".to_owned()),
                            ),
                        }
                    }
                };

                self.backend
                    .on_bridge_audit(BridgeAuditEvent::ExecutionEvaluated {
                        request: &norm_req,
                        decision,
                        coverage: verdict.coverage_at_eval,
                        reason: reason.as_deref(),
                        outcome_code: code.as_deref(),
                        pending_id: pending_id.as_deref(),
                    });

                let res = AgentToolCallResult {
                    decision,
                    allowed,
                    reason,
                    code,
                    coverage: verdict.coverage_at_eval,
                };
                let mut val = serde_json::to_value(&res)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))?;
                if let (Some(pid), Some(obj)) = (pending_id, val.as_object_mut()) {
                    obj.insert("pending_id".to_owned(), serde_json::Value::String(pid));
                }
                Ok(val)
            }
            METHOD_AGENT_CANCEL | "agent.cancel" => {
                let req: AgentCancelParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                self.verify_peer_and_scope(
                    peer,
                    auth,
                    method_trimmed,
                    Some(&req.adapter_id),
                    Some(&req.session_id),
                    &[
                        PluginCapability::AgentAuthorize,
                        PluginCapability::AgentToolCall,
                        PluginCapability::AgentSession,
                    ],
                )?;
                self.backend.on_cancel_operation(
                    &req.adapter_id,
                    &req.session_id,
                    req.pending_id.as_deref(),
                    req.reason.as_deref(),
                );
                self.backend
                    .on_bridge_audit(BridgeAuditEvent::OperationCancelled {
                        adapter_id: &req.adapter_id,
                        session_id: &req.session_id,
                        pending_id: req.pending_id.as_deref(),
                        reason: req.reason.as_deref(),
                    });
                serde_json::to_value(&AgentCancelResult {
                    cancelled: true,
                    session_id: req.session_id,
                    pending_id: req.pending_id,
                })
                .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            METHOD_AGENT_COMPLETE | "agent.complete" => {
                let req: AgentCompleteParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                self.verify_peer_and_scope(
                    peer,
                    auth,
                    method_trimmed,
                    Some(&req.adapter_id),
                    Some(&req.session_id),
                    &[
                        PluginCapability::AgentObserve,
                        PluginCapability::AgentSession,
                    ],
                )?;

                let coord = self.backend.coordinator();
                let cov_reg = coord.coverage_registry();
                let _ = self
                    .backend
                    .adapter_registry()
                    .record_observation_with_coverage(&req.adapter_id, &req.session_id, cov_reg);
                self.backend
                    .on_bridge_audit(BridgeAuditEvent::ObservationRecorded {
                        adapter_id: &req.adapter_id,
                        session_id: &req.session_id,
                        hook: ExecutionHookKind::AfterAction,
                        action: ExecutionAction::AgentAction,
                        summary: &req.summary,
                        outcome_code: &req.outcome_code,
                        coverage: ExecutionCoverage::Observed,
                    });

                let mut session_closed = false;
                if req.close_session {
                    let close_params = AgentSessionParams {
                        session_id: req.session_id.clone(),
                        adapter_id: req.adapter_id.clone(),
                        action: AgentSessionAction::Close,
                        primary_scope: ScopeRef::agent(&req.adapter_id),
                        scopes: Vec::new(),
                        identity: ExecutionIdentity::declared(
                            format!("adapter:{}", req.adapter_id),
                            ExecutionActorKind::AgentAdapter,
                        ),
                        coverage: Default::default(),
                    };
                    if self
                        .backend
                        .adapter_registry()
                        .handle_session(&close_params, cov_reg)
                        .is_ok()
                    {
                        session_closed = true;
                        let host_app_id = self.backend.host_app_config().app_id.as_str().to_owned();
                        self.backend.event_bus().publish_with(
                            PluginEventKind::AdapterLifecycleChanged,
                            || PluginEventPayload::AdapterLifecycleChanged {
                                schema_version: 1,
                                host_app_id,
                                adapter_id: req.adapter_id.clone(),
                                session_id: Some(req.session_id.as_str().to_owned()),
                                phase: AdapterLifecyclePhase::SessionClosed,
                                coverage: ExecutionCoverage::Unknown,
                                detail: None,
                            },
                        );
                    }
                }

                let mut token_revoked = false;
                if (req.close_session || req.revoke_token)
                    && let Some(reg) = &self.token_registry
                {
                    token_revoked = reg.revoke_session(Some(&req.adapter_id), &req.session_id) > 0;
                }

                serde_json::to_value(&AgentCompleteResult {
                    completed: true,
                    session_closed,
                    token_revoked,
                })
                .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            METHOD_AGENT_CONFIRM_STATUS | "agent.confirm_status" => {
                let req: AgentConfirmStatusParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                self.verify_peer_and_scope(
                    peer,
                    auth,
                    method_trimmed,
                    Some(&req.adapter_id),
                    Some(&req.session_id),
                    &[
                        PluginCapability::AgentAuthorize,
                        PluginCapability::AgentToolCall,
                    ],
                )?;

                let resolution = self.backend.check_confirm_status(
                    &req.adapter_id,
                    &req.session_id,
                    &req.pending_id,
                );
                let res = match resolution {
                    BridgeConfirmResolution::Pending { pending_id, reason } => {
                        AgentConfirmStatusResult {
                            pending_id,
                            status: "pending".to_owned(),
                            decision: ExecutionDecision::Confirm,
                            authorized: false,
                            authorization_id: None,
                            reason,
                            code: Some("confirmation_required".to_owned()),
                        }
                    }
                    BridgeConfirmResolution::Approved {
                        authorization_id,
                        reason,
                    } => AgentConfirmStatusResult {
                        pending_id: req.pending_id,
                        status: "approved".to_owned(),
                        decision: ExecutionDecision::Confirm,
                        authorized: true,
                        authorization_id,
                        reason,
                        code: Some("human_authorized".to_owned()),
                    },
                    BridgeConfirmResolution::Denied { reason, code } => AgentConfirmStatusResult {
                        pending_id: req.pending_id,
                        status: "denied".to_owned(),
                        decision: ExecutionDecision::Deny,
                        authorized: false,
                        authorization_id: None,
                        reason: Some(reason),
                        code: code.or_else(|| Some("confirmation_denied".to_owned())),
                    },
                    BridgeConfirmResolution::FailClosed { reason } => AgentConfirmStatusResult {
                        pending_id: req.pending_id,
                        status: "expired".to_owned(),
                        decision: ExecutionDecision::Deny,
                        authorized: false,
                        authorization_id: None,
                        reason,
                        code: Some("confirmation_required".to_owned()),
                    },
                };
                serde_json::to_value(&res)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            METHOD_EXECUTION_COVERAGE | "execution.coverage" => {
                let req: ExecutionCoverageParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                self.verify_peer_and_scope(
                    peer,
                    auth,
                    method_trimmed,
                    req.adapter_id.as_deref(),
                    req.session_id.as_ref(),
                    &[PluginCapability::ExecutionCoverage],
                )?;

                let coord = self.backend.coordinator();
                let cov_reg = coord.coverage_registry();
                if let (Some(sid), Some(domain), Some(new_cov)) =
                    (&req.session_id, req.domain, req.coverage)
                {
                    if domain != CoverageDomain::ToolCall
                        && matches!(
                            new_cov,
                            ExecutionCoverage::Cooperative | ExecutionCoverage::Enforced
                        )
                    {
                        return Err(RpcErrorObject::new(
                            ERR_CAPABILITY_DENIED,
                            format!(
                                "adapters cannot promote OS domain '{domain:?}' to '{new_cov}'"
                            ),
                        ));
                    }
                    let reason = req.reason.as_deref().unwrap_or("adapter coverage update");
                    if let Ok(Some(ev)) = self
                        .backend
                        .adapter_registry()
                        .update_session_coverage(sid, domain, new_cov, reason, cov_reg)
                    {
                        let host_app_id = self.backend.host_app_config().app_id.as_str().to_owned();
                        self.backend.event_bus().publish_with(
                            PluginEventKind::ExecutionCoverageChanged,
                            || PluginEventPayload::ExecutionCoverageChanged {
                                schema_version: 1,
                                host_app_id,
                                session_id: ev.session_id.as_str().to_owned(),
                                domain: ev.transition.domain,
                                previous: ev.transition.previous,
                                current: ev.transition.current,
                                is_downgrade: ev.transition.is_downgrade,
                                reason: ev.transition.reason,
                            },
                        );
                    }
                }
                let (snapshot, aggregate_coverage) = if let Some(sid) = &req.session_id {
                    let snap = cov_reg.snapshot(sid);
                    let min = snap.minimum_coverage();
                    (Some(snap), min)
                } else {
                    (None, ExecutionCoverage::Unknown)
                };
                let res = ExecutionCoverageResult {
                    session_id: req.session_id,
                    snapshot,
                    aggregate_coverage,
                };
                serde_json::to_value(&res)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            other => Err(RpcErrorObject::new(
                ERR_METHOD_NOT_FOUND,
                format!("unknown bridge method '{other}'"),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use edda_security_core::execution::SessionCoverageSnapshot;
    #[cfg(unix)]
    use edda_security_core::scopes::HostCapability;
    #[cfg(unix)]
    use std::collections::BTreeMap;

    #[cfg(unix)]
    struct EchoHandler;

    #[cfg(unix)]
    impl AdapterBridgeHandler for EchoHandler {
        fn handle_bridge_request(
            &self,
            peer: &BridgePeerIdentity,
            method: &str,
            params: serde_json::Value,
        ) -> Result<serde_json::Value, RpcErrorObject> {
            Ok(serde_json::json!({
                "method": method,
                "params": params,
                "os_pid": peer.os_pid,
                "trust": format!("{:?}", peer.trust),
            }))
        }
    }

    #[cfg(unix)]
    fn fresh_temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "edda-bridge-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn csprng_token_and_constant_time_eq_behave_correctly() {
        let t1 = generate_adapter_token().unwrap();
        let t2 = generate_adapter_token().unwrap();
        assert_eq!(t1.len(), 64);
        assert_eq!(t2.len(), 64);
        assert_ne!(t1, t2);
        assert!(constant_time_eq(t1.as_bytes(), t1.as_bytes()));
        assert!(!constant_time_eq(t1.as_bytes(), t2.as_bytes()));
        assert!(!constant_time_eq(b"short", t1.as_bytes()));
    }

    #[cfg(unix)]
    #[test]
    fn unix_bridge_enforces_0700_0600_peer_creds_and_bearer_token() {
        use std::os::unix::fs::PermissionsExt;

        let root = fresh_temp_dir("uds");
        let cfg = HostAppConfig::isolated_in(
            &root,
            "headless-workspace-host",
            "Headless",
            vec![HostCapability::WORKSPACE.to_owned()],
        );
        let bridge = AdapterBridge::start(&cfg, Arc::new(EchoHandler)).unwrap();

        let BridgeEndpoint::UnixSocket(sock_path) = bridge.endpoint() else {
            panic!("expected unix socket endpoint");
        };
        assert!(sock_path.exists());
        let dir_mode = std::fs::metadata(&cfg.runtime_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let sock_mode = std::fs::metadata(sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(sock_mode, 0o600);

        // Positive: valid peer credentials + valid 256-bit token.
        let ok = AdapterBridgeClient::call(
            bridge.endpoint(),
            bridge.token(),
            "agent/tool_call",
            serde_json::json!({ "tool": "bash" }),
            ADAPTER_BRIDGE_TIMEOUT,
        )
        .expect("authenticated request should succeed");
        assert_eq!(ok["method"], serde_json::json!("agent/tool_call"));
        assert_eq!(ok["os_pid"], serde_json::json!(std::process::id()));
        assert_eq!(ok["trust"], serde_json::json!("VerifiedOs"));

        // Negative: wrong token is rejected with ERR_CAPABILITY_DENIED.
        let wrong = AdapterBridgeClient::call(
            bridge.endpoint(),
            "00".repeat(32).as_str(),
            "agent/tool_call",
            serde_json::json!({}),
            ADAPTER_BRIDGE_TIMEOUT,
        );
        assert!(matches!(
            wrong,
            Err(AdapterBridgeError::RemoteError(err)) if err.code == ERR_CAPABILITY_DENIED
        ));

        // Negative: empty token is rejected.
        let empty = AdapterBridgeClient::call(
            bridge.endpoint(),
            "",
            "agent/tool_call",
            serde_json::json!({}),
            ADAPTER_BRIDGE_TIMEOUT,
        );
        assert!(matches!(
            empty,
            Err(AdapterBridgeError::RemoteError(err)) if err.code == ERR_CAPABILITY_DENIED
        ));

        let sock_path_copy = sock_path.clone();
        bridge.shutdown();
        assert!(!sock_path_copy.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn scoped_token_registry_enforces_uid_pid_session_adapter_caps_ttl_and_revocation() {
        let reg = ScopedAdapterTokenRegistry::new();
        let my_uid = unsafe { libc::geteuid() };
        let my_pid = std::process::id();
        let ses_a = ExecutionSessionId::new("ses-a");
        let ses_b = ExecutionSessionId::new("ses-b");

        let spec = ScopedTokenSpec::for_session(
            "claude-code",
            ses_a.clone(),
            vec![
                PluginCapability::AgentRegister,
                PluginCapability::AgentSession,
                PluginCapability::AgentToolCall,
            ],
        )
        .with_pid_tree_root(my_pid)
        .with_ttl(Duration::from_secs(60));
        let issued = reg.issue_token(spec).unwrap();
        let dbg = format!("{issued:?}");
        assert!(!dbg.contains(issued.expose_token()));
        assert!(dbg.contains("[REDACTED]"));

        let good_peer = BridgePeerIdentity {
            os_uid: Some(my_uid),
            os_pid: Some(my_pid),
            trust: IdentityTrust::VerifiedOs,
        };
        let grant = reg
            .verify_token(
                issued.expose_token(),
                &good_peer,
                Some("claude-code"),
                Some(&ses_a),
                Some(PluginCapability::AgentToolCall),
            )
            .expect("valid scoped token");
        assert_eq!(grant.adapter_id, "claude-code");
        assert_eq!(grant.session_id, ses_a);

        // Wrong adapter_id or session_id rejected.
        assert!(
            reg.verify_token(
                issued.expose_token(),
                &good_peer,
                Some("codex"),
                Some(&ses_a),
                None,
            )
            .is_err()
        );
        assert!(
            reg.verify_token(
                issued.expose_token(),
                &good_peer,
                Some("claude-code"),
                Some(&ses_b),
                None,
            )
            .is_err()
        );
        // Un-granted capability rejected.
        assert!(
            reg.verify_token(
                issued.expose_token(),
                &good_peer,
                Some("claude-code"),
                Some(&ses_a),
                Some(PluginCapability::AgentObserve),
            )
            .is_err()
        );
        // Wrong UID rejected.
        let wrong_uid_peer = BridgePeerIdentity {
            os_uid: Some(my_uid.saturating_add(1)),
            os_pid: Some(my_pid),
            trust: IdentityTrust::VerifiedOs,
        };
        assert!(
            reg.verify_token(issued.expose_token(), &wrong_uid_peer, None, None, None)
                .is_err()
        );
        // Expired token rejected.
        assert!(
            reg.verify_token_at(
                issued.expose_token(),
                &good_peer,
                None,
                None,
                None,
                Instant::now() + Duration::from_secs(120),
            )
            .is_err()
        );

        // Revocation invalidates token immediately.
        assert_eq!(reg.revoke_session(Some("claude-code"), &ses_a), 1);
        assert!(
            reg.verify_token(issued.expose_token(), &good_peer, None, None, None)
                .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn host_adapter_bridge_handler_enforces_r3_lifecycle_confirm_vs_deny_and_stale_cleanup() {
        use edda_security_core::policy::{PolicyDecisionKind, PolicyEnforcement, PolicyScopeLevel};
        use edda_security_core::protection::{
            ProtectionOrigin, ProtectionOverride, resolve_protection,
        };
        use edda_security_core::scopes::HostScopeNode;
        use std::sync::Mutex as StdMutex;

        struct TestBackend {
            host: Arc<PluginHost>,
            confirm_mode: StdMutex<bool>,
            cancellations: StdMutex<Vec<String>>,
            audits: StdMutex<Vec<String>>,
        }

        impl BridgeHostBackend for TestBackend {
            fn host_app_config(&self) -> &HostAppConfig {
                self.host.app_config()
            }
            fn coordinator(&self) -> Arc<ExecutionCoordinator> {
                self.host.execution_coordinator()
            }
            fn adapter_registry(&self) -> &AdapterRegistry {
                self.host.adapters()
            }
            fn event_bus(&self) -> &PluginEventBus {
                self.host.event_bus()
            }
            fn host_snapshot(&self) -> HostContextSnapshot {
                let mut snap = HostContextSnapshot::new(
                    self.host.app_config().app_id.clone(),
                    self.host.app_config().host_capabilities.clone(),
                    1,
                );
                snap.scopes.push(HostScopeNode {
                    scope: ScopeRef::workspace("ws-test"),
                    parent: None,
                    label: "ws-test".to_owned(),
                    is_active: true,
                    protection: resolve_protection(
                        ProtectionOverride::Protected,
                        ProtectionOrigin::WorkspaceRule,
                        false,
                    ),
                    metadata: BTreeMap::new(),
                });
                snap
            }
            fn plugin_evaluator(&self) -> Option<&dyn ExecutionPluginEvaluator> {
                Some(self.host.as_ref() as &dyn ExecutionPluginEvaluator)
            }
            fn collect_policies_and_rules(
                &self,
                req: &ExecutionRequest,
            ) -> (Vec<ExecutionPolicy>, Vec<ScopedPolicyRule>) {
                let preview = req.preview.as_deref().unwrap_or("");
                if preview.contains("rm -rf") {
                    return (
                        vec![],
                        vec![ScopedPolicyRule {
                            rule_id: "deny-rm".to_owned(),
                            scope_level: PolicyScopeLevel::Global,
                            scope_id: None,
                            enforcement: PolicyEnforcement::Mandatory,
                            decision: PolicyDecisionKind::Deny,
                            reason: "destructive rm blocked".to_owned(),
                            reason_es: None,
                            code: Some("destructive_cmd".to_owned()),
                        }],
                    );
                }
                if req.any_protected {
                    return (
                        vec![],
                        vec![ScopedPolicyRule {
                            rule_id: "confirm-prot".to_owned(),
                            scope_level: PolicyScopeLevel::Workspace,
                            scope_id: Some("ws-test".to_owned()),
                            enforcement: PolicyEnforcement::Mandatory,
                            decision: PolicyDecisionKind::Confirm,
                            reason: "protected workspace requires confirmation".to_owned(),
                            reason_es: None,
                            code: None,
                        }],
                    );
                }
                (vec![], vec![])
            }
            fn handle_confirm(
                &self,
                _req: &ExecutionRequest,
                _verdict: &ExecutionEvaluationVerdict,
            ) -> BridgeConfirmResolution {
                if *self.confirm_mode.lock().unwrap() {
                    BridgeConfirmResolution::Pending {
                        pending_id: "pending:42".to_owned(),
                        reason: Some("queued for user confirmation".to_owned()),
                    }
                } else {
                    BridgeConfirmResolution::FailClosed { reason: None }
                }
            }
            fn on_cancel_operation(
                &self,
                adapter_id: &str,
                session_id: &ExecutionSessionId,
                pending_id: Option<&str>,
                _reason: Option<&str>,
            ) {
                self.cancellations.lock().unwrap().push(format!(
                    "{adapter_id}:{}:{}",
                    session_id.as_str(),
                    pending_id.unwrap_or("")
                ));
            }
            fn on_bridge_audit(&self, event: BridgeAuditEvent<'_>) {
                let tag = match event {
                    BridgeAuditEvent::AdapterRegistered { adapter_id, .. } => {
                        format!("reg:{adapter_id}")
                    }
                    BridgeAuditEvent::SessionLifecycle { action, .. } => format!("ses:{action:?}"),
                    BridgeAuditEvent::ExecutionEvaluated {
                        decision,
                        outcome_code,
                        ..
                    } => format!("eval:{decision:?}:{}", outcome_code.unwrap_or("")),
                    BridgeAuditEvent::OperationCancelled { .. } => "cancel".to_owned(),
                    BridgeAuditEvent::ObservationRecorded { outcome_code, .. } => {
                        format!("obs:{outcome_code}")
                    }
                    BridgeAuditEvent::AuthRejected { method, .. } => format!("auth_rej:{method}"),
                };
                self.audits.lock().unwrap().push(tag);
            }
        }

        let root = fresh_temp_dir("scoped-handler");
        let cfg = HostAppConfig::isolated_in(
            &root,
            "edda",
            "Edda",
            vec![HostCapability::WORKSPACE.to_owned()],
        );
        cfg.ensure_dirs().unwrap();
        // Plant a stale dead socket file to verify cleanup_stale_sockets removes it safely.
        let stale_sock = cfg.adapter_socket_path(999_999, 1);
        {
            let _dead = std::os::unix::net::UnixListener::bind(&stale_sock).unwrap();
        }
        assert!(stale_sock.exists());

        let host = Arc::new(PluginHost::with_app_config(cfg.clone()));
        let backend = Arc::new(TestBackend {
            host: Arc::clone(&host),
            confirm_mode: StdMutex::new(true),
            cancellations: StdMutex::new(Vec::new()),
            audits: StdMutex::new(Vec::new()),
        });
        let token_registry = Arc::new(ScopedAdapterTokenRegistry::new());

        struct ArcBackend(Arc<TestBackend>);
        impl BridgeHostBackend for ArcBackend {
            fn host_app_config(&self) -> &HostAppConfig {
                self.0.host_app_config()
            }
            fn coordinator(&self) -> Arc<ExecutionCoordinator> {
                self.0.coordinator()
            }
            fn adapter_registry(&self) -> &AdapterRegistry {
                self.0.adapter_registry()
            }
            fn event_bus(&self) -> &PluginEventBus {
                self.0.event_bus()
            }
            fn host_snapshot(&self) -> HostContextSnapshot {
                self.0.host_snapshot()
            }
            fn plugin_evaluator(&self) -> Option<&dyn ExecutionPluginEvaluator> {
                self.0.plugin_evaluator()
            }
            fn collect_policies_and_rules(
                &self,
                req: &ExecutionRequest,
            ) -> (Vec<ExecutionPolicy>, Vec<ScopedPolicyRule>) {
                self.0.collect_policies_and_rules(req)
            }
            fn handle_confirm(
                &self,
                req: &ExecutionRequest,
                verdict: &ExecutionEvaluationVerdict,
            ) -> BridgeConfirmResolution {
                self.0.handle_confirm(req, verdict)
            }
            fn on_cancel_operation(
                &self,
                adapter_id: &str,
                session_id: &ExecutionSessionId,
                pending_id: Option<&str>,
                reason: Option<&str>,
            ) {
                self.0
                    .on_cancel_operation(adapter_id, session_id, pending_id, reason);
            }
            fn on_bridge_audit(&self, event: BridgeAuditEvent<'_>) {
                self.0.on_bridge_audit(event);
            }
        }

        let handler = Arc::new(HostAdapterBridgeHandler::with_scoped_tokens(
            ArcBackend(Arc::clone(&backend)),
            Arc::clone(&token_registry),
        ));
        let bridge =
            AdapterBridge::start_scoped(&cfg, Arc::clone(&token_registry), handler).unwrap();
        assert!(bridge.is_scoped_only());
        assert!(!stale_sock.exists(), "stale dead socket must be cleaned up");

        let ses_id = ExecutionSessionId::new("ses-scoped-1");
        let issued = token_registry
            .issue_token(ScopedTokenSpec::for_session(
                "claude-code",
                ses_id.clone(),
                vec![
                    PluginCapability::AgentRegister,
                    PluginCapability::AgentSession,
                    PluginCapability::AgentToolCall,
                    PluginCapability::AgentObserve,
                ],
            ))
            .unwrap();

        // Register + Start session.
        let reg_res = AdapterBridgeClient::call(
            bridge.endpoint(),
            issued.expose_token(),
            METHOD_AGENT_REGISTER,
            serde_json::to_value(AgentRegisterParams {
                adapter_id: "claude-code".to_owned(),
                agent_name: "Claude Code".to_owned(),
                agent_version: "2.1".to_owned(),
                supported_hooks: vec![ExecutionHookKind::BeforeCommand],
                reported_coverage: ExecutionCoverage::Enforced, // clamped!
                capabilities: vec!["agent.tool_call".to_owned()],
                os_pid: None,
                executable_path: None,
            })
            .unwrap(),
            ADAPTER_BRIDGE_TIMEOUT,
        )
        .unwrap();
        assert_eq!(reg_res["coverage"], "cooperative");

        let _ = AdapterBridgeClient::call(
            bridge.endpoint(),
            issued.expose_token(),
            METHOD_AGENT_SESSION,
            serde_json::to_value(AgentSessionParams {
                session_id: ses_id.clone(),
                adapter_id: "claude-code".to_owned(),
                action: AgentSessionAction::Start,
                primary_scope: ScopeRef::agent("claude-code"),
                scopes: vec![],
                identity: ExecutionIdentity::declared(
                    "adapter:claude-code",
                    ExecutionActorKind::AgentAdapter,
                ),
                coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative),
            })
            .unwrap(),
            ADAPTER_BRIDGE_TIMEOUT,
        )
        .unwrap();

        // Policy-mutating methods are rejected fail-closed.
        let mut_err = AdapterBridgeClient::call(
            bridge.endpoint(),
            issued.expose_token(),
            "policy.set",
            serde_json::json!({}),
            ADAPTER_BRIDGE_TIMEOUT,
        )
        .unwrap_err();
        assert!(matches!(
            mut_err,
            AdapterBridgeError::RemoteError(e) if e.code == ERR_CAPABILITY_DENIED
        ));

        // Confirm tool call preserves Confirm + confirmation_required + pending_id.
        let confirm_res = AdapterBridgeClient::call(
            bridge.endpoint(),
            issued.expose_token(),
            METHOD_AGENT_TOOL_CALL,
            serde_json::to_value(AgentToolCallParams {
                session_id: ses_id.clone(),
                adapter_id: "claude-code".to_owned(),
                tool_name: "Bash".to_owned(),
                arguments_preview: "ls -la".to_owned(),
                payload_hash: sha256_hex(b"ls -la"),
                payload_bytes: 6,
                targets: vec![],
                resources: vec![],
                coverage: ExecutionCoverage::Cooperative,
            })
            .unwrap(),
            ADAPTER_BRIDGE_TIMEOUT,
        )
        .unwrap();
        assert_eq!(confirm_res["decision"], "confirm");
        assert_eq!(confirm_res["allowed"], false);
        assert_eq!(confirm_res["code"], "confirmation_required");
        assert_eq!(confirm_res["pending_id"], "pending:42");

        // Non-blocking confirm status check works immediately without holding a bridge socket open.
        let status_res = AdapterBridgeClient::call(
            bridge.endpoint(),
            issued.expose_token(),
            METHOD_AGENT_CONFIRM_STATUS,
            serde_json::to_value(AgentConfirmStatusParams {
                adapter_id: "claude-code".to_owned(),
                session_id: ses_id.clone(),
                pending_id: "pending:42".to_owned(),
            })
            .unwrap(),
            ADAPTER_BRIDGE_TIMEOUT,
        )
        .unwrap();
        assert_eq!(status_res["status"], "pending");
        assert_eq!(status_res["authorized"], false);

        // Adapter cannot promote OS domains via execution.coverage.
        let spoof_err = AdapterBridgeClient::call(
            bridge.endpoint(),
            issued.expose_token(),
            METHOD_EXECUTION_COVERAGE,
            serde_json::to_value(ExecutionCoverageParams {
                session_id: Some(ses_id.clone()),
                adapter_id: Some("claude-code".to_owned()),
                domain: Some(CoverageDomain::ProcessTree),
                coverage: Some(ExecutionCoverage::Enforced),
                reason: Some("spoof".to_owned()),
            })
            .unwrap(),
            ADAPTER_BRIDGE_TIMEOUT,
        )
        .unwrap_err();
        assert!(matches!(
            spoof_err,
            AdapterBridgeError::RemoteError(e) if e.code == ERR_CAPABILITY_DENIED
        ));
        assert_eq!(
            host.execution_coordinator()
                .coverage_registry()
                .snapshot(&ses_id)
                .get(CoverageDomain::ProcessTree),
            ExecutionCoverage::Unknown
        );

        // Deny tool call preserves Deny + destructive_cmd code.
        let deny_res = AdapterBridgeClient::call(
            bridge.endpoint(),
            issued.expose_token(),
            METHOD_AGENT_TOOL_CALL,
            serde_json::to_value(AgentToolCallParams {
                session_id: ses_id.clone(),
                adapter_id: "claude-code".to_owned(),
                tool_name: "Bash".to_owned(),
                arguments_preview: "rm -rf /".to_owned(),
                payload_hash: sha256_hex(b"rm -rf /"),
                payload_bytes: 8,
                targets: vec![],
                resources: vec![],
                coverage: ExecutionCoverage::Cooperative,
            })
            .unwrap(),
            ADAPTER_BRIDGE_TIMEOUT,
        )
        .unwrap();
        assert_eq!(deny_res["decision"], "deny");
        assert_eq!(deny_res["allowed"], false);
        assert_eq!(deny_res["code"], "destructive_cmd");

        // Cancel + Complete with close_session + revoke_token.
        let cancel_res = AdapterBridgeClient::call(
            bridge.endpoint(),
            issued.expose_token(),
            METHOD_AGENT_CANCEL,
            serde_json::to_value(AgentCancelParams {
                adapter_id: "claude-code".to_owned(),
                session_id: ses_id.clone(),
                pending_id: Some("pending:42".to_owned()),
                request_id: None,
                reason: Some("user pressed Esc".to_owned()),
            })
            .unwrap(),
            ADAPTER_BRIDGE_TIMEOUT,
        )
        .unwrap();
        assert_eq!(cancel_res["cancelled"], true);
        assert_eq!(
            backend.cancellations.lock().unwrap().as_slice(),
            &["claude-code:ses-scoped-1:pending:42".to_owned()]
        );

        let comp_res = AdapterBridgeClient::call(
            bridge.endpoint(),
            issued.expose_token(),
            METHOD_AGENT_COMPLETE,
            serde_json::to_value(AgentCompleteParams {
                adapter_id: "claude-code".to_owned(),
                session_id: ses_id.clone(),
                outcome_code: "completed".to_owned(),
                summary: "turn done".to_owned(),
                duration_ms: 10,
                close_session: true,
                revoke_token: true,
            })
            .unwrap(),
            ADAPTER_BRIDGE_TIMEOUT,
        )
        .unwrap();
        assert_eq!(comp_res["completed"], true);
        assert_eq!(comp_res["session_closed"], true);
        assert_eq!(comp_res["token_revoked"], true);

        // Revoked token must fail on subsequent calls.
        let after_revoke = AdapterBridgeClient::call(
            bridge.endpoint(),
            issued.expose_token(),
            METHOD_AGENT_OBSERVE,
            serde_json::to_value(AgentObserveParams {
                session_id: ses_id,
                adapter_id: "claude-code".to_owned(),
                hook: ExecutionHookKind::AfterAction,
                action: ExecutionAction::AgentAction,
                summary: "late".to_owned(),
                outcome_code: "observed".to_owned(),
                duration_ms: 0,
                coverage: ExecutionCoverage::Observed,
            })
            .unwrap(),
            ADAPTER_BRIDGE_TIMEOUT,
        );
        assert!(matches!(
            after_revoke,
            Err(AdapterBridgeError::RemoteError(e)) if e.code == ERR_CAPABILITY_DENIED
        ));

        bridge.shutdown();
        host.shutdown_all();
        let _ = std::fs::remove_dir_all(&root);
    }
}
