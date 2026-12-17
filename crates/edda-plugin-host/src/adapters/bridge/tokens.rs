use super::*;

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
pub(super) struct ScopedTokenRecord {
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

pub(super) fn is_pid_in_expected_tree(
    peer_pid: u32,
    roots: &[u32],
    allow_descendants: bool,
) -> bool {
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
pub(super) fn linux_parent_pid(pid: u32) -> Option<u32> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = raw.rfind(')')?;
    let rest = raw.get(rparen + 2..)?;
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse::<u32>().ok()
}
