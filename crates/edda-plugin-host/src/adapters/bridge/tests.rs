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
mod lifecycle;
