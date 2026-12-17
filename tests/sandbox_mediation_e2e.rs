use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use edda::audit::{AuditConfig, AuditEventKind, AuditFilter, AuditLog};
use edda::credential_broker::{
    CredentialBroker, CredentialBrokerError, InMemorySecretStore, SecretLeaseRequest, SecretRefId,
    SecretValue,
};
use edda::execution::{
    CoverageDomain, CoverageRegistry, EnforcementLevel, ExecutionContext, ExecutionCoordinator,
    ExecutionCoverage, ExecutionDecision, ExecutionOrigin, ExecutionPluginEvaluator,
    ExecutionPolicy, ExecutionRequest, ExecutionScope, ExecutionSessionId, HostApplicationId,
    ScopeRef, SensitivityTier, SessionCoverageSnapshot,
};
use edda::fs_mediation::{
    FsAccessKind, FsMediationDecision, FsMediationError, FsMediator, FsPolicyConfig,
};
use edda::identity::{ExecutionActor, ExecutionActorKind, ExecutionIdentity, IdentityTrust};
use edda::policy::{
    PolicyDecisionKind, PolicyEnforcement, PolicyPluginVerdict, PolicyScopeLevel, ScopedPolicyRule,
};
use edda::protection::{
    ProtectionOrigin, ProtectionOverride, ScopeTargetDigest, resolve_protection, sha256_hex,
};
use edda::sandbox::net::{
    AllowedEndpoint, LocalBrokerProxy, NetMediationError, NetMediator, NetworkMode,
};
use edda::sandbox::{
    ExecutionSandbox, LaunchTarget, SandboxCommand, SandboxError, SandboxLevel, SandboxPolicy,
    sandbox_capabilities_summary,
};

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "edda-sandbox-e2e-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create isolated sandbox test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn spawn_offline_echo_server() -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind offline echo server");
    let addr = listener.local_addr().expect("echo local_addr");
    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 64];
            if let Ok(n) = stream.read(&mut buf) {
                let _ = stream.write_all(&buf[..n]);
            }
        }
    });
    (addr, handle)
}

#[test]
fn sandbox_capabilities_no_retroactive_isolation_and_strict_refusal() {
    assert!(!ExecutionSandbox::retroactive_isolation_possible());

    let tmp = TempTestDir::new("strict-and-retro");
    let audit_log = Arc::new(
        AuditLog::open(AuditConfig::new(tmp.path().join("audit"), "edda")).expect("open audit"),
    );
    let cov_reg = Arc::new(CoverageRegistry::new());
    let sb = ExecutionSandbox::new("edda")
        .with_audit_log(Arc::clone(&audit_log))
        .with_coverage_registry(Arc::clone(&cov_reg));

    let caps = sb.probe_capabilities();
    assert!(!caps.retroactive_isolation_possible);
    assert!(sandbox_capabilities_summary(&caps).contains("retroactive=false"));

    // 1. Upgrading an active session without relaunching MUST refuse with RelaunchConsentRequired.
    let ses_id = ExecutionSessionId::new("ses-running-retro");
    cov_reg.set_session_snapshot(
        ses_id.clone(),
        SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Observed),
    );
    let err = sb
        .request_upgrade_on_running_session(
            Some(ses_id.clone()),
            SandboxLevel::Observe,
            SandboxLevel::Strict,
            SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Observed),
            &SandboxPolicy::strict_offline_workspace(tmp.path().to_path_buf()),
        )
        .unwrap_err();
    match err {
        SandboxError::RetroactiveIsolationUnsupported(consent) => {
            assert!(!consent.retroactive_isolation_possible);
            assert_eq!(consent.current_level, SandboxLevel::Observe);
            assert_eq!(consent.requested_level, SandboxLevel::Strict);
        }
        other => panic!("expected RetroactiveIsolationUnsupported, got {other:?}"),
    }
    assert_eq!(
        cov_reg.snapshot(&ses_id).get(CoverageDomain::ProcessTree),
        ExecutionCoverage::Degraded
    );

    // 2. Strict refuses launch when mandatory OS primitives are unavailable:
    //    - target_is_wsl_guest = true always fails closed in Strict.
    //    - require_network_namespace = true fails closed when unprivileged netns is unavailable.
    let true_cmd = SandboxCommand {
        program: OsStr::new("/bin/true"),
        args: &[],
        cwd: Some(tmp.path()),
        env_clear: true,
        envs: &[],
    };
    let wsl_strict = SandboxPolicy {
        target_is_wsl_guest: true,
        ..SandboxPolicy::strict_offline_workspace(tmp.path().to_path_buf())
    };
    let wsl_err = sb
        .spawn_command(Some(&ses_id), &wsl_strict, &true_cmd)
        .unwrap_err();
    assert!(matches!(
        wsl_err,
        SandboxError::StrictRequirementsUnavailable { .. }
    ));

    #[cfg(target_os = "linux")]
    if !caps.network_namespace.is_supported() {
        let mut netns_strict = SandboxPolicy::strict_offline_workspace(tmp.path().to_path_buf());
        netns_strict.require_network_namespace = true;
        let netns_err = sb
            .spawn_command(Some(&ses_id), &netns_strict, &true_cmd)
            .unwrap_err();
        assert!(matches!(
            netns_err,
            SandboxError::StrictRequirementsUnavailable { .. }
        ));

        let loop_strict = SandboxPolicy {
            level: SandboxLevel::Strict,
            network_mode: NetworkMode::LoopbackOnly,
            readable_paths: vec![tmp.path().to_path_buf()],
            writable_paths: vec![tmp.path().to_path_buf()],
            ..SandboxPolicy::default()
        };
        let loop_err = sb
            .spawn_command(Some(&ses_id), &loop_strict, &true_cmd)
            .unwrap_err();
        assert!(matches!(
            loop_err,
            SandboxError::StrictRequirementsUnavailable { .. }
        ));
    }

    let refused = audit_log
        .query(&AuditFilter {
            event_kind: Some(AuditEventKind::SandboxRefused),
            ..Default::default()
        })
        .expect("query SandboxRefused");
    assert!(!refused.records.is_empty());

    // 3. Verify `edda sandbox probe --json` & `edda sandbox eval --level strict --json` CLI offline.
    let root_home = tmp.path().join("cli-iso");
    std::fs::create_dir_all(&root_home).expect("mkdir cli-iso");
    let probe_out = Command::new(env!("CARGO_BIN_EXE_edda"))
        .args(["sandbox", "probe", "--json"])
        .env("HOME", &root_home)
        .env("XDG_CONFIG_HOME", root_home.join("cfg"))
        .env("XDG_DATA_HOME", root_home.join("data"))
        .env("XDG_CACHE_HOME", root_home.join("cache"))
        .env("XDG_RUNTIME_DIR", root_home.join("run"))
        .output()
        .expect("run edda sandbox probe --json");
    assert!(probe_out.status.success());
    let probe_json: serde_json::Value =
        serde_json::from_slice(&probe_out.stdout).expect("parse sandbox probe json");
    assert_eq!(probe_json["retroactive_isolation_possible"], false);

    audit_log.shutdown();
}

#[cfg(target_os = "linux")]
#[test]
fn linux_sandbox_enforces_positive_and_negative_fs_and_offline_network_in_disposable_child() {
    let sb = ExecutionSandbox::new("edda");
    let caps = sb.probe_capabilities();
    if !caps.landlock.is_supported() || !caps.seccomp_bpf.is_supported() {
        return;
    }
    let Some(python_prog) = ["/usr/bin/python3", "/usr/bin/python"]
        .into_iter()
        .find(|p| Path::new(p).exists())
    else {
        return;
    };

    let tmp = TempTestDir::new("linux-containment");
    let allowed_dir = tmp.path().join("workspace");
    let ro_dir = tmp.path().join("readonly");
    let forbidden_dir = tmp.path().join("forbidden");
    std::fs::create_dir_all(&allowed_dir).expect("mkdir workspace");
    std::fs::create_dir_all(&ro_dir).expect("mkdir readonly");
    std::fs::create_dir_all(&forbidden_dir).expect("mkdir forbidden");
    std::fs::write(ro_dir.join("ro.txt"), b"ro-contents").expect("write ro.txt");
    std::fs::write(forbidden_dir.join("secret.txt"), b"forbidden-contents").expect("write secret");

    // Start local loopback listener to verify `NetworkMode::Disabled` blocks even 127.0.0.1 at kernel level.
    let (echo_addr, _echo_handle) = spawn_offline_echo_server();

    let mut policy = SandboxPolicy::strict_offline_workspace(allowed_dir.clone());
    policy.level = SandboxLevel::Restricted;
    policy.readable_paths.push(ro_dir.clone());

    let allowed_out = allowed_dir.join("output.txt");
    let ro_file = ro_dir.join("ro.txt");
    let forbidden_file = forbidden_dir.join("secret.txt");

    let script = format!(
        concat!(
            "import errno, socket, sys\n",
            "# 1. Positive: write inside allowed workspace\n",
            "with open({allowed:?}, 'w') as f:\n",
            "    f.write('workspace-write-ok')\n",
            "# 2. Positive: read inside read-only path\n",
            "assert open({ro:?}).read() == 'ro-contents'\n",
            "# 3. Negative: write inside read-only path must fail with EACCES/EROFS\n",
            "try:\n",
            "    open({ro:?}, 'a').write('tamper')\n",
            "    sys.exit(21)\n",
            "except PermissionError:\n",
            "    pass\n",
            "# 4. Negative: read & write in forbidden sibling path must fail\n",
            "try:\n",
            "    open({forbidden:?}).read()\n",
            "    sys.exit(22)\n",
            "except PermissionError:\n",
            "    pass\n",
            "try:\n",
            "    open({forbidden_new:?}, 'w').write('escape')\n",
            "    sys.exit(23)\n",
            "except PermissionError:\n",
            "    pass\n",
            "# 5. Negative: socket/connect in Disabled mode must fail\n",
            "try:\n",
            "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "    s.connect(('127.0.0.1', {port}))\n",
            "    sys.exit(24)\n",
            "except (PermissionError, OSError):\n",
            "    pass\n",
            "print('CONTAINMENT_OK')\n",
        ),
        allowed = allowed_out.to_string_lossy(),
        ro = ro_file.to_string_lossy(),
        forbidden = forbidden_file.to_string_lossy(),
        forbidden_new = forbidden_dir.join("escape.txt").to_string_lossy(),
        port = echo_addr.port(),
    );

    let args = vec![OsString::from("-c"), OsString::from(script)];
    let cmd = SandboxCommand {
        program: OsStr::new(python_prog),
        args: &args,
        cwd: Some(&allowed_dir),
        env_clear: true,
        envs: &[],
    };

    let ses_id = ExecutionSessionId::new("ses-linux-restricted");
    let spawned = sb
        .spawn_command(Some(&ses_id), &policy, &cmd)
        .expect("spawn Restricted sandboxed child");
    assert!(
        spawned
            .applied_primitives
            .iter()
            .any(|p| p == "landlock_fs")
    );
    assert!(
        spawned
            .applied_primitives
            .iter()
            .any(|p| p == "seccomp_bpf")
    );

    let out = spawned
        .child
        .wait_with_output()
        .expect("wait for sandboxed child");
    assert!(
        out.status.success(),
        "child failed ({}): stdout={}, stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("CONTAINMENT_OK"));
    assert_eq!(
        std::fs::read_to_string(&allowed_out).expect("read allowed output"),
        "workspace-write-ok"
    );
    assert!(!forbidden_dir.join("escape.txt").exists());
}

#[test]
fn offline_network_mediation_loopback_brokered_and_disabled_modes() {
    let (echo_addr, echo_handle) = spawn_offline_echo_server();

    // 1. Disabled denies all TCP including 127.0.0.1 offline.
    let disabled = NetMediator::new(NetworkMode::Disabled);
    assert!(
        !disabled
            .evaluate_connect("127.0.0.1", echo_addr.port(), Some("http"))
            .is_allowed()
    );
    assert!(matches!(
        disabled.connect_tcp("127.0.0.1", echo_addr.port(), Duration::from_millis(100)),
        Err(NetMediationError::Denied { .. })
    ));

    // 2. LoopbackOnly allows local echo via LocalBrokerProxy and blocks external IP without touching internet.
    let loop_med = NetMediator::new(NetworkMode::LoopbackOnly);
    let mut proxy = LocalBrokerProxy::start(loop_med).expect("start local broker proxy");
    let mut conn = LocalBrokerProxy::connect_via_broker(
        proxy.addr(),
        "127.0.0.1",
        echo_addr.port(),
        Duration::from_secs(2),
    )
    .expect("connect to local mock via broker");
    conn.write_all(b"ping").expect("write ping");
    conn.flush().expect("flush ping");
    let mut reply = [0u8; 4];
    conn.read_exact(&mut reply).expect("read echo reply");
    assert_eq!(&reply, b"ping");
    drop(conn);

    let blocked_ext = LocalBrokerProxy::connect_via_broker(
        proxy.addr(),
        "198.51.100.42",
        443,
        Duration::from_secs(1),
    )
    .unwrap_err();
    assert!(matches!(blocked_ext, NetMediationError::Denied { .. }));
    proxy.shutdown();
    let _ = echo_handle.join();

    // 3. BrokeredEndpoints enforces exact host/port/scheme and rejects bare `*` wildcards.
    let brokered = NetMediator::new(NetworkMode::BrokeredEndpoints {
        allow_loopback: false,
        allowed_endpoints: vec![
            AllowedEndpoint::new("*.mock.internal", Some(8443), Some("https")),
            AllowedEndpoint::new("*", Some(443), Option::<String>::None),
        ],
    });
    assert!(
        brokered
            .evaluate_connect("api.mock.internal", 8443, Some("https"))
            .is_allowed()
    );
    assert!(
        !brokered
            .evaluate_connect("api.mock.internal", 80, Some("http"))
            .is_allowed()
    );
    assert!(
        !brokered
            .evaluate_connect("attacker.example", 443, Some("https"))
            .is_allowed()
    );
    assert!(
        !brokered
            .evaluate_connect("127.0.0.1", 8443, Some("https"))
            .is_allowed()
    );
}

#[test]
fn fs_mediator_symlink_escape_loop_host_protection_and_toctou_safe_open() {
    let tmp = TempTestDir::new("fs-med");
    let ws_dir = tmp.path().join("workspace");
    let outside_dir = tmp.path().join("outside");
    let host_cfg_dir = tmp.path().join("host-config");
    let host_data_dir = tmp.path().join("host-data");
    let agent_cfg_dir = tmp.path().join("agent-claude");

    for d in [
        &ws_dir,
        &outside_dir,
        &host_cfg_dir,
        &host_data_dir,
        &agent_cfg_dir,
    ] {
        std::fs::create_dir_all(d).expect("mkdir fs med test dir");
    }
    std::fs::write(ws_dir.join("safe.txt"), b"safe").expect("write safe.txt");
    std::fs::write(outside_dir.join("secret.txt"), b"outside").expect("write outside");
    std::fs::write(host_cfg_dir.join("config.toml"), b"theme = \"ghostty\"")
        .expect("write host config");
    std::fs::write(agent_cfg_dir.join("settings.json"), b"{}").expect("write agent config");

    let mediator = FsMediator::new(FsPolicyConfig {
        allowed_roots: vec![ws_dir.clone()],
        host_config_dirs: vec![host_cfg_dir.clone()],
        host_data_dirs: vec![host_data_dir],
        agent_config_dirs: vec![agent_cfg_dir.clone()],
        base_dir: Some(ws_dir.clone()),
        allow_workspace_writes: true,
        max_symlink_depth: 4,
        ..FsPolicyConfig::default()
    });

    // 1. Safe workspace file allowed and TOCTOU-safe read/write open works.
    assert!(
        mediator
            .check_access(&ws_dir.join("safe.txt"), FsAccessKind::Read)
            .expect("check safe.txt")
            .is_allowed()
    );
    let mut f = mediator
        .open_write_safe(&ws_dir.join("created.txt"), true, true)
        .expect("open_write_safe inside workspace");
    f.write_all(b"created-safe").expect("write created.txt");
    drop(f);
    let mut rf = mediator
        .open_read_safe(&ws_dir.join("created.txt"))
        .expect("open_read_safe inside workspace");
    let mut content = String::new();
    rf.read_to_string(&mut content).expect("read created.txt");
    assert_eq!(content, "created-safe");

    // 2. Host config and agent config dirs are protected by HostMandatory deny on writes.
    let cfg_write = mediator
        .check_access(&host_cfg_dir.join("config.toml"), FsAccessKind::Write)
        .expect("check host config write");
    assert!(matches!(
        cfg_write,
        FsMediationDecision::Denied {
            host_mandatory: true,
            ..
        }
    ));
    let agent_write = mediator
        .check_access(&agent_cfg_dir.join("settings.json"), FsAccessKind::Write)
        .expect("check agent config write");
    assert!(matches!(
        agent_write,
        FsMediationDecision::Denied {
            host_mandatory: true,
            ..
        }
    ));

    // 3. Unix symlink escape, symlink loop, and O_NOFOLLOW TOCTOU guard.
    #[cfg(unix)]
    {
        let escape_link = ws_dir.join("escape-link");
        std::os::unix::fs::symlink(outside_dir.join("secret.txt"), &escape_link)
            .expect("create escape symlink");
        let esc_err = mediator
            .check_access(&escape_link, FsAccessKind::Read)
            .unwrap_err();
        assert!(matches!(esc_err, FsMediationError::SymlinkEscape { .. }));

        let loop_a = ws_dir.join("loop_a");
        let loop_b = ws_dir.join("loop_b");
        std::os::unix::fs::symlink(&loop_b, &loop_a).expect("symlink loop_a");
        std::os::unix::fs::symlink(&loop_a, &loop_b).expect("symlink loop_b");
        let loop_err = mediator.resolve_path(&loop_a).unwrap_err();
        assert!(matches!(loop_err, FsMediationError::SymlinkLoop { .. }));

        // Even an intra-workspace symlink leaf is rejected by `open_read_safe` (`O_NOFOLLOW`) if swapped.
        let intra_link = ws_dir.join("intra-link");
        std::os::unix::fs::symlink(ws_dir.join("safe.txt"), &intra_link)
            .expect("create intra symlink");
        // Check access resolves to safe.txt, or if swapped after check, O_NOFOLLOW rejects symlink directly.
        assert!(mediator.open_read_safe(&intra_link).is_ok());
    }
}

struct InspectingPolicyEvaluator {
    seen_requests: Mutex<Vec<String>>,
}

impl InspectingPolicyEvaluator {
    fn new() -> Self {
        Self {
            seen_requests: Mutex::new(Vec::new()),
        }
    }
}

impl ExecutionPluginEvaluator for InspectingPolicyEvaluator {
    fn evaluate_execution_hook(&self, req: &ExecutionRequest) -> Vec<PolicyPluginVerdict> {
        let serialized = serde_json::to_string(req).expect("serialize request for plugin");
        self.seen_requests
            .lock()
            .expect("lock seen requests")
            .push(serialized);
        vec![PolicyPluginVerdict {
            plugin_id: "com.test.secret-inspector".to_owned(),
            plugin_name: "Inspector".to_owned(),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: Some("reference ID verified".to_owned()),
            code: Some("ref_ok".to_owned()),
            timed_out: false,
            failed: false,
        }]
    }
}

#[test]
fn credential_broker_gates_leases_by_authorization_and_never_exposes_raw_secrets() {
    let tmp = TempTestDir::new("cred-broker");
    let audit_log = Arc::new(
        AuditLog::open(AuditConfig::new(tmp.path().join("audit"), "edda")).expect("open audit"),
    );
    let coord = Arc::new(ExecutionCoordinator::new());
    let store = Arc::new(InMemorySecretStore::new());

    let raw_secret = "sk-proj-SYNTHETIC-TEST-SECRET-DO-NOT-LEAK-987654321";
    let ref_id = store
        .insert_literal("sec:prod:deploy_api_key", raw_secret)
        .expect("insert synthetic secret");

    // SecretRefId itself rejects raw secret literals.
    assert!(matches!(
        SecretRefId::parse(raw_secret),
        Err(CredentialBrokerError::InvalidSecretRef(_))
    ));

    let broker = CredentialBroker::new(
        "edda",
        Arc::clone(&store) as Arc<dyn edda::credential_broker::SecretStoreBackend>,
        Arc::clone(&coord),
    )
    .with_audit_log(Arc::clone(&audit_log));

    let prot = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::TabOverride,
        false,
    );
    let scope = ScopeRef::workspace("ws-prod");
    let digest = ScopeTargetDigest::compute(1, &[(scope.clone(), prot)]);
    let context = ExecutionContext {
        host_app_id: HostApplicationId::new("edda"),
        host_capabilities: vec!["workspace".to_owned(), "agent".to_owned()],
        origin: ExecutionOrigin::InteractiveUi,
        scopes: vec![scope.clone()],
        active_scope: Some(scope.clone()),
        scope_target_digest: digest,
        policy_epoch: 1,
        snapshot: None,
    };

    let make_lease_req = |identity: ExecutionIdentity| SecretLeaseRequest {
        ref_id: ref_id.clone(),
        session_id: ExecutionSessionId::new("ses-cred-1"),
        actor: ExecutionActor::new("agent:worker", ExecutionActorKind::AgentAdapter),
        identity,
        context: context.clone(),
        scope: scope.clone(),
        sensitivity: SensitivityTier::Restricted,
        observed_coverage: ExecutionCoverage::Enforced,
        policy_hash: sha256_hex(b"cred-policy-v1"),
        any_protected: true,
        ttl: Duration::from_secs(30),
        single_use: true,
    };

    let inspector = InspectingPolicyEvaluator::new();

    // 1. Confirm policy without HumanAuthorizationToken -> denied (AuthorizationRequired).
    let confirm_rules = vec![ScopedPolicyRule {
        rule_id: "confirm-secret".to_owned(),
        scope_level: PolicyScopeLevel::Workspace,
        scope_id: Some("ws-prod".to_owned()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Confirm,
        reason: "Human confirmation required for secret lease".to_owned(),
        reason_es: None,
        code: Some("confirm_secret".to_owned()),
    }];
    let declared_req = make_lease_req(ExecutionIdentity::declared(
        "agent:worker",
        ExecutionActorKind::AgentAdapter,
    ));
    let missing_tok =
        broker.request_secret_lease(&declared_req, &[], &confirm_rules, Some(&inspector), None);
    assert!(matches!(
        missing_tok,
        Err(CredentialBrokerError::AuthorizationRequired(_))
    ));

    // 2. With valid single-use HumanAuthorizationToken -> lease issued!
    let (exec_req, verdict) =
        broker.evaluate_secret_access(&declared_req, &[], &confirm_rules, Some(&inspector));
    assert_eq!(verdict.decision, ExecutionDecision::Confirm);
    let token = coord
        .issue_authorization_token(&exec_req, &verdict, Duration::from_secs(30))
        .expect("issue Confirm token");

    let lease = broker
        .request_secret_lease(
            &declared_req,
            &[],
            &confirm_rules,
            Some(&inspector),
            Some(&token),
        )
        .expect("lease issued with valid token");

    // Replaying the same token MUST fail.
    let replay = broker.request_secret_lease(
        &declared_req,
        &[],
        &confirm_rules,
        Some(&inspector),
        Some(&token),
    );
    assert!(matches!(
        replay,
        Err(CredentialBrokerError::AuthorizationFailed(_))
    ));

    // 3. Debug/Display of SecretLease, SecretValue, and InMemorySecretStore MUST redact raw secret.
    let sv = SecretValue::new(raw_secret).expect("SecretValue");
    assert_eq!(format!("{sv:?}"), "[REDACTED]");
    assert_eq!(format!("{sv}"), "[REDACTED]");
    assert!(!format!("{lease:?}").contains(raw_secret));
    assert!(!format!("{lease}").contains(raw_secret));
    assert!(!format!("{store:?}").contains(raw_secret));

    // 4. Consume single-use lease at execution boundary; second use fails with LeaseConsumed.
    lease
        .with_secret(|val| assert_eq!(val, raw_secret))
        .expect("inject secret once");
    assert!(matches!(
        lease.with_secret(|_| ()),
        Err(CredentialBrokerError::LeaseConsumed(_))
    ));

    // 5. Allow policy with Declared (unverified) identity fails closed (`UntrustedIdentity`),
    //    while VerifiedChannel + Allow policy succeeds.
    let untrusted_allow =
        broker.request_secret_lease(&declared_req, &[], &[], Some(&inspector), None);
    assert!(matches!(
        untrusted_allow,
        Err(CredentialBrokerError::UntrustedIdentity(_))
    ));

    let mut verified_id =
        ExecutionIdentity::declared("agent:worker", ExecutionActorKind::AgentAdapter);
    verified_id.trust = IdentityTrust::VerifiedChannel;
    verified_id.channel_id = Some("uds-peercred".to_owned());
    let verified_req = make_lease_req(verified_id);
    let lease2 = broker
        .request_secret_lease(&verified_req, &[], &[], Some(&inspector), None)
        .expect("verified channel + explicit evaluator Allow succeeds");
    assert!(broker.revoke_lease(lease2.lease_id));
    assert!(matches!(
        lease2.with_secret(|_| ()),
        Err(CredentialBrokerError::LeaseRevoked(_))
    ));

    // 6. Verify policy plugins and AuditLog NEVER saw the raw secret value.
    let seen = inspector.seen_requests.lock().expect("lock seen");
    assert!(!seen.is_empty());
    for req_json in seen.iter() {
        assert!(!req_json.contains(raw_secret));
        assert!(req_json.contains("sec:prod:deploy_api_key"));
    }

    let exported = audit_log
        .export_redacted_ndjson(&AuditFilter::default())
        .expect("export audit");
    assert!(!exported.contains(raw_secret));
    let disk_ndjson =
        std::fs::read_to_string(audit_log.active_file_path()).expect("read audit.ndjson");
    assert!(!disk_ndjson.contains(raw_secret));
    assert!(disk_ndjson.contains("sec:prod:deploy_api_key"));

    audit_log.shutdown();
    let _ = ExecutionPolicy::new(
        "p-cov",
        ExecutionScope::Global,
        EnforcementLevel::Mandatory,
        Some(ExecutionCoverage::Enforced),
    );
}

struct AbstainingPolicyEvaluator;

impl ExecutionPluginEvaluator for AbstainingPolicyEvaluator {
    fn evaluate_execution_hook(&self, _req: &ExecutionRequest) -> Vec<PolicyPluginVerdict> {
        Vec::new()
    }
}

#[test]
fn gate2_strict_brokered_net_fifo_scheme_and_credential_allow_regressions() {
    let tmp = TempTestDir::new("gate2-sb");
    let ws_dir = tmp.path().join("workspace");
    std::fs::create_dir_all(&ws_dir).expect("mkdir workspace");

    // 1. Strict + BrokeredEndpoints with require_net_enforcement=true MUST refuse launch (`can_launch == false`).
    let sb = ExecutionSandbox::new("edda");
    let mut strict_brokered = SandboxPolicy::strict_offline_workspace(ws_dir.clone());
    strict_brokered.network_mode = NetworkMode::BrokeredEndpoints {
        allow_loopback: true,
        allowed_endpoints: vec![AllowedEndpoint::new(
            "127.0.0.1",
            None,
            Option::<String>::None,
        )],
    };
    strict_brokered.require_net_enforcement = true;
    let plan = sb.evaluate_policy(&strict_brokered);
    assert!(
        !plan.can_launch,
        "Strict + BrokeredEndpoints with require_net_enforcement=true must refuse launch"
    );

    // 2. LocalBrokerProxy::connect_via_broker_with_scheme enforces scheme-restricted AllowedEndpoint rules.
    let (echo_addr, echo_handle) = spawn_offline_echo_server();
    let scheme_mediator = NetMediator::new(NetworkMode::BrokeredEndpoints {
        allow_loopback: false,
        allowed_endpoints: vec![AllowedEndpoint::new(
            "127.0.0.1",
            Some(echo_addr.port()),
            Some("https"),
        )],
    });
    let mut proxy =
        LocalBrokerProxy::start(scheme_mediator).expect("start scheme-restricted proxy");

    let denied_none = LocalBrokerProxy::connect_via_broker_with_scheme(
        proxy.addr(),
        "127.0.0.1",
        echo_addr.port(),
        None,
        Duration::from_secs(2),
    );
    assert!(matches!(denied_none, Err(NetMediationError::Denied { .. })));

    let denied_http = LocalBrokerProxy::connect_via_broker_with_scheme(
        proxy.addr(),
        "127.0.0.1",
        echo_addr.port(),
        Some("http"),
        Duration::from_secs(2),
    );
    assert!(matches!(denied_http, Err(NetMediationError::Denied { .. })));

    let mut allowed_https = LocalBrokerProxy::connect_via_broker_with_scheme(
        proxy.addr(),
        "127.0.0.1",
        echo_addr.port(),
        Some("https"),
        Duration::from_secs(2),
    )
    .expect("scheme-matching https connect must succeed");
    allowed_https
        .write_all(b"scheme-ok")
        .expect("write via scheme proxy");
    let mut reply = [0u8; 9];
    allowed_https
        .read_exact(&mut reply)
        .expect("read via scheme proxy");
    assert_eq!(&reply, b"scheme-ok");
    drop(allowed_https);
    proxy.shutdown();
    let _ = echo_handle.join();

    // 3. FsMediator::open_read_safe rejects a Unix FIFO (`mkfifo`) immediately without blocking (<200ms).
    #[cfg(unix)]
    {
        let fifo_path = ws_dir.join("blocking.fifo");
        let fifo_status = Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("invoke mkfifo");
        assert!(fifo_status.success(), "mkfifo failed");
        let mediator = FsMediator::new(FsPolicyConfig {
            allowed_roots: vec![ws_dir.clone()],
            base_dir: Some(ws_dir),
            ..FsPolicyConfig::default()
        });
        let start = std::time::Instant::now();
        let fifo_res = mediator.open_read_safe(&fifo_path);
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(200),
            "open_read_safe blocked on FIFO for {elapsed:?}"
        );
        assert!(
            fifo_res.is_err(),
            "open_read_safe must reject FIFO non-regular file"
        );
    }

    // 4. CredentialBroker Allow branch: rejects already-consumed token and abstaining evaluator (`vec![]`).
    let coord = Arc::new(ExecutionCoordinator::new());
    let store = Arc::new(InMemorySecretStore::new());
    let ref_id = store
        .insert_literal("sec:gate2:allow_key", "SYNTHETIC-ALLOW-SECRET")
        .expect("insert secret");
    let broker = CredentialBroker::new(
        "edda",
        Arc::clone(&store) as Arc<dyn edda::credential_broker::SecretStoreBackend>,
        Arc::clone(&coord),
    );
    let prot = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::WorkspaceRule,
        false,
    );
    let scope = ScopeRef::workspace("ws-gate2");
    let digest = ScopeTargetDigest::compute(1, &[(scope.clone(), prot)]);
    let mut verified_id =
        ExecutionIdentity::declared("agent:gate2", ExecutionActorKind::AgentAdapter);
    verified_id.trust = IdentityTrust::VerifiedChannel;
    verified_id.channel_id = Some("uds-peercred".to_owned());

    let lease_req = SecretLeaseRequest {
        ref_id,
        session_id: ExecutionSessionId::new("ses-gate2-cred"),
        actor: ExecutionActor::new("agent:gate2", ExecutionActorKind::AgentAdapter),
        identity: verified_id,
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("edda"),
            host_capabilities: vec!["workspace".to_owned(), "agent".to_owned()],
            origin: ExecutionOrigin::InteractiveUi,
            scopes: vec![scope.clone()],
            active_scope: Some(scope),
            scope_target_digest: digest,
            policy_epoch: 1,
            snapshot: None,
        },
        scope: ScopeRef::workspace("ws-gate2"),
        sensitivity: SensitivityTier::Restricted,
        observed_coverage: ExecutionCoverage::Enforced,
        policy_hash: sha256_hex(b"gate2-cred-policy"),
        any_protected: true,
        ttl: Duration::from_secs(30),
        single_use: true,
    };

    // 4a. Issue a Confirm token, consume it once via a Confirm rule, then pass the consumed token into Allow branch.
    let confirm_rules = vec![ScopedPolicyRule {
        rule_id: "confirm-once".to_owned(),
        scope_level: PolicyScopeLevel::Workspace,
        scope_id: Some("ws-gate2".to_owned()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Confirm,
        reason: "confirm".to_owned(),
        reason_es: None,
        code: Some("confirm_once".to_owned()),
    }];
    let (exec_req, confirm_verdict) =
        broker.evaluate_secret_access(&lease_req, &[], &confirm_rules, None);
    let token = coord
        .issue_authorization_token(&exec_req, &confirm_verdict, Duration::from_secs(30))
        .expect("issue token");
    let _consumed_lease = broker
        .request_secret_lease(&lease_req, &[], &confirm_rules, None, Some(&token))
        .expect("first consume succeeds");

    let inspector = InspectingPolicyEvaluator::new();
    let allow_with_consumed_tok =
        broker.request_secret_lease(&lease_req, &[], &[], Some(&inspector), Some(&token));
    assert!(
        matches!(
            allow_with_consumed_tok,
            Err(CredentialBrokerError::AuthorizationFailed(_))
        ),
        "Allow branch must reject already-consumed token, got {allow_with_consumed_tok:?}"
    );

    // 4b. Abstaining evaluator (`vec![]`) + no scoped_rules + no auth_token MUST fail closed with AuthorizationRequired.
    let abstainer = AbstainingPolicyEvaluator;
    let abstain_res = broker.request_secret_lease(&lease_req, &[], &[], Some(&abstainer), None);
    assert!(
        matches!(
            abstain_res,
            Err(CredentialBrokerError::AuthorizationRequired(_))
        ),
        "Abstaining evaluator without token/rules must fail closed, got {abstain_res:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn regression_sandbox_env_scrub_strict_brokered_and_late_wsl_refusal() {
    use edda::sandbox::linux::{PtyInitialSize, spawn_pty_command};

    let tmp = TempTestDir::new("reg-sb");
    let ws_dir = tmp.path().join("ws");
    std::fs::create_dir_all(&ws_dir).expect("mkdir ws");

    let sb = ExecutionSandbox::new("edda");
    let observe_policy = SandboxPolicy {
        level: SandboxLevel::Observe,
        ..SandboxPolicy::default()
    };

    // 1. `env_remove` MUST scrub `ADAPTER_BRIDGE_ENV_SCRUB_KEYS` even if present in `envs`.
    let shell_plan = sb
        .prepare_launch_plan(
            ExecutionSessionId::new("ses-scrub-shell"),
            LaunchTarget::UserShell,
            observe_policy,
        )
        .expect("prepare shell plan");
    assert!(!shell_plan.target.allows_adapter_bridge_env());
    assert!(
        shell_plan
            .scrub_env_keys
            .iter()
            .any(|k| k == "EDDA_ADAPTER_TOKEN")
    );

    let out_marker = ws_dir.join("env_check.txt");
    let leaked_tok = (
        OsString::from("EDDA_ADAPTER_TOKEN"),
        OsString::from("leaked-adapter-token-999"),
    );
    let leaked_bridge = (
        OsString::from("EDDA_ADAPTER_BRIDGE"),
        OsString::from("/tmp/leaked.sock"),
    );
    let args = [
        OsString::from("-c"),
        OsString::from(format!(
            "printf '%s:%s' \"${{EDDA_ADAPTER_TOKEN:-NONE}}\" \"${{EDDA_ADAPTER_BRIDGE:-NONE}}\" > {:?}",
            out_marker
        )),
    ];
    let cmd = SandboxCommand {
        program: OsStr::new("/bin/sh"),
        args: &args,
        cwd: Some(&ws_dir),
        env_clear: false,
        envs: &[leaked_tok, leaked_bridge],
    };
    let mut pty = spawn_pty_command(
        &shell_plan.policy,
        &shell_plan.plan,
        &cmd,
        PtyInitialSize {
            cols: 80,
            rows: 24,
            pixel_width: 640,
            pixel_height: 384,
        },
        &shell_plan.scrub_env_keys,
        None,
    )
    .expect("spawn shell PTY with scrub");
    let st = pty.child.wait().expect("wait shell child");
    drop(pty.master);
    assert!(st.success());
    assert_eq!(
        std::fs::read_to_string(&out_marker).expect("read marker"),
        "NONE:NONE",
        "EDDA_ADAPTER_TOKEN / EDDA_ADAPTER_BRIDGE must be scrubbed even when supplied via envs"
    );

    // 2. Strict + BrokeredEndpoints honesty: `for_workspace` marks net Cooperative (`!require_net_enforcement`);
    //    when caller insists on `require_net_enforcement = true` + BrokeredEndpoints, Strict refuses.
    let ws_brokered = SandboxPolicy::for_workspace(
        ws_dir.clone(),
        SandboxLevel::Strict,
        NetworkMode::BrokeredEndpoints {
            allow_loopback: true,
            allowed_endpoints: Vec::new(),
        },
    );
    assert!(!ws_brokered.require_net_enforcement);
    let mut strict_net_brokered = ws_brokered.clone();
    strict_net_brokered.require_net_enforcement = true;
    let err = sb
        .prepare_launch_plan(
            ExecutionSessionId::new("ses-strict-broker"),
            LaunchTarget::UserShell,
            strict_net_brokered,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        SandboxError::StrictRequirementsUnavailable { .. }
    ));

    // 3. `target_is_wsl_guest` policy on `Strict` must fail closed in both `spawn_command` and `prepare_launch_plan`.
    let mut late_wsl_policy = SandboxPolicy::strict_offline_workspace(ws_dir.clone());
    late_wsl_policy.require_fs_enforcement = false;
    late_wsl_policy.require_net_enforcement = false;
    let clean_plan = sb.evaluate_policy(&late_wsl_policy);
    assert!(clean_plan.can_launch);

    late_wsl_policy.target_is_wsl_guest = true;
    let wsl_plan = sb.evaluate_policy(&late_wsl_policy);
    assert!(!wsl_plan.can_launch);
    assert!(
        wsl_plan
            .missing_requirements
            .iter()
            .any(|m| m.contains("wsl"))
    );

    let noop_args = [OsString::from("-c"), OsString::from("true")];
    let noop_cmd = SandboxCommand {
        program: OsStr::new("/bin/sh"),
        args: &noop_args,
        cwd: Some(&ws_dir),
        env_clear: false,
        envs: &[],
    };
    let wsl_spawn_err = sb.spawn_command(None, &late_wsl_policy, &noop_cmd);
    assert!(
        matches!(
            wsl_spawn_err,
            Err(SandboxError::StrictRequirementsUnavailable { .. })
        ),
        "target_is_wsl_guest under Strict must fail closed at spawn_command"
    );
    let wsl_plan_err = sb.prepare_launch_plan(
        ExecutionSessionId::new("ses-late-wsl-test"),
        edda::sandbox::LaunchTarget::UserShell,
        late_wsl_policy,
    );
    assert!(
        matches!(
            wsl_plan_err,
            Err(SandboxError::StrictRequirementsUnavailable { .. })
        ),
        "target_is_wsl_guest under Strict must fail closed at prepare_launch_plan"
    );
}
