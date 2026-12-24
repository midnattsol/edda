use super::*;
#[cfg(target_os = "linux")]
use edda::sandbox::LaunchTarget;

struct AbstainingPolicyEvaluator;

impl ExecutionPluginEvaluator for AbstainingPolicyEvaluator {
    fn evaluate_execution_hook(&self, _req: &ExecutionRequest) -> Vec<PolicyPluginVerdict> {
        Vec::new()
    }
}

#[test]
fn gate2_strict_brokered_net_fifo_scheme_and_credential_allow_regressions() {
    let tmp = temp_dir("gate2-sb");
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

    let tmp = temp_dir("reg-sb");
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
