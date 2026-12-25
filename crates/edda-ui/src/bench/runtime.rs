use super::*;

/// Live resources shared by the adapter, sandbox and credential benchmarks.
/// The adapter and host must be dropped before their temporary directory.
pub(super) struct RuntimeBench {
    bridge_server: AdapterBridge,
    _bridge_host: Arc<PluginHost>,
    bridge_token: String,
    bridge_call_params: serde_json::Value,
    sandbox: ExecutionSandbox,
    sandbox_session: ExecutionSessionId,
    sandbox_policy: SandboxPolicy,
    cred_broker: CredentialBroker,
    cred_req: SecretLeaseRequest,
    cred_allow_rules: Vec<ScopedPolicyRule>,
    self_pid: u32,
    #[cfg(target_os = "linux")]
    _runtime_fd: Option<std::fs::File>,
    _bridge_dir: tempfile::TempDir,
}

pub(super) struct Sample {
    pub(super) bridge_us: f64,
    pub(super) sandbox_us: f64,
    pub(super) cred_us: f64,
    pub(super) sup_us: f64,
}

impl RuntimeBench {
    pub(super) fn new() -> Result<Self, String> {
        // Scenario 13a setup: authenticated AdapterBridge UDS server + scoped session token.
        let bridge_dir = tempfile::tempdir().map_err(|err| format!("edda bench failed: {err}"))?;
        let mut bridge_host_cfg =
            HostAppConfig::isolated_in(bridge_dir.path(), "edda", "Edda", vec!["terminal".into()]);
        // Avoid adding an app/runtime prefix to the socket path.
        bridge_host_cfg.runtime_dir = bridge_dir.path().to_owned();
        #[cfg(target_os = "linux")]
        let runtime_fd = short_socket_dir(&mut bridge_host_cfg)?;
        bridge_host_cfg
            .ensure_dirs()
            .map_err(|err| format!("edda bench failed to prepare bridge dirs: {err}"))?;
        let bridge_host = Arc::new(PluginHost::with_app_config(bridge_host_cfg));
        let bridge_handler = Arc::new(HostAdapterBridgeHandler::new(Arc::clone(&bridge_host)));
        let bridge_registry = Arc::new(ScopedAdapterTokenRegistry::new());
        let bridge_session = ExecutionSessionId::new("ses-bench-bridge-1");
        let bridge_adapter_id = "com.edda.adapter.bench";
        let issued_bridge_token = bridge_registry
            .issue_token(ScopedTokenSpec::for_session(
                bridge_adapter_id,
                bridge_session.clone(),
                vec![
                    PluginCapability::AgentRegister,
                    PluginCapability::AgentSession,
                    PluginCapability::AgentToolCall,
                ],
            ))
            .map_err(|err| format!("edda bench failed to issue bridge token: {err}"))?;
        let bridge_token = issued_bridge_token.expose_token().to_owned();
        let bridge_server =
            AdapterBridge::start_scoped(bridge_host.app_config(), bridge_registry, bridge_handler)
                .map_err(|err| format!("edda bench failed to start adapter bridge: {err}"))?;
        AdapterBridgeClient::call(
            bridge_server.endpoint(),
            &bridge_token,
            METHOD_AGENT_REGISTER,
            serde_json::to_value(AgentRegisterParams {
                adapter_id: bridge_adapter_id.to_owned(),
                agent_name: "Bench Adapter".to_owned(),
                agent_version: "1.0.0".to_owned(),
                supported_hooks: vec![ExecutionHookKind::BeforeToolCall],
                reported_coverage: ExecutionCoverage::Cooperative,
                capabilities: vec![
                    PluginCapability::AgentRegister.as_str().to_owned(),
                    PluginCapability::AgentSession.as_str().to_owned(),
                    PluginCapability::AgentToolCall.as_str().to_owned(),
                ],
                os_pid: Some(std::process::id()),
                executable_path: None,
            })
            .unwrap_or(serde_json::Value::Null),
            Duration::from_secs(2),
        )
        .map_err(|err| format!("edda bench bridge register failed: {err}"))?;
        AdapterBridgeClient::call(
            bridge_server.endpoint(),
            &bridge_token,
            METHOD_AGENT_SESSION,
            serde_json::to_value(AgentSessionParams {
                session_id: bridge_session.clone(),
                adapter_id: bridge_adapter_id.to_owned(),
                action: AgentSessionAction::Start,
                primary_scope: ScopeRef::session(bridge_session.as_str()),
                scopes: vec![ScopeRef::session(bridge_session.as_str())],
                identity: ExecutionIdentity::declared(
                    "adapter:bench",
                    ExecutionActorKind::AgentAdapter,
                ),
                coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative),
            })
            .unwrap_or(serde_json::Value::Null),
            Duration::from_secs(2),
        )
        .map_err(|err| format!("edda bench bridge session start failed: {err}"))?;
        let bridge_call_params = serde_json::to_value(AgentToolCallParams {
            session_id: bridge_session.clone(),
            adapter_id: bridge_adapter_id.to_owned(),
            tool_name: "Read".to_owned(),
            arguments_preview: "README.md".to_owned(),
            payload_hash: ExecutionRequest::hash_payload(b"README.md"),
            payload_bytes: 9,
            targets: Vec::new(),
            resources: Vec::new(),
            coverage: ExecutionCoverage::Cooperative,
        })
        .unwrap_or(serde_json::Value::Null);

        // Scenario 13b setup: ExecutionSandbox probe + plan evaluation.
        let sandbox = ExecutionSandbox::new("edda");
        let sandbox_session = ExecutionSessionId::new("ses-bench-sandbox");
        let mut sandbox_policy =
            SandboxPolicy::strict_offline_workspace(bridge_dir.path().to_owned());
        sandbox_policy.level = SandboxLevel::Restricted;

        // Scenario 14a setup: CredentialBroker request_secret_lease.
        let secret_store = Arc::new(InMemorySecretStore::new());
        let secret_ref = SecretRefId::for_profile("bench", "API_TOKEN")
            .map_err(|err| format!("edda bench invalid secret ref: {err}"))?;
        secret_store
            .store_secret(
                &secret_ref,
                SecretValue::new("sk-bench-dummy-token-0001")
                    .map_err(|err| format!("edda bench invalid secret value: {err}"))?,
            )
            .map_err(|err| format!("edda bench store secret failed: {err}"))?;
        let cred_coord = Arc::new(ExecutionCoordinator::new());
        let cred_broker = CredentialBroker::new("edda", secret_store, cred_coord);
        let cred_scope = ScopeRef::workspace("bench");
        let cred_prot = resolve_protection(
            ProtectionOverride::Unprotected,
            ProtectionOrigin::GroupDefault,
            false,
        );
        let cred_digest = ScopeTargetDigest::compute(1, &[(cred_scope.clone(), cred_prot)]);
        let mut cred_id = ExecutionIdentity::declared("human:bench", ExecutionActorKind::HumanUser);
        cred_id.trust = IdentityTrust::VerifiedChannel;
        let cred_req = SecretLeaseRequest {
            ref_id: secret_ref,
            session_id: ExecutionSessionId::new("ses-bench-cred"),
            actor: ExecutionActor::new("human:bench", ExecutionActorKind::HumanUser),
            identity: cred_id,
            context: ExecutionContext {
                host_app_id: HostApplicationId::new("edda"),
                host_capabilities: vec!["terminal".to_owned()],
                origin: ExecutionOrigin::InteractiveUi,
                scopes: vec![cred_scope.clone()],
                active_scope: Some(cred_scope.clone()),
                scope_target_digest: cred_digest,
                policy_epoch: 1,
                snapshot: None,
            },
            scope: cred_scope,
            sensitivity: SensitivityTier::Restricted,
            observed_coverage: ExecutionCoverage::Enforced,
            policy_hash: sha256_hex(b"bench-cred-v1"),
            any_protected: false,
            ttl: Duration::from_secs(30),
            single_use: true,
        };
        let cred_allow_rules = vec![ScopedPolicyRule {
            rule_id: "bench-allow-secret".to_owned(),
            scope_level: PolicyScopeLevel::Workspace,
            scope_id: Some("bench".to_owned()),
            enforcement: PolicyEnforcement::Advisory,
            decision: PolicyDecisionKind::Allow,
            reason: "Bench allow secret".to_owned(),
            reason_es: None,
            code: Some("bench_allow".to_owned()),
        }];

        // Scenario 14b uses a bounded ProcessSupervisor per run inside the bench loop.
        let self_pid = std::process::id();

        Ok(Self {
            bridge_server,
            _bridge_host: bridge_host,
            bridge_token,
            bridge_call_params,
            sandbox,
            sandbox_session,
            sandbox_policy,
            cred_broker,
            cred_req,
            cred_allow_rules,
            self_pid,
            #[cfg(target_os = "linux")]
            _runtime_fd: runtime_fd,
            _bridge_dir: bridge_dir,
        })
    }

    pub(super) fn measure(&self, step: usize) -> Result<Sample, String> {
        // 13a. AdapterBridge authenticated UDS round-trip
        let bridge_iters = 50usize;
        let t13a = Instant::now();
        for _ in 0..bridge_iters {
            let res = AdapterBridgeClient::call(
                self.bridge_server.endpoint(),
                &self.bridge_token,
                METHOD_AGENT_TOOL_CALL,
                self.bridge_call_params.clone(),
                Duration::from_secs(2),
            );
            let _ = black_box(res);
        }
        let bridge_us = t13a.elapsed().as_secs_f64() * 1_000_000.0 / bridge_iters as f64;

        // 13b. ExecutionSandbox OS probe + plan evaluation
        let sandbox_iters = 20usize;
        let t13b = Instant::now();
        for _ in 0..sandbox_iters {
            black_box(self.sandbox.probe_capabilities());
            let _ = black_box(self.sandbox.prepare_launch_plan(
                self.sandbox_session.clone(),
                LaunchTarget::UserShell,
                self.sandbox_policy.clone(),
            ));
        }
        let sandbox_us = t13b.elapsed().as_secs_f64() * 1_000_000.0 / sandbox_iters as f64;

        // 14a. CredentialBroker::request_secret_lease (single-use verified fetch + consume)
        let cred_iters = 200usize;
        let t14a = Instant::now();
        for _ in 0..cred_iters {
            if let Ok(lease) = self.cred_broker.request_secret_lease(
                &self.cred_req,
                &[],
                &self.cred_allow_rules,
                None,
                None,
            ) {
                let _ = black_box(lease.take_secret());
            }
        }
        let cred_us = t14a.elapsed().as_secs_f64() * 1_000_000.0 / cred_iters as f64;

        // 14b. ProcessSupervisor register + verify + reap/unregister cycle
        let sup_iters = 25usize;
        let supervisor = ProcessSupervisor::new("edda")
            .map_err(|err| format!("edda bench failed to start ProcessSupervisor: {err}"))?;
        let t14b = Instant::now();
        for idx in 0..sup_iters {
            let sid = ExecutionSessionId::new(format!("ses-bench-sup-{step}-{idx}"));
            let _ = black_box(supervisor.register_process(
                sid.clone(),
                self.self_pid,
                "edda",
                ProcessTransport::LocalPty,
                true,
            ));
            let _ = black_box(supervisor.verify_supervised(&sid));
            black_box(supervisor.unregister_session(&sid));
        }
        let sup_us = t14b.elapsed().as_secs_f64() * 1_000_000.0 / sup_iters as f64;
        drop(supervisor);

        Ok(Sample {
            bridge_us,
            sandbox_us,
            cred_us,
            sup_us,
        })
    }
}

// Only the in-process benchmark client uses this address. Keeping an open
// directory handle lets Linux bind through a short name even on deeply nested
// TMPDIRs without changing cwd, environment, or the choice of filesystem.
#[cfg(target_os = "linux")]
fn short_socket_dir(cfg: &mut HostAppConfig) -> Result<Option<std::fs::File>, String> {
    use std::os::fd::AsRawFd;
    if cfg
        .adapter_socket_path(std::process::id(), u64::MAX)
        .as_os_str()
        .len()
        < 108
    {
        return Ok(None);
    }
    let dir = std::fs::File::open(&cfg.runtime_dir)
        .map_err(|e| format!("open benchmark directory: {e}"))?;
    cfg.runtime_dir = std::path::PathBuf::from(format!("/proc/self/fd/{}/run", dir.as_raw_fd()));
    Ok(Some(dir))
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn adapter_socket_works_under_deep_temp_directories() {
    use std::os::unix::net::{UnixListener, UnixStream};
    let dir = tempfile::tempdir().unwrap();
    let deep = dir.path().join("d".repeat(116));
    std::fs::create_dir(&deep).unwrap();
    let mut cfg = HostAppConfig::isolated_in(&deep, "edda", "Edda", vec!["terminal".into()]);
    cfg.runtime_dir = deep.clone();
    let _handle = short_socket_dir(&mut cfg).unwrap().unwrap();
    cfg.ensure_dirs().unwrap();
    let socket = cfg.adapter_socket_path(std::process::id(), u64::MAX);
    let listener = UnixListener::bind(&socket).unwrap();
    let _client = UnixStream::connect(&socket).unwrap();
    assert!(listener.accept().is_ok());
    assert!(
        socket
            .canonicalize()
            .unwrap()
            .starts_with(deep.canonicalize().unwrap())
    );
}
