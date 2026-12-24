use super::*;
use edda::plugin_host::rpc::{
    AgentRegisterParams, AgentSessionAction, AgentSessionParams, AgentToolCallParams,
    METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION, METHOD_AGENT_TOOL_CALL, METHOD_EXECUTION_COVERAGE,
};
use edda::plugin_host::{
    AdapterBridgeClient, BridgeConfirmResolution, EddaBridgeContext,
    default_scoped_adapter_capabilities, ensure_adapter_bridge_started_with_context,
    mint_scoped_adapter_env, stop_adapter_bridge_for_runtime,
};

/// Scenario A: Production `AdapterBridge` + `EddaBridgeContext` + compiled adapter binary +
/// compiled `aws-shield` + scoped ephemeral tokens + `BeforeAdapterActivation` + cleanup.
#[test]
fn scenario_a_real_adapter_bridge_scoped_tokens_and_compiled_adapters() {
    let env = IsolatedEddaEnv::new("scen-a");
    let plugins_dir = env.root.path().join("plugins");
    let (_staged, _) = build_and_stage_aws_shield(&plugins_dir);
    let claude_bin = build_adapter_bin("claude-code", "edda-adapter-claude-code");
    let codex_bin = build_adapter_bin("codex", "edda-adapter-codex");
    let gemini_bin = build_adapter_bin("gemini-cli", "edda-adapter-gemini-cli");
    let harness_bin = build_adapter_bin("reference-harness", "edda-adapter-harness");

    let (rt, plugin_host) = runtime_with_shield(&env, plugins_dir);

    let ctx = Arc::new(EddaBridgeContext::for_runtime_with_plugin_host(
        &rt,
        Arc::clone(&plugin_host),
    ));
    let adapter_id = "com.edda.adapter.claude-code";
    ctx.add_consented_adapter(adapter_id);
    ctx.add_consented_adapter("com.edda.adapter.codex");
    ctx.add_consented_adapter("com.edda.adapter.gemini-cli");
    ctx.add_consented_adapter("com.edda.adapter.reference-harness");

    let state = ensure_adapter_bridge_started_with_context(&rt, Arc::clone(&ctx))
        .expect("start scoped AdapterBridge");

    // Verify UserShell receives ZERO adapter bridge env vars while AgentAdapter receives 4 scoped vars.
    let ses_shell = ExecutionSessionId::new("ses-user-shell");
    let shell_env = mint_scoped_adapter_env(&rt, adapter_id, &ses_shell, &LaunchTarget::UserShell)
        .expect("mint user shell env");
    assert!(shell_env.is_empty());
    assert!(
        !default_scoped_adapter_capabilities()
            .contains(&edda::plugin_host::PluginCapability::ExecutionCoverage),
        "scoped adapter tokens must never grant ExecutionCoverage promotion capability"
    );

    let ses_claude = ExecutionSessionId::new("ses-claude-fixture-1");
    let claude_env = mint_scoped_adapter_env(
        &rt,
        adapter_id,
        &ses_claude,
        &LaunchTarget::AgentAdapter {
            adapter_id: adapter_id.to_owned(),
        },
    )
    .expect("mint scoped adapter env");
    assert_eq!(claude_env.len(), 4);
    assert!(claude_env.iter().any(|(k, _)| k == "EDDA_ADAPTER_BRIDGE"));
    assert!(
        claude_env
            .iter()
            .any(|(k, _)| k == "EDDA_EXECUTION_SESSION_ID")
    );
    assert!(claude_env.iter().any(|(k, _)| k == "EDDA_HOST_APP_ID"));
    let claude_token = claude_env
        .iter()
        .find(|(k, _)| k == "EDDA_ADAPTER_TOKEN")
        .expect("EDDA_ADAPTER_TOKEN")
        .1
        .clone();

    let run_with_scoped_env = |bin: &Path,
                               subcmd: &str,
                               scoped_env: &[(String, String)],
                               fixture_path: &Path,
                               extra: &[(&str, &str)]| {
        let payload = std::fs::read_to_string(fixture_path).expect("read fixture");
        let mut cmd = Command::new(bin);
        cmd.arg(subcmd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_remove("EDDA_ADAPTER_ENDPOINT")
            .env_remove("EDDA_ADAPTER_SOCKET");
        for (k, v) in scoped_env {
            cmd.env(k, v);
        }
        for (k, v) in extra {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn adapter binary");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(payload.as_bytes())
            .expect("write stdin");
        child.wait_with_output().expect("wait adapter binary")
    };

    // 1. Forged token rejected fail-closed (exit 2), using ONLY EDDA_ADAPTER_BRIDGE (no EDDA_ADAPTER_ENDPOINT).
    let bad_env: Vec<(String, String)> = claude_env
        .iter()
        .map(|(k, v)| {
            if k == "EDDA_ADAPTER_TOKEN" {
                (k.clone(), "forged-token".to_owned())
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect();
    let bad = run_with_scoped_env(
        &claude_bin,
        "hook",
        &bad_env,
        &repo_root().join("adapters/claude-code/fixtures/pre_tool_use_bash_allow.json"),
        &[],
    );
    assert_eq!(bad.status.code(), Some(2));

    // 1b. Stateless SessionStart & PostToolUse auto-register via real minted env WITHOUT prior agent/register.
    let ses_codex = ExecutionSessionId::new("ses-codex-1");
    let codex_env = mint_scoped_adapter_env(
        &rt,
        "com.edda.adapter.codex",
        &ses_codex,
        &LaunchTarget::AgentAdapter {
            adapter_id: "com.edda.adapter.codex".to_owned(),
        },
    )
    .expect("mint codex env");
    let codex_start = run_with_scoped_env(
        &codex_bin,
        "hook",
        &codex_env,
        &repo_root().join("adapters/codex/fixtures/hook_session_start.json"),
        &[],
    );
    assert!(
        codex_start.status.success(),
        "codex SessionStart stateless auto-register failed: {}",
        String::from_utf8_lossy(&codex_start.stderr)
    );
    let claude_post = run_with_scoped_env(
        &claude_bin,
        "hook",
        &claude_env,
        &repo_root().join("adapters/claude-code/fixtures/post_tool_use_bash.json"),
        &[],
    );
    assert!(
        claude_post.status.success(),
        "claude PostToolUse stateless auto-register failed: {}",
        String::from_utf8_lossy(&claude_post.stderr)
    );
    // Short/mismatched adapter_id against canonical scoped token fails closed.
    let non_canonical_err = AdapterBridgeClient::call(
        &state.endpoint,
        &claude_token,
        METHOD_AGENT_REGISTER,
        serde_json::to_value(AgentRegisterParams {
            adapter_id: "claude-code".to_owned(),
            agent_name: "Claude Code".to_owned(),
            agent_version: "1.0.0".to_owned(),
            supported_hooks: vec![ExecutionHookKind::BeforeToolCall],
            reported_coverage: ExecutionCoverage::Cooperative,
            capabilities: vec!["agent.tool_call".to_owned()],
            os_pid: Some(std::process::id()),
            executable_path: None,
        })
        .expect("serialize"),
        Duration::from_secs(2),
    )
    .unwrap_err();
    assert!(!non_canonical_err.to_string().is_empty());

    // Adapter cannot call METHOD_EXECUTION_COVERAGE or promote ProcessTree/CommandExec/FileSystem/Network/CredentialAccess.
    let cov_err = AdapterBridgeClient::call(
        &state.endpoint,
        &claude_token,
        METHOD_EXECUTION_COVERAGE,
        serde_json::json!({
            "session_id": ses_claude.as_str(),
            "coverage": ExecutionCoverage::Enforced,
        }),
        Duration::from_secs(2),
    )
    .unwrap_err();
    assert!(!cov_err.to_string().is_empty());
    let claude_cov_snap = rt.coordinator.coverage_registry().snapshot(&ses_claude);
    for domain in [
        CoverageDomain::ProcessTree,
        CoverageDomain::CommandExec,
        CoverageDomain::FileSystem,
        CoverageDomain::Network,
        CoverageDomain::CredentialAccess,
    ] {
        assert_ne!(
            claude_cov_snap.get(domain),
            ExecutionCoverage::Enforced,
            "adapter must never promote OS domain {domain:?}"
        );
    }

    // 2. Allowed non-destructive command passes (exit 0, decision=allow).
    let allow = run_with_scoped_env(
        &claude_bin,
        "hook",
        &claude_env,
        &repo_root().join("adapters/claude-code/fixtures/pre_tool_use_bash_allow.json"),
        &[],
    );
    assert_eq!(
        allow.status.code(),
        Some(0),
        "allow stderr: {}",
        String::from_utf8_lossy(&allow.stderr)
    );
    let allow_json: serde_json::Value = serde_json::from_slice(&allow.stdout).expect("allow json");
    assert_eq!(
        allow_json["hookSpecificOutput"]["permissionDecision"],
        "allow"
    );

    // The global hook must still consult the bridge for a direct launch.
    let managed_allow = claude_hook(
        Some(&claude_bin),
        &claude_env,
        include_bytes!("../../adapters/claude-code/fixtures/pre_tool_use_bash_allow.json"),
    );
    assert!(managed_allow.status.success(), "{managed_allow:?}");
    assert!(
        managed_allow.stdout.is_empty(),
        "leave Claude's permissions intact"
    );
    let mut protected_env = claude_env.clone();
    protected_env.push(("EDDA_PROTECTED_SCOPE".into(), "1".into()));
    let managed_deny = claude_hook(
        Some(&claude_bin),
        &protected_env,
        include_bytes!("../../adapters/claude-code/fixtures/pre_tool_use_bash_deny.json"),
    );
    assert_eq!(managed_deny.status.code(), Some(2), "{managed_deny:?}");
    let reason = String::from_utf8_lossy(&managed_deny.stderr);
    assert!(
        reason.contains("terminate-instances") || reason.contains("aws"),
        "{managed_deny:?}"
    );

    // 3. Destructive commands blocked by real compiled aws-shield across claude-code, codex, and gemini-cli.
    let deny = run_with_scoped_env(
        &claude_bin,
        "hook",
        &claude_env,
        &repo_root().join("adapters/claude-code/fixtures/pre_tool_use_bash_deny.json"),
        &[("EDDA_PROTECTED_SCOPE", "1")],
    );
    assert_eq!(
        deny.status.code(),
        Some(2),
        "deny stderr: {} stdout: {}",
        String::from_utf8_lossy(&deny.stderr),
        String::from_utf8_lossy(&deny.stdout)
    );
    assert!(
        String::from_utf8_lossy(&deny.stderr).contains("terminate-instances")
            || String::from_utf8_lossy(&deny.stderr).contains("aws")
    );

    let codex_deny = run_with_scoped_env(
        &codex_bin,
        "hook",
        &codex_env,
        &repo_root().join("adapters/codex/fixtures/hook_pre_tool_use_deny.json"),
        &[("EDDA_PROTECTED_SCOPE", "1")],
    );
    assert_eq!(codex_deny.status.code(), Some(2));

    let ses_gemini = ExecutionSessionId::new("ses-gemini-1");
    let gemini_env = mint_scoped_adapter_env(
        &rt,
        "com.edda.adapter.gemini-cli",
        &ses_gemini,
        &LaunchTarget::AgentAdapter {
            adapter_id: "com.edda.adapter.gemini-cli".to_owned(),
        },
    )
    .expect("mint gemini env");
    let gemini_allow = run_with_scoped_env(
        &gemini_bin,
        "hook",
        &gemini_env,
        &repo_root().join("adapters/gemini-cli/fixtures/before_tool_allow.json"),
        &[],
    );
    assert_eq!(gemini_allow.status.code(), Some(0));
    let gemini_deny = run_with_scoped_env(
        &gemini_bin,
        "hook",
        &gemini_env,
        &repo_root().join("adapters/gemini-cli/fixtures/before_tool_deny.json"),
        &[("EDDA_PROTECTED_SCOPE", "1")],
    );
    assert_eq!(gemini_deny.status.code(), Some(2));

    // 4. Confirm rule on harness session using ONLY minted env (no EDDA_ADAPTER_ENDPOINT).
    let ses_harness = ExecutionSessionId::new("ses-harness-ws-1");
    let harness_env = mint_scoped_adapter_env(
        &rt,
        "com.edda.adapter.reference-harness",
        &ses_harness,
        &LaunchTarget::AgentAdapter {
            adapter_id: "com.edda.adapter.reference-harness".to_owned(),
        },
    )
    .expect("mint harness env");
    let harness_tok = harness_env
        .iter()
        .find(|(k, _)| k == "EDDA_ADAPTER_TOKEN")
        .expect("harness token")
        .1
        .clone();

    // Cross-session token misuse: claude token cannot authorize reference-harness session!
    let cross_ses_err = AdapterBridgeClient::call(
        &state.endpoint,
        &claude_token,
        METHOD_AGENT_REGISTER,
        serde_json::to_value(AgentRegisterParams {
            adapter_id: "com.edda.adapter.reference-harness".to_owned(),
            agent_name: "Harness".to_owned(),
            agent_version: "1.0.0".to_owned(),
            supported_hooks: vec![ExecutionHookKind::BeforeToolCall],
            reported_coverage: ExecutionCoverage::Cooperative,
            capabilities: vec!["agent.tool_call".to_owned()],
            os_pid: Some(std::process::id()),
            executable_path: None,
        })
        .expect("serialize"),
        Duration::from_secs(2),
    )
    .unwrap_err();
    assert!(
        cross_ses_err.to_string().contains("adapter_id")
            || cross_ses_err.to_string().contains("unauthorized")
            || cross_ses_err.to_string().contains("RPC error")
    );

    // Reference harness run-plan without OS sandbox attestation reports honest `cooperative` (not `enforced`).
    let plan_path = repo_root().join("adapters/reference-harness/fixtures/sample_plan.json");
    let mut h_cmd = Command::new(&harness_bin);
    h_cmd
        .args(["run-plan", "--plan"])
        .arg(&plan_path)
        .args(["--sandbox", "strict"])
        .env_remove("EDDA_ADAPTER_ENDPOINT")
        .env_remove("EDDA_ADAPTER_SOCKET")
        .env_remove("EDDA_OS_SANDBOX_ENFORCED");
    for (k, v) in &harness_env {
        h_cmd.env(k, v);
    }
    let h_out = h_cmd.output().expect("run harness");
    assert!(
        h_out.status.success(),
        "harness stderr: {}",
        String::from_utf8_lossy(&h_out.stderr)
    );
    let h_json: serde_json::Value = serde_json::from_slice(&h_out.stdout).expect("harness json");
    assert_eq!(h_json["reported_coverage"], "cooperative");

    // Interactive confirm callback approves Confirm decision on bridge.
    ctx.set_policy_provider(Some(Arc::new(|req| {
        if req.hook == ExecutionHookKind::BeforeToolCall
            && req.preview.as_deref().unwrap_or("").contains("confirm_me")
        {
            (
                vec![],
                vec![ScopedPolicyRule {
                    rule_id: "bridge-confirm".to_owned(),
                    scope_level: PolicyScopeLevel::Session,
                    scope_id: Some(req.session_id.as_str().to_owned()),
                    enforcement: PolicyEnforcement::Mandatory,
                    decision: PolicyDecisionKind::Confirm,
                    reason: "Confirm bridge call".to_owned(),
                    reason_es: None,
                    code: Some("bridge_confirm".to_owned()),
                }],
            )
        } else {
            (vec![], vec![])
        }
    })));

    let saw_confirm = Arc::new(AtomicBool::new(false));
    let saw_confirm_cb = Arc::clone(&saw_confirm);
    ctx.set_confirm_callback(Some(Arc::new(move |req| {
        saw_confirm_cb.store(true, Ordering::SeqCst);
        assert_eq!(req.verdict.decision, ExecutionDecision::Confirm);
        BridgeConfirmResolution::Approved {
            authorization_id: None,
            reason: Some("approved by test UI".to_owned()),
        }
    })));

    // Because `run-plan` ended `ses-harness-ws-1`, its ephemeral token MUST now be revoked!
    let revoked_err = AdapterBridgeClient::call(
        &state.endpoint,
        &harness_tok,
        METHOD_AGENT_SESSION,
        serde_json::to_value(AgentSessionParams {
            session_id: ses_harness.clone(),
            adapter_id: "com.edda.adapter.reference-harness".to_owned(),
            action: AgentSessionAction::Start,
            primary_scope: ScopeRef::session(ses_harness.as_str()),
            scopes: vec![ScopeRef::session(ses_harness.as_str())],
            identity: ExecutionIdentity::declared(
                "adapter:reference-harness",
                ExecutionActorKind::AgentAdapter,
            ),
            coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative),
        })
        .expect("serialize"),
        Duration::from_secs(2),
    )
    .unwrap_err();
    assert!(revoked_err.to_string().contains("revoked"));

    let ses_confirm = ExecutionSessionId::new("ses-harness-confirm-2");
    let confirm_env = mint_scoped_adapter_env(
        &rt,
        "com.edda.adapter.reference-harness",
        &ses_confirm,
        &LaunchTarget::AgentAdapter {
            adapter_id: "com.edda.adapter.reference-harness".to_owned(),
        },
    )
    .expect("mint confirm harness env");
    let confirm_tok = confirm_env
        .iter()
        .find(|(k, _)| k == "EDDA_ADAPTER_TOKEN")
        .expect("confirm harness token")
        .1
        .clone();

    let _ = AdapterBridgeClient::call(
        &state.endpoint,
        &confirm_tok,
        METHOD_AGENT_SESSION,
        serde_json::to_value(AgentSessionParams {
            session_id: ses_confirm.clone(),
            adapter_id: "com.edda.adapter.reference-harness".to_owned(),
            action: AgentSessionAction::Start,
            primary_scope: ScopeRef::session(ses_confirm.as_str()),
            scopes: vec![ScopeRef::session(ses_confirm.as_str())],
            identity: ExecutionIdentity::declared(
                "adapter:reference-harness",
                ExecutionActorKind::AgentAdapter,
            ),
            coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative),
        })
        .expect("serialize"),
        Duration::from_secs(2),
    )
    .expect("start harness session");

    let tc_ok = AdapterBridgeClient::call(
        &state.endpoint,
        &confirm_tok,
        METHOD_AGENT_TOOL_CALL,
        serde_json::to_value(AgentToolCallParams {
            session_id: ses_confirm.clone(),
            adapter_id: "com.edda.adapter.reference-harness".to_owned(),
            tool_name: "deploy".to_owned(),
            arguments_preview: "confirm_me deploy".to_owned(),
            payload_hash: ExecutionRequest::hash_payload(b"confirm_me deploy"),
            payload_bytes: 17,
            targets: vec![],
            resources: vec![],
            coverage: ExecutionCoverage::Cooperative,
        })
        .expect("serialize"),
        Duration::from_secs(2),
    )
    .expect("tool_call confirm approved");
    assert!(saw_confirm.load(Ordering::SeqCst));
    assert_eq!(tc_ok["allowed"], true);

    // Non-blocking Pending confirmation + METHOD_AGENT_CONFIRM_STATUS polling transition.
    let pending_approved = Arc::new(AtomicBool::new(false));
    let pending_approved_cb = Arc::clone(&pending_approved);
    ctx.set_confirm_callback(Some(Arc::new(move |_req| {
        BridgeConfirmResolution::Pending {
            pending_id: "pend-scen-a-1".to_owned(),
            reason: Some("queued for host modal".to_owned()),
        }
    })));
    ctx.set_confirm_status_callback(Some(Arc::new(move |_aid, _sid, pending_id| {
        if pending_approved_cb.load(Ordering::SeqCst) {
            BridgeConfirmResolution::Approved {
                authorization_id: None,
                reason: Some("user confirmed".to_owned()),
            }
        } else {
            BridgeConfirmResolution::Pending {
                pending_id: pending_id.to_owned(),
                reason: Some("still waiting".to_owned()),
            }
        }
    })));
    let tc_pend = AdapterBridgeClient::call(
        &state.endpoint,
        &confirm_tok,
        METHOD_AGENT_TOOL_CALL,
        serde_json::to_value(AgentToolCallParams {
            session_id: ses_confirm.clone(),
            adapter_id: "com.edda.adapter.reference-harness".to_owned(),
            tool_name: "deploy".to_owned(),
            arguments_preview: "confirm_me async".to_owned(),
            payload_hash: ExecutionRequest::hash_payload(b"confirm_me async"),
            payload_bytes: 16,
            targets: vec![],
            resources: vec![],
            coverage: ExecutionCoverage::Cooperative,
        })
        .expect("serialize"),
        Duration::from_secs(2),
    )
    .expect("pending tool_call");
    assert_eq!(tc_pend["decision"], "confirm");
    assert_eq!(tc_pend["allowed"], false);
    assert_eq!(tc_pend["code"], "confirmation_required");
    assert_eq!(tc_pend["pending_id"], "pend-scen-a-1");

    let poll_still_pending = AdapterBridgeClient::call(
        &state.endpoint,
        &confirm_tok,
        "agent/confirm_status",
        serde_json::json!({
            "adapter_id": "com.edda.adapter.reference-harness",
            "session_id": ses_confirm.as_str(),
            "pending_id": "pend-scen-a-1",
        }),
        Duration::from_secs(2),
    )
    .expect("poll pending");
    assert_eq!(poll_still_pending["authorized"], false);
    assert_eq!(poll_still_pending["status"], "pending");

    pending_approved.store(true, Ordering::SeqCst);
    let poll_approved = AdapterBridgeClient::call(
        &state.endpoint,
        &confirm_tok,
        "agent/confirm_status",
        serde_json::json!({
            "adapter_id": "com.edda.adapter.reference-harness",
            "session_id": ses_confirm.as_str(),
            "pending_id": "pend-scen-a-1",
        }),
        Duration::from_secs(2),
    )
    .expect("poll approved");
    assert_eq!(poll_approved["authorized"], true);
    assert_eq!(poll_approved["status"], "approved");
    assert_eq!(poll_approved["code"], "human_authorized");

    // AuditLog recorded evaluations & auth rejection, with zero raw tokens leaked!
    let exported = rt
        .audit_log
        .export_redacted_ndjson(&AuditFilter::default())
        .expect("export audit");
    assert!(!exported.contains(&claude_token));
    assert!(!exported.contains(&harness_tok));
    assert!(!exported.contains(&confirm_tok));

    stop_adapter_bridge_for_runtime(&rt);
    rt.shutdown();
    plugin_host.shutdown_all();

    if let edda::plugin_host::BridgeEndpoint::UnixSocket(sock_path) = &state.endpoint {
        assert!(
            !sock_path.exists(),
            "bridge UDS socket {} must be removed on shutdown",
            sock_path.display()
        );
    }
}
