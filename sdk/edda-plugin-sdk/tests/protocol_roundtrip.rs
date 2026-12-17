use std::collections::BTreeMap;
use std::io::{BufReader, Read, Write};
use std::thread;

use edda_plugin_sdk::protocol::{
    ActorId, AdapterLifecyclePhase, AgentAuthorizeParams, AgentAuthorizeResult, AgentObserveParams,
    AgentObserveResult, AgentRegisterParams, AgentRegisterResult, AgentSessionAction,
    AgentSessionParams, AgentSessionResult, AgentToolCallParams, AgentToolCallResult,
    AuthorizationId, BridgeRequestFrame, BridgeResponseFrame, CoverageDomain,
    ERR_CAPABILITY_DENIED, ERR_FRAME_TOO_LARGE, ExecutionAction, ExecutionCoverage,
    ExecutionCoverageParams, ExecutionCoverageResult, ExecutionDecision, ExecutionEvaluateParams,
    ExecutionHookKind, ExecutionIdentity, ExecutionRequestId, ExecutionResult, ExecutionSessionId,
    ExecutionVerdictResult, FrameReadError, HostApplicationId, HostCapability, HostContextSnapshot,
    IdentityTrust, IncomingRpcMessage, InitializeParamsV11, JSONRPC_VERSION, MAX_FRAME_BYTES,
    METHOD_AGENT_TOOL_CALL, METHOD_EXECUTION_EVALUATE, PluginCapability, PluginKind,
    PolicyDecisionKind, PolicyHookKind, ProtectionOrigin, ProtectionOverride, ProtectionTarget,
    ProtectionTargetDigest, RPC_PROTOCOL_VERSION_1_1, ScopeKind, ScopeRef, SessionCoverageSnapshot,
    WriteSource, encode_ndjson_frame, is_supported_protocol_version, parse_bridge_response_line,
    parse_incoming_rpc_line, read_ndjson_line_bounded,
};
use edda_plugin_sdk::testing::{FakeAdapter, FakeHost, FakeToolExecutor, ToolInvocation, fixtures};
use edda_plugin_sdk::{
    AdapterClient, AdapterClientConfig, AdapterEndpoint, ClientError, ContextSnapshotV1,
    DispatchedEvent, EffectiveProtection, ExecutionPluginHandler, InitializeParams,
    InitializeResult, NotificationLevel, PluginClient, PluginContext, PluginEventKind,
    PluginEventPayload, PluginHandler, PolicyEvaluationRequest, PolicyVerdictResult,
    RPC_PROTOCOL_VERSION, RpcErrorObject, RpcId, RpcRequest, RpcResponse,
};

struct DemoHandler {
    initialized: bool,
    events_seen: Vec<PluginEventKind>,
    shutdown_called: bool,
}

impl PluginHandler for DemoHandler {
    fn on_initialize(
        &mut self,
        _ctx: &PluginContext,
        params: &InitializeParams,
    ) -> Result<InitializeResult, RpcErrorObject> {
        Ok(InitializeResult {
            protocol_version: Some(RPC_PROTOCOL_VERSION.to_owned()),
            name: Some("Demo".to_owned()),
            version: Some("0.1.0".to_owned()),
            capabilities: params.granted_capabilities.clone(),
            policies: vec!["before_paste".to_owned()],
        })
    }

    fn on_initialized(&mut self, _ctx: &PluginContext) {
        self.initialized = true;
    }

    fn on_command(
        &mut self,
        ctx: &PluginContext,
        command_id: &str,
        _args: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        if command_id != "inspect" {
            return Err(RpcErrorObject::method_not_found(command_id));
        }
        let snap = ctx
            .get_snapshot()
            .map_err(|e| RpcErrorObject::internal(e.to_string()))?;
        let buf = ctx
            .read_terminal_buffer("win:1:pane:1", Some(20))
            .map_err(|e| RpcErrorObject::internal(e.to_string()))?;
        ctx.notify(NotificationLevel::Info, "Inspected", &buf.text)
            .map_err(|e| RpcErrorObject::internal(e.to_string()))?;
        Ok(serde_json::json!({
            "epoch": snap.protection_epoch,
            "redactions": buf.redaction_count,
            "locale": ctx.locale(),
            "strict": ctx.setting_bool("strict", false),
        }))
    }

    fn on_policy_evaluate(
        &mut self,
        _ctx: &PluginContext,
        req: &PolicyEvaluationRequest,
    ) -> Result<PolicyVerdictResult, RpcErrorObject> {
        if req.any_target_protected() {
            Ok(PolicyVerdictResult::confirm(
                "Protected target check",
                "sdk_demo_confirm",
            ))
        } else {
            Ok(PolicyVerdictResult::allow())
        }
    }

    fn on_event(&mut self, _ctx: &PluginContext, event: &DispatchedEvent) {
        self.events_seen.push(event.topic);
    }

    fn on_shutdown(&mut self, _ctx: &PluginContext) {
        self.shutdown_called = true;
    }
}

fn send_msg<T: serde::Serialize>(w: &mut impl Write, msg: &T) {
    let frame = encode_ndjson_frame(msg).unwrap();
    w.write_all(&frame).unwrap();
    w.flush().unwrap();
}

fn recv_msg(r: &mut BufReader<impl Read>) -> IncomingRpcMessage {
    let line = read_ndjson_line_bounded(r).unwrap().unwrap();
    parse_incoming_rpc_line(&line).unwrap()
}

#[test]
fn full_bidirectional_rpc_roundtrip() {
    let (host_to_plugin_r, mut host_to_plugin_w) = std::io::pipe().unwrap();
    let (plugin_to_host_r, plugin_to_host_w) = std::io::pipe().unwrap();

    let mut handler = DemoHandler {
        initialized: false,
        events_seen: Vec::new(),
        shutdown_called: false,
    };

    let plugin_thread = thread::scope(|scope| {
        let h =
            scope.spawn(|| PluginClient::run_io(host_to_plugin_r, plugin_to_host_w, &mut handler));

        let mut host_reader = BufReader::new(plugin_to_host_r);

        // 1. initialize -> initialized
        let mut settings = BTreeMap::new();
        settings.insert("strict".to_owned(), serde_json::json!(true));
        send_msg(
            &mut host_to_plugin_w,
            &RpcRequest {
                jsonrpc: JSONRPC_VERSION.to_owned(),
                id: RpcId::Number(1),
                method: "initialize".to_owned(),
                params: serde_json::to_value(InitializeParams {
                    protocol_version: RPC_PROTOCOL_VERSION.to_owned(),
                    edda_version: "0.2.0".to_owned(),
                    plugin_id: "com.example.sdk-demo".to_owned(),
                    granted_capabilities: vec![
                        "context.read".to_owned(),
                        "terminal.read_buffer".to_owned(),
                        "ui.notify".to_owned(),
                        "commands.register".to_owned(),
                        "policy.evaluate".to_owned(),
                    ],
                    subscribed_events: vec!["tab.protection_changed".to_owned()],
                    settings,
                    locale: "es".to_owned(),
                })
                .unwrap(),
            },
        );
        match recv_msg(&mut host_reader) {
            IncomingRpcMessage::Response(resp) => {
                assert_eq!(resp.id, RpcId::Number(1));
                let init: InitializeResult = serde_json::from_value(resp.result.unwrap()).unwrap();
                assert_eq!(init.name.as_deref(), Some("Demo"));
            }
            other => panic!("unexpected response: {other:?}"),
        }

        send_msg(
            &mut host_to_plugin_w,
            &serde_json::json!({
                "jsonrpc": "2.0",
                "method": "initialized",
                "params": {}
            }),
        );

        // 2. command.execute triggers nested context.get_snapshot, terminal.read_buffer, ui.notify
        send_msg(
            &mut host_to_plugin_w,
            &RpcRequest {
                jsonrpc: JSONRPC_VERSION.to_owned(),
                id: RpcId::Number(2),
                method: "command.execute".to_owned(),
                params: serde_json::json!({ "command_id": "inspect", "args": {} }),
            },
        );

        // Expect context.get_snapshot
        match recv_msg(&mut host_reader) {
            IncomingRpcMessage::Request(req) => {
                assert_eq!(req.method, "context.get_snapshot");
                let snap = ContextSnapshotV1 {
                    schema_version: 1,
                    protection_epoch: 42,
                    active_window_id: Some("win:1".to_owned()),
                    active_tab_id: Some("win:1:tab:1".to_owned()),
                    active_pane_id: Some("win:1:pane:1".to_owned()),
                    windows: Vec::new(),
                };
                send_msg(
                    &mut host_to_plugin_w,
                    &RpcResponse::ok(req.id, serde_json::to_value(snap).unwrap()),
                );
            }
            other => panic!("expected context.get_snapshot, got {other:?}"),
        }

        // Expect terminal.read_buffer
        match recv_msg(&mut host_reader) {
            IncomingRpcMessage::Request(req) => {
                assert_eq!(req.method, "terminal.read_buffer");
                send_msg(
                    &mut host_to_plugin_w,
                    &RpcResponse::ok(
                        req.id,
                        serde_json::json!({
                            "pane_id": "win:1:pane:1",
                            "text": "TOKEN=[REDACTED]",
                            "redaction_count": 1
                        }),
                    ),
                );
            }
            other => panic!("expected terminal.read_buffer, got {other:?}"),
        }

        // Expect ui.notify
        match recv_msg(&mut host_reader) {
            IncomingRpcMessage::Request(req) => {
                assert_eq!(req.method, "ui.notify");
                send_msg(
                    &mut host_to_plugin_w,
                    &RpcResponse::ok(req.id, serde_json::json!({ "ok": true })),
                );
            }
            other => panic!("expected ui.notify, got {other:?}"),
        }

        // Expect final command.execute response
        match recv_msg(&mut host_reader) {
            IncomingRpcMessage::Response(resp) => {
                assert_eq!(resp.id, RpcId::Number(2));
                let val = resp.result.unwrap();
                assert_eq!(val["epoch"], serde_json::json!(42));
                assert_eq!(val["redactions"], serde_json::json!(1));
                assert_eq!(val["locale"], serde_json::json!("es"));
                assert_eq!(val["strict"], serde_json::json!(true));
            }
            other => panic!("expected command.execute response, got {other:?}"),
        }

        // 3. event.emit
        let prot = EffectiveProtection {
            protected: true,
            origin: ProtectionOrigin::TabOverride,
            override_mode: ProtectionOverride::Protected,
        };
        let unprot = EffectiveProtection {
            protected: false,
            origin: ProtectionOrigin::None,
            override_mode: ProtectionOverride::Inherit,
        };
        send_msg(
            &mut host_to_plugin_w,
            &serde_json::json!({
                "jsonrpc": "2.0",
                "method": "event.emit",
                "params": DispatchedEvent {
                    seq: 1,
                    topic: PluginEventKind::TabProtectionChanged,
                    payload: PluginEventPayload::TabProtectionChanged {
                        schema_version: 1,
                        window_id: "win:1".to_owned(),
                        tab_id: "win:1:tab:1".to_owned(),
                        old: unprot,
                        new: prot,
                        origin: ProtectionOrigin::TabOverride,
                    },
                }
            }),
        );

        // 4. policy.evaluate
        let target = ProtectionTarget {
            window_id: 1,
            tab_id: 1,
            pane_id: 1,
            protection: prot,
        };
        send_msg(
            &mut host_to_plugin_w,
            &RpcRequest {
                jsonrpc: JSONRPC_VERSION.to_owned(),
                id: RpcId::Number(3),
                method: "policy.evaluate".to_owned(),
                params: serde_json::to_value(PolicyEvaluationRequest {
                    hook: PolicyHookKind::BeforePaste,
                    source: WriteSource::Paste,
                    target_digest: ProtectionTargetDigest {
                        epoch: 42,
                        target_count: 1,
                        sha256_hex: "00".repeat(32),
                    },
                    targets: vec![target],
                    payload_hash: "11".repeat(32),
                    payload_bytes: 12,
                    paste_scan: None,
                    has_running_process: false,
                    explicit_broadcast_opt_in: false,
                    has_protected_grant: false,
                    protection_change: None,
                    command_preview: None,
                    shell_capable_preexec: false,
                    plugin_id_actor: None,
                })
                .unwrap(),
            },
        );
        match recv_msg(&mut host_reader) {
            IncomingRpcMessage::Response(resp) => {
                assert_eq!(resp.id, RpcId::Number(3));
                let verdict: PolicyVerdictResult =
                    serde_json::from_value(resp.result.unwrap()).unwrap();
                assert_eq!(verdict.decision, PolicyDecisionKind::Confirm);
                assert_eq!(verdict.code.as_deref(), Some("sdk_demo_confirm"));
            }
            other => panic!("expected policy.evaluate response, got {other:?}"),
        }

        // 5. shutdown
        send_msg(
            &mut host_to_plugin_w,
            &RpcRequest {
                jsonrpc: JSONRPC_VERSION.to_owned(),
                id: RpcId::Number(4),
                method: "shutdown".to_owned(),
                params: serde_json::json!({}),
            },
        );
        match recv_msg(&mut host_reader) {
            IncomingRpcMessage::Response(resp) => assert_eq!(resp.id, RpcId::Number(4)),
            other => panic!("expected shutdown response, got {other:?}"),
        }

        drop(host_to_plugin_w);
        h.join().unwrap()
    });

    plugin_thread.unwrap();
    assert!(handler.initialized);
    assert_eq!(
        handler.events_seen,
        vec![PluginEventKind::TabProtectionChanged]
    );
    assert!(handler.shutdown_called);
}

#[test]
fn rejects_oversized_frames_at_1mib_boundary() {
    let huge = "a".repeat(MAX_FRAME_BYTES + 16);
    let err = encode_ndjson_frame(&serde_json::json!({ "data": huge })).unwrap_err();
    assert_eq!(err.code, ERR_FRAME_TOO_LARGE);
    assert_eq!(err.message, "FrameTooLarge");

    let mut raw = vec![b'x'; MAX_FRAME_BYTES + 8];
    raw.push(b'\n');
    raw.extend_from_slice(br#"{"jsonrpc":"2.0","method":"initialized","params":{}}"#);
    raw.push(b'\n');

    let mut reader = BufReader::new(std::io::Cursor::new(raw));
    let read_err = read_ndjson_line_bounded(&mut reader).unwrap_err();
    assert!(matches!(read_err, FrameReadError::FrameTooLarge { .. }));

    let next = read_ndjson_line_bounded(&mut reader).unwrap().unwrap();
    assert!(matches!(
        parse_incoming_rpc_line(&next).unwrap(),
        IncomingRpcMessage::Notification(_)
    ));
}

#[test]
fn v1_1_protocol_types_roundtrip_all_hooks_capabilities_and_frames() {
    assert!(is_supported_protocol_version("1.0"));
    assert!(is_supported_protocol_version("1.1"));
    assert!(!is_supported_protocol_version("2.0"));

    assert_eq!(ExecutionHookKind::ALL.len(), 19);
    let mut mask = 0usize;
    for hook in ExecutionHookKind::ALL {
        assert_eq!(ExecutionHookKind::from_str_name(hook.as_str()), Some(hook));
        let json = serde_json::to_string(&hook).unwrap();
        let back: ExecutionHookKind = serde_json::from_str(&json).unwrap();
        assert_eq!(back, hook);
        assert_eq!(mask & hook.bit(), 0);
        mask |= hook.bit();
    }
    assert_eq!(mask.count_ones(), 19);
    assert!(ExecutionHookKind::AfterAction.is_post_hoc());

    assert_eq!(PluginCapability::ALL.len(), 18);
    for cap in PluginCapability::ALL {
        assert_eq!(PluginCapability::from_str_name(cap.as_str()), Some(cap));
        let json = serde_json::to_string(&cap).unwrap();
        let back: PluginCapability = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cap);
    }

    for kind in [
        PluginKind::Adapter,
        PluginKind::PolicyPlugin,
        PluginKind::UtilityPlugin,
        PluginKind::SupervisedExecutionBackend,
    ] {
        let json = serde_json::to_string(&kind).unwrap();
        let back: PluginKind = serde_json::from_str(&json).unwrap();
        assert_eq!(back, kind);
    }

    // InitializeParamsV11 accepts both v1.0 JSON (without host_app_id/host_capabilities) and v1.1 JSON
    let v10_json = serde_json::json!({
        "protocol_version": "1.0",
        "edda_version": "0.2.0",
        "plugin_id": "com.edda.legacy",
        "granted_capabilities": ["context.read"],
        "subscribed_events": [],
        "settings": {},
        "locale": "en"
    });
    let parsed_v10: InitializeParamsV11 = serde_json::from_value(v10_json).unwrap();
    assert_eq!(parsed_v10.host_app_id, None);
    assert!(parsed_v10.host_capabilities.is_empty());

    // Scope & HostContextSnapshot roundtrip
    let snap = fixtures::sample_host_snapshot(
        "headless-workspace-host",
        fixtures::headless_workspace_capabilities(),
        true,
    );
    assert!(snap.has_capability(HostCapability::WORKSPACE));
    assert!(!snap.has_capability(HostCapability::TAB));
    let snap_roundtrip: HostContextSnapshot =
        serde_json::from_slice(&serde_json::to_vec(&snap).unwrap()).unwrap();
    assert_eq!(snap_roundtrip, snap);
    assert_eq!(snap_roundtrip.scope_digest(), snap.scope_digest());

    // ScopeKind::Custom roundtrip
    let custom_scope = ScopeRef::custom("space", "eu-west");
    let custom_rt: ScopeRef =
        serde_json::from_value(serde_json::to_value(&custom_scope).unwrap()).unwrap();
    assert_eq!(custom_rt.kind, ScopeKind::Custom("space".to_owned()));

    // ExecutionEvaluateParams / ExecutionVerdictResult / ExecutionResult roundtrip
    let req =
        fixtures::sample_aws_destructive_request("edda", fixtures::edda_host_capabilities(), true);
    let eval_params = ExecutionEvaluateParams {
        request: req.clone(),
        timeout_ms: Some(1500),
    };
    let eval_rt: ExecutionEvaluateParams =
        serde_json::from_value(serde_json::to_value(&eval_params).unwrap()).unwrap();
    assert_eq!(eval_rt, eval_params);

    let verdict = ExecutionVerdictResult::deny("destructive aws call", "aws_deny")
        .with_coverage(ExecutionCoverage::Cooperative);
    let verdict_rt: ExecutionVerdictResult =
        serde_json::from_value(serde_json::to_value(&verdict).unwrap()).unwrap();
    assert_eq!(verdict_rt, verdict);

    let exec_res = ExecutionResult {
        request_id: ExecutionRequestId(7),
        decision: ExecutionDecision::Deny,
        executed: false,
        outcome_code: "blocked".to_owned(),
        coverage_at_eval: ExecutionCoverage::Cooperative,
        duration_ms: 4,
    };
    let exec_res_rt: ExecutionResult =
        serde_json::from_value(serde_json::to_value(&exec_res).unwrap()).unwrap();
    assert_eq!(exec_res_rt, exec_res);

    // Agent* & ExecutionCoverage* & Bridge frames roundtrip
    let reg = AgentRegisterParams {
        adapter_id: "codex".to_owned(),
        agent_name: "Codex".to_owned(),
        agent_version: "0.117.0".to_owned(),
        supported_hooks: vec![ExecutionHookKind::BeforeToolCall],
        reported_coverage: ExecutionCoverage::Cooperative,
        capabilities: vec!["agent.register".to_owned()],
        os_pid: Some(1234),
        executable_path: Some("/usr/bin/codex".to_owned()),
    };
    let reg_rt: AgentRegisterParams =
        serde_json::from_value(serde_json::to_value(&reg).unwrap()).unwrap();
    assert_eq!(reg_rt, reg);

    let reg_res = AgentRegisterResult {
        registered: true,
        adapter_id: "codex".to_owned(),
        host_app_id: HostApplicationId::new("edda").0,
        coverage: ExecutionCoverage::Cooperative,
    };
    assert_eq!(
        serde_json::from_value::<AgentRegisterResult>(serde_json::to_value(&reg_res).unwrap())
            .unwrap(),
        reg_res
    );

    let ses = AgentSessionParams {
        session_id: ExecutionSessionId::new("ses-1"),
        adapter_id: "codex".to_owned(),
        action: AgentSessionAction::Start,
        primary_scope: ScopeRef::agent("codex"),
        scopes: vec![ScopeRef::workspace("ws-1")],
        identity: ExecutionIdentity {
            actor_id: ActorId::new("adapter:codex"),
            actor_kind: edda_plugin_sdk::ExecutionActorKind::AgentAdapter,
            trust: IdentityTrust::VerifiedChannel,
            os_pid: Some(1234),
            process_start_time: Some(99),
            parent_pid: None,
            executable_path: None,
            channel_id: Some("uds".to_owned()),
            adapter_id: Some("codex".to_owned()),
        },
        coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative),
    };
    assert_eq!(
        serde_json::from_value::<AgentSessionParams>(serde_json::to_value(&ses).unwrap()).unwrap(),
        ses
    );
    let ses_res = AgentSessionResult {
        ok: true,
        session_id: ExecutionSessionId::new("ses-1"),
        aggregate_coverage: ExecutionCoverage::Cooperative,
    };
    assert_eq!(
        serde_json::from_value::<AgentSessionResult>(serde_json::to_value(&ses_res).unwrap())
            .unwrap(),
        ses_res
    );

    let obs = AgentObserveParams {
        session_id: ExecutionSessionId::new("ses-1"),
        adapter_id: "codex".to_owned(),
        hook: ExecutionHookKind::AfterAction,
        action: ExecutionAction::ToolCall,
        summary: "ran ls".to_owned(),
        outcome_code: "ok".to_owned(),
        duration_ms: 12,
        coverage: ExecutionCoverage::Observed,
    };
    assert_eq!(
        serde_json::from_value::<AgentObserveParams>(serde_json::to_value(&obs).unwrap()).unwrap(),
        obs
    );
    let obs_res = AgentObserveResult { recorded: true };
    assert_eq!(
        serde_json::from_value::<AgentObserveResult>(serde_json::to_value(&obs_res).unwrap())
            .unwrap(),
        obs_res
    );

    let auth = AgentAuthorizeParams {
        request: req,
        require_human_confirm: true,
    };
    assert_eq!(
        serde_json::from_value::<AgentAuthorizeParams>(serde_json::to_value(&auth).unwrap())
            .unwrap(),
        auth
    );
    let auth_res = AgentAuthorizeResult {
        decision: ExecutionDecision::Confirm,
        authorized: false,
        authorization_id: Some(AuthorizationId(42)),
        reason: Some("confirm".to_owned()),
        code: Some("confirm_required".to_owned()),
        coverage: ExecutionCoverage::Cooperative,
    };
    assert_eq!(
        serde_json::from_value::<AgentAuthorizeResult>(serde_json::to_value(&auth_res).unwrap())
            .unwrap(),
        auth_res
    );

    let tool_call = fixtures::sample_tool_call_params(
        "codex",
        "ses-1",
        "shell",
        "aws s3 ls",
        ExecutionCoverage::Cooperative,
    );
    assert_eq!(
        serde_json::from_value::<AgentToolCallParams>(serde_json::to_value(&tool_call).unwrap())
            .unwrap(),
        tool_call
    );
    let tool_res = AgentToolCallResult {
        decision: ExecutionDecision::Allow,
        allowed: true,
        reason: None,
        code: None,
        coverage: ExecutionCoverage::Cooperative,
    };
    assert_eq!(
        serde_json::from_value::<AgentToolCallResult>(serde_json::to_value(&tool_res).unwrap())
            .unwrap(),
        tool_res
    );

    let cov_params = ExecutionCoverageParams {
        session_id: Some(ExecutionSessionId::new("ses-1")),
        adapter_id: Some("codex".to_owned()),
        domain: Some(CoverageDomain::ToolCall),
        coverage: Some(ExecutionCoverage::Cooperative),
        reason: Some("hook active".to_owned()),
    };
    assert_eq!(
        serde_json::from_value::<ExecutionCoverageParams>(
            serde_json::to_value(&cov_params).unwrap()
        )
        .unwrap(),
        cov_params
    );
    let cov_res = ExecutionCoverageResult {
        session_id: Some(ExecutionSessionId::new("ses-1")),
        snapshot: Some(SessionCoverageSnapshot::with_uniform(
            ExecutionCoverage::Cooperative,
        )),
        aggregate_coverage: ExecutionCoverage::Cooperative,
    };
    assert_eq!(
        serde_json::from_value::<ExecutionCoverageResult>(serde_json::to_value(&cov_res).unwrap())
            .unwrap(),
        cov_res
    );

    let bridge_req = BridgeRequestFrame::new(
        RpcId::Number(9),
        "tok-abc",
        METHOD_AGENT_TOOL_CALL,
        serde_json::json!({}),
    );
    let bridge_rt: BridgeRequestFrame =
        serde_json::from_value(serde_json::to_value(&bridge_req).unwrap()).unwrap();
    assert_eq!(bridge_rt, bridge_req);

    let bridge_resp = BridgeResponseFrame::ok(RpcId::Number(9), serde_json::json!({"ok": true}));
    let encoded = encode_ndjson_frame(&bridge_resp).unwrap();
    let parsed_resp = parse_bridge_response_line(&encoded).unwrap();
    assert_eq!(parsed_resp, bridge_resp);

    // v1.1 Event payload roundtrip
    let ev = DispatchedEvent {
        seq: 5,
        topic: PluginEventKind::AdapterLifecycleChanged,
        payload: PluginEventPayload::AdapterLifecycleChanged {
            schema_version: 1,
            host_app_id: "headless-workspace-host".to_owned(),
            adapter_id: "codex".to_owned(),
            session_id: Some("ses-1".to_owned()),
            phase: AdapterLifecyclePhase::Registered,
            coverage: ExecutionCoverage::Cooperative,
            detail: None,
        },
    };
    assert_eq!(
        serde_json::from_value::<DispatchedEvent>(serde_json::to_value(&ev).unwrap()).unwrap(),
        ev
    );
}

/// Cross-host policy plugin proving the exact same `ExecutionPluginHandler` negotiates
/// host capabilities (`terminal`/`tab` in Edda vs `workspace`/`agent` in headless hosts)
/// without recompilation.
struct CrossHostGuardPlugin {
    seen_hosts: Vec<(Option<String>, bool, bool)>,
}

impl ExecutionPluginHandler for CrossHostGuardPlugin {
    fn on_initialize(
        &mut self,
        ctx: &PluginContext,
        params: &InitializeParamsV11,
    ) -> Result<InitializeResult, RpcErrorObject> {
        let neg = ctx.negotiated_host();
        self.seen_hosts.push((
            params.host_app_id.clone(),
            neg.supports_terminal && neg.supports_tab,
            neg.supports_workspace && neg.supports_agent,
        ));
        Ok(InitializeResult {
            protocol_version: Some(RPC_PROTOCOL_VERSION_1_1.to_owned()),
            name: Some("CrossHostGuard".to_owned()),
            version: Some("0.1.0".to_owned()),
            capabilities: params.granted_capabilities.clone(),
            policies: vec![ExecutionHookKind::BeforeToolCall.as_str().to_owned()],
        })
    }

    fn on_execution_evaluate(
        &mut self,
        ctx: &PluginContext,
        params: &ExecutionEvaluateParams,
    ) -> Result<ExecutionVerdictResult, RpcErrorObject> {
        let preview = params.request.preview.as_deref().unwrap_or("");
        if preview.contains("terminate-instances") || preview.contains("terraform destroy") {
            let host_tag = ctx.host_app_id().unwrap_or_else(|| "unknown".to_owned());
            return Ok(ExecutionVerdictResult::deny(
                format!("blocked destructive action on host '{host_tag}'"),
                "cross_host_destructive_deny",
            )
            .with_coverage(params.request.observed_coverage));
        }
        if params.request.any_protected && !ctx.has_host_capability(HostCapability::TERMINAL) {
            // Headless workspace host without terminals still validates host snapshot cleanly
            let snap = ctx
                .get_host_snapshot()
                .map_err(|e| RpcErrorObject::internal(e.to_string()))?;
            if snap.any_protected() && preview.contains("deploy") {
                return Ok(ExecutionVerdictResult::confirm(
                    "confirm protected workspace deploy",
                    "workspace_confirm",
                )
                .with_coverage(params.request.observed_coverage));
            }
        }
        Ok(ExecutionVerdictResult::allow().with_coverage(params.request.observed_coverage))
    }
}

#[test]
fn same_execution_plugin_negotiates_edda_and_headless_hosts_and_drives_fake_executor() {
    let mut plugin = CrossHostGuardPlugin {
        seen_hosts: Vec::new(),
    };

    // 1. Edda host (has terminal/tab/group/workspace/agent)
    let mut edda_host = FakeHost::edda_preset();
    let mut adapter = FakeAdapter::claude_code();
    let mut executor = FakeToolExecutor::new().with_seed_resource("ec2:i-0123", "running");

    let destructive_req = adapter.build_tool_request(
        &edda_host,
        ExecutionAction::ToolCall,
        ExecutionHookKind::BeforeToolCall,
        "aws ec2 terminate-instances --instance-ids i-0123",
        true,
    );
    let mut adapted = edda_plugin_sdk::ExecutionPluginAdapter::new(&mut plugin);
    let (verdict_edda, outcome_edda) = adapter
        .mediate_with_plugin(
            &mut edda_host,
            &mut adapted,
            &mut executor,
            &destructive_req,
            ToolInvocation {
                tool_name: "bash",
                args: serde_json::json!({ "resource_id": "ec2:i-0123", "state": "destroyed" }),
                human_confirmed: true, // even if caller tries human_confirmed=true, Deny must NEVER execute!
            },
        )
        .unwrap();
    assert_eq!(verdict_edda.decision, ExecutionDecision::Deny);
    assert!(outcome_edda.was_blocked());
    assert_eq!(
        executor
            .cloud_resources
            .get("ec2:i-0123")
            .map(String::as_str),
        Some("running")
    );
    assert_eq!(edda_host.observed_actions.len(), 1);

    // 2. Headless workspace host (zero terminals/tabs/groups) using the EXACT same plugin instance
    let mut headless_host = FakeHost::headless_workspace_preset();
    let deploy_req = adapter.build_tool_request(
        &headless_host,
        ExecutionAction::ToolCall,
        ExecutionHookKind::BeforeToolCall,
        "deploy service",
        true,
    );
    let verdict_headless = headless_host
        .evaluate_execution_plugin(&mut plugin, &deploy_req)
        .unwrap();
    assert_eq!(verdict_headless.decision, ExecutionDecision::Confirm);
    assert_eq!(verdict_headless.code.as_deref(), Some("workspace_confirm"));

    // Unconfirmed -> blocked; confirmed -> executed
    let unconfirmed = executor.execute_with_decision(
        &deploy_req,
        verdict_headless.decision,
        false,
        "deploy",
        serde_json::json!({ "resource_id": "svc:api", "state": "deployed" }),
    );
    assert!(unconfirmed.was_blocked());
    assert!(!executor.cloud_resources.contains_key("svc:api"));

    let confirmed = executor.execute_with_decision(
        &deploy_req,
        verdict_headless.decision,
        true,
        "deploy",
        serde_json::json!({ "resource_id": "svc:api", "state": "deployed" }),
    );
    assert!(confirmed.was_executed());
    assert_eq!(
        executor.cloud_resources.get("svc:api").map(String::as_str),
        Some("deployed")
    );

    assert_eq!(
        plugin.seen_hosts,
        vec![
            (Some("edda".to_owned()), true, true),
            (Some("headless-workspace-host".to_owned()), false, true),
        ]
    );
}

#[test]
fn adapter_client_rejects_http_and_enforces_token_over_bridge() {
    let http_err = AdapterEndpoint::parse("http://127.0.0.1:8080/hook").unwrap_err();
    assert!(matches!(http_err, ClientError::InvalidConfig(_)));

    let https_err = AdapterEndpoint::parse("https://localhost/hook").unwrap_err();
    assert!(matches!(https_err, ClientError::InvalidConfig(_)));

    let empty_tok =
        AdapterClientConfig::new(AdapterEndpoint::UnixSocket("/tmp/test.sock".into()), "  ")
            .unwrap_err();
    assert!(matches!(empty_tok, ClientError::InvalidConfig(_)));

    // Authenticated stream bridge roundtrip (valid token vs bad token)
    let mut host = FakeHost::headless_workspace_preset();
    let adapter = FakeAdapter::reference_harness();
    let valid_token = "a".repeat(64);
    let client_ok = AdapterClient::new(
        AdapterClientConfig::new(
            AdapterEndpoint::UnixSocket("/tmp/unused-in-call-io.sock".into()),
            valid_token.clone(),
        )
        .unwrap(),
    )
    .unwrap();
    let client_bad = AdapterClient::new(
        AdapterClientConfig::new(
            AdapterEndpoint::UnixSocket("/tmp/unused-in-call-io.sock".into()),
            "wrong-token",
        )
        .unwrap(),
    )
    .unwrap();

    // Bad token fails closed with ERR_CAPABILITY_DENIED
    let (c2h_r, c2h_w) = std::io::pipe().unwrap();
    let (h2c_r, h2c_w) = std::io::pipe().unwrap();
    let bad_err = thread::scope(|scope| {
        let srv = scope.spawn(|| host.serve_bridge_once(&valid_token, c2h_r, h2c_w));
        let res = client_bad.call_io(
            h2c_r,
            c2h_w,
            "agent/register",
            serde_json::to_value(adapter.register_params()).unwrap(),
        );
        srv.join().unwrap().unwrap();
        res.unwrap_err()
    });
    match bad_err {
        ClientError::Remote(err) => assert_eq!(err.code, ERR_CAPABILITY_DENIED),
        other => panic!("expected Remote capability denied error, got {other:?}"),
    }

    // Valid token succeeds
    let (c2h_r, c2h_w) = std::io::pipe().unwrap();
    let (h2c_r, h2c_w) = std::io::pipe().unwrap();
    let reg_raw = thread::scope(|scope| {
        let srv = scope.spawn(|| host.serve_bridge_once(&valid_token, c2h_r, h2c_w));
        let res = client_ok.call_io(
            h2c_r,
            c2h_w,
            "agent/register",
            serde_json::to_value(adapter.register_params()).unwrap(),
        );
        srv.join().unwrap().unwrap();
        res.unwrap()
    });
    let reg_res: AgentRegisterResult = serde_json::from_value(reg_raw).unwrap();
    assert!(reg_res.registered);
    assert_eq!(reg_res.host_app_id, "headless-workspace-host");
    assert_eq!(reg_res.coverage, ExecutionCoverage::Enforced);
    assert!(host.registered_adapters.contains_key("reference-harness"));
}

#[cfg(unix)]
#[test]
fn adapter_client_connects_over_real_unix_domain_socket() {
    use std::os::unix::net::UnixListener;

    let unique = format!(
        "edda-sdk-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    );
    let sock_dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&sock_dir).unwrap();
    let sock_path = sock_dir.join("bridge.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let token = "f".repeat(64);
    let mut host = FakeHost::edda_preset();
    let adapter = FakeAdapter::codex();
    let client = AdapterClient::new(
        AdapterClientConfig::new(
            AdapterEndpoint::UnixSocket(sock_path.clone()),
            token.clone(),
        )
        .unwrap(),
    )
    .unwrap();

    let res = thread::scope(|scope| {
        let srv = scope.spawn(|| {
            let (stream, _) = listener.accept().unwrap();
            let reader = stream.try_clone().unwrap();
            host.serve_bridge_once(&token, reader, stream).unwrap();
        });
        let reg = client.register(&adapter.register_params()).unwrap();
        srv.join().unwrap();
        reg
    });

    assert!(res.registered);
    assert_eq!(res.adapter_id, "codex");
    assert_eq!(res.host_app_id, "edda");

    let _ = std::fs::remove_file(&sock_path);
    let _ = std::fs::remove_dir_all(&sock_dir);
}

#[test]
fn execution_evaluate_method_constant_matches_wire() {
    assert_eq!(METHOD_EXECUTION_EVALUATE, "execution/evaluate");
}
