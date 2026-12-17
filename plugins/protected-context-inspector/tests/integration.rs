use std::collections::BTreeMap;
use std::io::{BufReader, BufWriter, Read, Write};
use std::process::{Command, Stdio};

use edda_plugin_sdk::protocol::{
    CommandLifecyclePhase, ContextGroupSnapshotV1, ContextPaneSnapshotV1, ContextSnapshotV1,
    ContextTabSnapshotV1, ContextWindowSnapshotV1, DispatchedEvent, EffectiveProtection,
    GroupProtectionSummary, IncomingRpcMessage, InitializeParams, JSONRPC_VERSION, PluginEventKind,
    PluginEventPayload, ProtectionOrigin, ProtectionOverride, RPC_PROTOCOL_VERSION, RpcId,
    RpcRequest, RpcResponse, ShellTelemetryCapability, encode_ndjson_frame,
    parse_incoming_rpc_line, read_ndjson_line_bounded,
};

fn write_msg<T: serde::Serialize>(w: &mut BufWriter<impl Write>, msg: &T) {
    let frame = encode_ndjson_frame(msg).unwrap();
    w.write_all(&frame).unwrap();
    w.flush().unwrap();
}

fn read_msg(r: &mut BufReader<impl Read>) -> IncomingRpcMessage {
    let line = read_ndjson_line_bounded(r).unwrap().unwrap();
    parse_incoming_rpc_line(&line).unwrap()
}

#[test]
fn inspector_audits_protected_context_redacted_buffer_and_telemetry() {
    let bin = env!("CARGO_BIN_EXE_protected-context-inspector");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = BufWriter::new(child.stdin.take().unwrap());
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut settings = BTreeMap::new();
    settings.insert("max_buffer_lines".to_owned(), serde_json::json!(40));
    settings.insert("include_unprotected".to_owned(), serde_json::json!(false));

    write_msg(
        &mut stdin,
        &RpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: RpcId::Number(1),
            method: "initialize".to_owned(),
            params: serde_json::to_value(InitializeParams {
                protocol_version: RPC_PROTOCOL_VERSION.to_owned(),
                edda_version: "0.2.0".to_owned(),
                plugin_id: "com.edda.protected-context-inspector".to_owned(),
                granted_capabilities: vec![
                    "context.read".to_owned(),
                    "terminal.read_buffer".to_owned(),
                    "shell.telemetry".to_owned(),
                    "ui.notify".to_owned(),
                    "commands.register".to_owned(),
                ],
                subscribed_events: vec![
                    "tab.protection_changed".to_owned(),
                    "terminal.command_lifecycle".to_owned(),
                ],
                settings,
                locale: "en".to_owned(),
            })
            .unwrap(),
        },
    );
    match read_msg(&mut stdout) {
        IncomingRpcMessage::Response(resp) => assert_eq!(resp.id, RpcId::Number(1)),
        other => panic!("unexpected init response: {other:?}"),
    }
    write_msg(
        &mut stdin,
        &serde_json::json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
    );

    let prot = EffectiveProtection {
        protected: true,
        origin: ProtectionOrigin::GroupDefault,
        override_mode: ProtectionOverride::Inherit,
    };
    let unprot = EffectiveProtection {
        protected: false,
        origin: ProtectionOrigin::None,
        override_mode: ProtectionOverride::Inherit,
    };
    let snap = ContextSnapshotV1 {
        schema_version: 1,
        protection_epoch: 12,
        active_window_id: Some("win:1".to_owned()),
        active_tab_id: Some("win:1:tab:1".to_owned()),
        active_pane_id: Some("win:1:pane:1".to_owned()),
        windows: vec![ContextWindowSnapshotV1 {
            external_id: "win:1".to_owned(),
            window_id: 1,
            is_focused: true,
            active_tab_id: Some("win:1:tab:1".to_owned()),
            groups: vec![ContextGroupSnapshotV1 {
                profile_id: None,
                external_id: "win:1:grp:1".to_owned(),
                window_id: 1,
                group_id: 1,
                name: "Prod".to_owned(),
                default_protected: true,
                protection_summary: GroupProtectionSummary::Full { total_tabs: 1 },
            }],
            tabs: vec![
                ContextTabSnapshotV1 {
                    external_id: "win:1:tab:1".to_owned(),
                    window_id: 1,
                    tab_id: 1,
                    group_id: Some("win:1:grp:1".to_owned()),
                    title: "prod-k8s".to_owned(),
                    is_active: true,
                    protection: prot,
                    active_pane_id: Some("win:1:pane:1".to_owned()),
                    panes: vec![ContextPaneSnapshotV1 {
                        external_id: "win:1:pane:1".to_owned(),
                        window_id: 1,
                        tab_id: 1,
                        pane_id: 1,
                        title: "zsh".to_owned(),
                        cwd: Some("/srv/prod".to_owned()),
                        is_active: true,
                        is_remote: false,
                        shell_capability: ShellTelemetryCapability::TelemetryAndHook,
                        has_running_process: true,
                        protection: prot,
                    }],
                },
                ContextTabSnapshotV1 {
                    external_id: "win:1:tab:2".to_owned(),
                    window_id: 1,
                    tab_id: 2,
                    group_id: None,
                    title: "scratch".to_owned(),
                    is_active: false,
                    protection: unprot,
                    active_pane_id: Some("win:1:pane:2".to_owned()),
                    panes: Vec::new(),
                },
            ],
        }],
    };

    // 1. inspect_protected_tabs
    write_msg(
        &mut stdin,
        &RpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: RpcId::Number(2),
            method: "command.execute".to_owned(),
            params: serde_json::json!({ "command_id": "inspect_protected_tabs", "args": {} }),
        },
    );
    match read_msg(&mut stdout) {
        IncomingRpcMessage::Request(req) => {
            assert_eq!(req.method, "context.get_snapshot");
            write_msg(
                &mut stdin,
                &RpcResponse::ok(req.id, serde_json::to_value(&snap).unwrap()),
            );
        }
        other => panic!("expected context.get_snapshot, got {other:?}"),
    }
    match read_msg(&mut stdout) {
        IncomingRpcMessage::Request(req) => {
            assert_eq!(req.method, "ui.notify");
            write_msg(
                &mut stdin,
                &RpcResponse::ok(req.id, serde_json::json!({ "ok": true })),
            );
        }
        other => panic!("expected ui.notify, got {other:?}"),
    }
    match read_msg(&mut stdout) {
        IncomingRpcMessage::Response(resp) => {
            let val = resp.result.unwrap();
            assert_eq!(val["total_tabs"], serde_json::json!(2));
            assert_eq!(val["protected_tabs"], serde_json::json!(1));
            assert_eq!(val["tabs"].as_array().unwrap().len(), 1);
        }
        other => panic!("expected inspect_protected_tabs response, got {other:?}"),
    }

    // 2. read_redacted_tail
    write_msg(
        &mut stdin,
        &RpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: RpcId::Number(3),
            method: "command.execute".to_owned(),
            params: serde_json::json!({ "command_id": "read_redacted_tail", "args": {} }),
        },
    );
    match read_msg(&mut stdout) {
        IncomingRpcMessage::Request(req) => {
            assert_eq!(req.method, "context.get_snapshot");
            write_msg(
                &mut stdin,
                &RpcResponse::ok(req.id, serde_json::to_value(&snap).unwrap()),
            );
        }
        other => panic!("expected context.get_snapshot, got {other:?}"),
    }
    match read_msg(&mut stdout) {
        IncomingRpcMessage::Request(req) => {
            assert_eq!(req.method, "terminal.read_buffer");
            assert_eq!(req.params["max_lines"], serde_json::json!(40));
            write_msg(
                &mut stdin,
                &RpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "pane_id": "win:1:pane:1",
                        "text": "export API_KEY=[REDACTED]\nstatus ok",
                        "redaction_count": 1
                    }),
                ),
            );
        }
        other => panic!("expected terminal.read_buffer, got {other:?}"),
    }
    match read_msg(&mut stdout) {
        IncomingRpcMessage::Request(req) => {
            assert_eq!(req.method, "ui.notify");
            write_msg(
                &mut stdin,
                &RpcResponse::ok(req.id, serde_json::json!({ "ok": true })),
            );
        }
        other => panic!("expected ui.notify, got {other:?}"),
    }
    match read_msg(&mut stdout) {
        IncomingRpcMessage::Response(resp) => {
            let val = resp.result.unwrap();
            assert_eq!(val["redaction_count"], serde_json::json!(1));
            assert_eq!(val["lines_read"], serde_json::json!(2));
        }
        other => panic!("expected read_redacted_tail response, got {other:?}"),
    }

    // 3. event.emit + recent_telemetry
    write_msg(
        &mut stdin,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "method": "event.emit",
            "params": DispatchedEvent {
                seq: 1,
                topic: PluginEventKind::TerminalCommandLifecycle,
                payload: PluginEventPayload::TerminalCommandLifecycle {
                    schema_version: 1,
                    pane_id: "win:1:pane:1".to_owned(),
                    phase: CommandLifecyclePhase::Finished,
                    shell_kind: Some("zsh".to_owned()),
                    command_preview: Some("kubectl get pods".to_owned()),
                    exit_code: Some(0),
                    duration_ms: Some(120),
                },
            }
        }),
    );
    write_msg(
        &mut stdin,
        &RpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: RpcId::Number(4),
            method: "command.execute".to_owned(),
            params: serde_json::json!({ "command_id": "recent_telemetry", "args": {} }),
        },
    );
    match read_msg(&mut stdout) {
        IncomingRpcMessage::Response(resp) => {
            let val = resp.result.unwrap();
            assert_eq!(val["count"], serde_json::json!(1));
        }
        other => panic!("expected recent_telemetry response, got {other:?}"),
    }

    // 4. shutdown
    write_msg(
        &mut stdin,
        &RpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: RpcId::Number(5),
            method: "shutdown".to_owned(),
            params: serde_json::json!({}),
        },
    );
    match read_msg(&mut stdout) {
        IncomingRpcMessage::Response(resp) => assert_eq!(resp.id, RpcId::Number(5)),
        other => panic!("expected shutdown response, got {other:?}"),
    }

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
}
