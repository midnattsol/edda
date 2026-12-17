use std::collections::BTreeMap;
use std::io::{BufReader, BufWriter, Read, Write};
use std::process::{Command, Stdio};

use edda_plugin_sdk::protocol::{
    ContextSnapshotV1, ContextTabSnapshotV1, ContextWindowSnapshotV1, DispatchedEvent,
    EffectiveProtection, IncomingRpcMessage, InitializeParams, JSONRPC_VERSION, PluginEventKind,
    PluginEventPayload, ProtectionOrigin, ProtectionOverride, RPC_PROTOCOL_VERSION, RpcId,
    RpcRequest, RpcResponse, encode_ndjson_frame, parse_incoming_rpc_line,
    read_ndjson_line_bounded,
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
fn hello_edda_binary_executes_greet_and_protection_event() {
    let bin = env!("CARGO_BIN_EXE_hello-edda");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = BufWriter::new(child.stdin.take().unwrap());
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    // 1. initialize -> initialized
    let mut settings = BTreeMap::new();
    settings.insert(
        "notify_on_protection_change".to_owned(),
        serde_json::json!(true),
    );
    write_msg(
        &mut stdin,
        &RpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: RpcId::Number(1),
            method: "initialize".to_owned(),
            params: serde_json::to_value(InitializeParams {
                protocol_version: RPC_PROTOCOL_VERSION.to_owned(),
                edda_version: "0.2.0".to_owned(),
                plugin_id: "com.edda.hello-edda".to_owned(),
                granted_capabilities: vec![
                    "context.read".to_owned(),
                    "ui.notify".to_owned(),
                    "commands.register".to_owned(),
                ],
                subscribed_events: vec!["tab.protection_changed".to_owned()],
                settings,
                locale: "en".to_owned(),
            })
            .unwrap(),
        },
    );
    match read_msg(&mut stdout) {
        IncomingRpcMessage::Response(resp) => assert_eq!(resp.id, RpcId::Number(1)),
        other => panic!("unexpected init message: {other:?}"),
    }
    write_msg(
        &mut stdin,
        &serde_json::json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
    );

    // 2. command.execute("greet")
    write_msg(
        &mut stdin,
        &RpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: RpcId::Number(2),
            method: "command.execute".to_owned(),
            params: serde_json::json!({ "command_id": "greet", "args": {} }),
        },
    );

    let prot = EffectiveProtection {
        protected: true,
        origin: ProtectionOrigin::TabOverride,
        override_mode: ProtectionOverride::Protected,
    };

    match read_msg(&mut stdout) {
        IncomingRpcMessage::Request(req) => {
            assert_eq!(req.method, "context.get_snapshot");
            let snap = ContextSnapshotV1 {
                schema_version: 1,
                protection_epoch: 5,
                active_window_id: Some("win:1".to_owned()),
                active_tab_id: Some("win:1:tab:1".to_owned()),
                active_pane_id: Some("win:1:pane:1".to_owned()),
                windows: vec![ContextWindowSnapshotV1 {
                    external_id: "win:1".to_owned(),
                    window_id: 1,
                    is_focused: true,
                    active_tab_id: Some("win:1:tab:1".to_owned()),
                    tabs: vec![ContextTabSnapshotV1 {
                        external_id: "win:1:tab:1".to_owned(),
                        window_id: 1,
                        tab_id: 1,
                        group_id: None,
                        title: "prod-ssh".to_owned(),
                        is_active: true,
                        protection: prot,
                        active_pane_id: Some("win:1:pane:1".to_owned()),
                        panes: Vec::new(),
                    }],
                    groups: Vec::new(),
                }],
            };
            write_msg(
                &mut stdin,
                &RpcResponse::ok(req.id, serde_json::to_value(snap).unwrap()),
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
            assert_eq!(resp.id, RpcId::Number(2));
            let val = resp.result.unwrap();
            assert_eq!(val["protected"], serde_json::json!(true));
            assert!(
                val["summary"]
                    .as_str()
                    .unwrap()
                    .contains("Protected mode active")
            );
        }
        other => panic!("expected command response, got {other:?}"),
    }

    // 3. event.emit("tab.protection_changed") triggers ui.notify
    write_msg(
        &mut stdin,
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
                    old: EffectiveProtection {
                        protected: false,
                        origin: ProtectionOrigin::None,
                        override_mode: ProtectionOverride::Inherit,
                    },
                    new: prot,
                    origin: ProtectionOrigin::TabOverride,
                },
            }
        }),
    );

    match read_msg(&mut stdout) {
        IncomingRpcMessage::Request(req) => {
            assert_eq!(req.method, "ui.notify");
            write_msg(
                &mut stdin,
                &RpcResponse::ok(req.id, serde_json::json!({ "ok": true })),
            );
        }
        other => panic!("expected event ui.notify, got {other:?}"),
    }

    // 4. shutdown
    write_msg(
        &mut stdin,
        &RpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: RpcId::Number(3),
            method: "shutdown".to_owned(),
            params: serde_json::json!({}),
        },
    );
    match read_msg(&mut stdout) {
        IncomingRpcMessage::Response(resp) => assert_eq!(resp.id, RpcId::Number(3)),
        other => panic!("expected shutdown response, got {other:?}"),
    }

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
}
