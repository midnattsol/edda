//! Integration with the terminal observer and the authenticated adapter bridge.
use super::*;
use edda_app_host as edda;

#[test]
fn pane_redraws_replay_only_real_status_transitions() {
    fixture(|server, client| {
        let (wake, _) = async_channel::bounded(1);
        let pane = edda_terminal_core::pty::PtySession::spawn_virtual(
            "agent".into(),
            edda_terminal_core::pty::TerminalSize {
                cols: 80,
                rows: 8,
                cell_w: 8,
                cell_h: 16,
            },
            8,
            Box::new(std::io::sink()),
            wake,
        )
        .unwrap();
        pane.feed_output(b"\x1b]133;C\x07");
        for screen in [
            "thinking (esc to cancel)\r\n? for shortcuts",
            "? for shortcuts",
            "? for shortcuts",
            "thinking (esc to cancel)\r\n? for shortcuts",
        ] {
            pane.feed_output(format!("\x1b[2J\x1b[H{screen}").as_bytes());
            let status = pane.live_status(Some(&pane.snapshot())).as_str();
            server.publish_status(7, status, || "agent".into());
        }
        let mut session = client.connect_session().unwrap();
        let ack = session.subscribe_from(&["pane.*"], 0, None, None).unwrap();
        assert_eq!(ack.replayed, 3);
        for expected in ["working", "needs_input", "working"] {
            let event = session.read_event().unwrap().unwrap();
            assert_eq!(event.event, format!("pane.{expected}"));
            assert_eq!(event.data["status"], expected);
        }
    });
}

#[test]
fn scoped_turns_reach_pane_and_tieline_without_terminal_output() {
    check_adapter_turns(
        "claude-code",
        &[
            ("SessionStart", "ready", "needs_input"),
            ("UserPromptSubmit", "working", "working"),
            ("PermissionRequest", "blocked", "needs_input"),
            ("Notification", "waiting", "needs_input"),
            ("PostToolUse", "working", "working"),
            ("Stop", "completed", "done"),
            ("UserPromptSubmit", "working", "working"),
            ("SessionEnd", "closed", "idle"),
        ],
    );
    for (name, start, finish) in [
        ("antigravity", "PreInvocation", "Stop"),
        ("gemini-cli", "BeforeAgent", "AfterAgent"),
        ("codex", "UserPromptSubmit", "Stop"),
    ] {
        check_adapter_turns(
            name,
            &[
                ("SessionStart", "ready", "needs_input"),
                (start, "working", "working"),
                (finish, "completed", "done"),
            ],
        );
    }
}

fn check_adapter_turns(name: &str, steps: &[(&str, &str, &str)]) {
    use edda::plugin_host::{
        self as host,
        adapter_bridge::{TurnMonitor, prepare_adapter_env},
    };
    use edda::sandbox::LaunchTarget;
    use edda_security_core::scopes::HostApplicationId;
    fixture(|server, client| {
        let profile = tempfile::Builder::new().prefix("p").tempdir().unwrap();
        let root = profile.path().to_path_buf();
        let cfg = host::HostAppConfig::isolated_in(
            &root,
            HostApplicationId::new("turn-test"),
            "Turn Test",
            vec!["agent".into()],
        );
        let plugins = Arc::new(host::PluginHost::with_app_config(cfg.clone()));
        let audit = edda::audit::AuditConfig::new(cfg.audit_dir(), cfg.app_id.clone());
        let rt = edda::security_runtime::ProductionSecurityRuntime::new_isolated(
            plugins.execution_coordinator(),
            cfg,
            audit,
            edda::fs_mediation::FsPolicyConfig {
                allowed_roots: vec![root],
                ..Default::default()
            },
            Arc::new(edda::credential_broker::InMemorySecretStore::new()),
        )
        .unwrap();
        host::bind_bridge_context_for_runtime(
            &rt,
            Arc::new(host::EddaBridgeContext::for_runtime_with_plugin_host(
                &rt, plugins,
            )),
        );
        let (wake, _) = async_channel::bounded(1);
        let mut pane = edda_terminal_core::pty::PtySession::spawn_virtual(
            "agent".into(),
            edda_terminal_core::pty::TerminalSize {
                cols: 80,
                rows: 8,
                cell_w: 8,
                cell_h: 16,
            },
            8,
            Box::new(std::io::sink()),
            wake,
        )
        .unwrap();
        pane.feed_output(b"\x1b]133;C\x07? for shortcuts");
        let adapter = format!("com.edda.adapter.{name}");
        let id = adapter.as_str();
        host::register_consented_adapter_for_runtime(&rt, id);
        let sid = edda_security_core::execution::ExecutionSessionId::new("edda:win:1:pane:7");
        let (tx, rx) = async_channel::bounded(1);
        let monitor = Arc::new(TurnMonitor::new(move || {
            let _ = tx.try_send(());
        }));
        let prepared = prepare_adapter_env(
            &rt,
            id,
            &sid,
            &LaunchTarget::AgentAdapter {
                adapter_id: id.into(),
            },
            Some(&monitor),
        )
        .unwrap()
        .expect("consented adapter");
        pane.turn_monitor = Some(monitor);
        prepared.activation.activate();
        let env = prepared.variables;
        let endpoint = &rt.adapter_bridge_state().unwrap().endpoint;
        let token = &env
            .iter()
            .find(|(k, _)| k == "EDDA_ADAPTER_TOKEN")
            .unwrap()
            .1;
        let send = |session: &str, state: &str| {
            host::AdapterBridgeClient::call(
                endpoint,
                token,
                "agent/turn",
                json!({"adapter_id":id,"session_id":session,"state":state}),
                Duration::from_secs(2),
            )
        };
        assert!(send("edda:win:1:pane:8", "completed").is_err());
        assert!(send(sid.as_str(), "unexpected").is_err());
        assert!(rx.is_empty());
        let mut subscriber = client.connect_session().unwrap();
        subscriber
            .subscribe_from(&["pane.*"], 0, None, None)
            .unwrap();
        let mut expected_turn = 0;
        for &(hook, state, status) in steps {
            if let Some(dir) = std::env::var_os("EDDA_TEST_ADAPTER_DIR") {
                use std::io::Write;
                use std::process::{Command, Stdio};
                let run_hook = |payload: serde_json::Value| {
                    let mut child = Command::new(std::path::PathBuf::from(&dir).join(format!(
                        "edda-adapter-{name}{}",
                        std::env::consts::EXE_SUFFIX
                    )))
                    .arg("turn-hook")
                    .envs(env.iter().cloned())
                    .stdin(Stdio::piped())
                    .spawn()
                    .unwrap();
                    writeln!(child.stdin.take().unwrap(), "{}", payload).unwrap();
                    assert!(child.wait().unwrap().success());
                };
                if name == "antigravity" {
                    run_hook(
                        json!({"hookEventName":"Stop","conversationId":"child","rootConversationId":"parent"}),
                    );
                    assert!(rx.is_empty());
                    run_hook(
                        json!({"hookEventName":hook,"conversationId":"parent","rootConversationId":"parent"}),
                    );
                } else {
                    run_hook(json!({"hook_event_name":hook,"notification_type":"idle_prompt"}));
                }
            } else {
                assert_eq!(send(sid.as_str(), state).unwrap()["recorded"], true);
            }
            rx.try_recv().expect("turn should wake the UI");
            let (live, turn, turn_id) = pane.control_status(Some(&pane.snapshot()));
            assert_eq!(live, status);
            assert_eq!(serde_json::to_value(turn).unwrap(), state);
            assert!(
                server
                    .publish_pane_state(7, live, turn, turn_id, || "agent".into())
                    .is_some()
            );
            assert!(
                server
                    .publish_pane_state(7, live, turn, turn_id, || unreachable!())
                    .is_none()
            );
            let event = subscriber.read_event().unwrap().unwrap();
            assert_eq!(event.event, format!("pane.{status}"));
            assert_eq!(event.data["agent_state"], state);
            assert_eq!(event.data["turn_id"], turn_id);
            if matches!(hook, "UserPromptSubmit" | "BeforeAgent" | "PreInvocation") {
                expected_turn += 1;
            }
            assert_eq!(turn_id, expected_turn, "{name} {hook}");
        }
        drop(pane);
        assert_eq!(send(sid.as_str(), "working").unwrap()["recorded"], false);
        host::stop_adapter_bridge_for_runtime(&rt);
    });
}
