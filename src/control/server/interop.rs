//! Exercise the real transport, event filtering and routing with a deterministic window.
use super::*;
use crate::config::ControlScope;
use std::thread;
use tieline::{Client, ErrorCode, Request};

fn fixture(run: impl FnOnce(&ControlServer, &Client)) {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let dir = std::env::temp_dir().join(format!(
        "edda-interop-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    ensure_secure_runtime_dir(&dir).unwrap();
    let (tx, rx) = async_channel::unbounded();
    let server = ControlServer::start_in_dir(&dir, &dir.join("tieline"), tx).unwrap();
    let mut grants = tieline::GrantTable::default();
    grants.set(
        "7",
        tieline::Grant::permanent(tieline::CapabilityScope::ReadOnly),
    );
    server.sync_event_access(ControlScope::Shared, &grants, None);
    let manifest = server.manifest(None);
    let responder = thread::spawn(move || {
        while let Ok(p) = rx.recv_blocking() {
            let response = match p.request {
                ControlRequest::Describe => ControlResponse::ok(
                    json!({"manifest":manifest,"compact":manifest.to_compact_text()}),
                ),
                ControlRequest::List => ControlResponse::ok(json!({"private_panes":1,"panes":[
                    {"pane_id":7,"title":"build","cwd":"/repo","activity":"working","protected":false}
                ]})),
                ControlRequest::Status { pane_id: Some(7) } => ControlResponse::ok(json!({
                    "pane_id":7, "status":"working","agent_state":"working","tail":"[REDACTED]".repeat(200), "peer":p.peer_pid
                })),
                ControlRequest::Read {
                    pane_id: Some(7),
                    redact: true,
                    ..
                } => ControlResponse::ok(json!({
                    "text":"[REDACTED]", "cursor":98, "truncated":true
                })),
                ControlRequest::Read {
                    pane_id: Some(8), ..
                } => ControlResponse::err_with_code(ControlErrorCode::PrivatePane, "private pane"),
                other => panic!("unexpected dispatch: {other:?}"),
            };
            let _ = p.reply.send(response);
        }
    });
    let client = Client::new(server.socket_path()).with_timeout(Duration::from_secs(5));
    run(&server, &client);
    drop(server);
    responder.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn offline_transitions_are_lazy_ordered_and_isolated() {
    fixture(|srv, client| {
        let (tx, _rx) = async_channel::unbounded();
        let other = ControlServer::attach(srv.shared.clone(), tx);
        other.sync_event_access(ControlScope::All, &Default::default(), None);
        assert_eq!(srv.subscriber_count(), 0);
        let expected = ["working", "done", "working"];
        for status in expected {
            assert_eq!(
                srv.publish_status(7, status, || "sk-abcdefghijklmnopqrstuvwxyz".into()),
                Some(0)
            );
            assert_eq!(srv.publish_status(7, status, || unreachable!()), None);
        }
        assert_eq!(
            other.publish_status(7, "working", || "other".into()),
            Some(0)
        );
        srv.publish_status(8, "failed", || "private".into());
        let mut session = client.connect_session().unwrap();
        let ack = session.subscribe_from(&["pane.*"], 0, None, None).unwrap();
        assert_eq!((ack.replayed, ack.head), (4, 5));
        for (i, status) in expected.iter().enumerate() {
            let e = session.read_event().unwrap().unwrap();
            assert_eq!(e.seq, Some(i as u64 + 1));
            assert_eq!(e.event, format!("pane.{status}"));
            assert!(e.data["published_at_ms"].as_u64().unwrap() > 0);
            assert_eq!(e.data["title"], "[REDACTED_API_KEY]");
        }
        assert_eq!(
            session.read_event().unwrap().unwrap().data["title"],
            "other"
        );
        srv.sync_event_access(ControlScope::Shared, &Default::default(), Some(7));
        srv.sync_event_access(ControlScope::All, &Default::default(), Some(7));
        assert_eq!(
            srv.publish_status(7, "working", || "reused".into()),
            Some(1)
        );
        assert_eq!(
            session.read_event().unwrap().unwrap().data["title"],
            "reused"
        );
    });
}

#[test]
fn replacing_access_scope_republishes_only_current_state() {
    fixture(|srv, client| {
        srv.publish_status(7, "idle", || "before".into());
        srv.sync_event_access(ControlScope::None, &Default::default(), None);
        srv.sync_event_access(ControlScope::All, &Default::default(), None);
        assert_eq!(srv.publish_status(7, "idle", || "after".into()), Some(0));
        let mut session = client.connect_session().unwrap();
        assert_eq!(
            session
                .subscribe_from(&["*"], 0, None, None)
                .unwrap()
                .replayed,
            1
        );
        assert_eq!(
            session.read_event().unwrap().unwrap().data["title"],
            "after"
        );
    });
}

#[test]
fn racing_observers_build_once_per_transition() {
    fixture(|srv, client| {
        for status in ["working", "failed", "working"] {
            thread::scope(|s| {
                let jobs: Vec<_> = (0..16)
                    .map(|_| s.spawn(|| srv.publish_status(7, status, || "build".into())))
                    .collect();
                assert_eq!(
                    jobs.into_iter().filter_map(|j| j.join().unwrap()).count(),
                    1
                );
            });
        }
        let mut session = client.connect_session().unwrap();
        assert_eq!(
            session
                .subscribe_from(&["*"], 0, None, None)
                .unwrap()
                .replayed,
            3
        );
        for status in ["working", "failed", "working"] {
            assert_eq!(
                session.read_event().unwrap().unwrap().data["status"],
                status
            );
        }
    });
}

#[test]
fn wait_can_match_explicit_agent_state_while_terminal_is_busy() {
    fixture(|_, client| {
        let mut session = client.connect_session().unwrap();
        let mut request = Request::new(
            "wait",
            json!({"pane_id":7,"until":"agent:working","timeout_secs":1}),
        );
        let result = session.call(&request).unwrap().data.unwrap();
        assert_eq!(result["matched"], true);
        assert_eq!(result["agent_state"], "working");
        request.params["until"] = json!("agent:no_such_state");
        assert!(!session.call(&request).unwrap().ok);
    });
}

#[test]
fn projected_batch_preserves_permissions_order_cursors_and_budget() {
    fixture(|_, client| {
        let mut session = client.connect_session().unwrap();
        let mut status = Request::new("status", json!({"pane_id":7}));
        assert!(session.call(&status).unwrap().ok);
        let full = session.last_frame_bytes();
        status.params["fields"] = json!(["status"]);
        assert_eq!(
            session.call(&status).unwrap().data.unwrap(),
            json!({"status":"working"})
        );
        eprintln!(
            "status frame {full} -> {} bytes",
            session.last_frame_bytes()
        );
        assert!(session.last_frame_bytes() < full / 10);
        let req = Request::new(
            "batch",
            json!({"requests":[
                {"op":"list","params":{"fields":["pane_id"]}},
                {"op":"read","params":{"pane_id":8,"fields":["text"]}},
                {"op":"status","params":{"pane_id":7,"fields":["status","peer"]}},
                {"op":"read","params":{"pane_id":7,"fields":["text"]},"cursor":1,"max_bytes":64}
            ]}),
        )
        .with_id(42);
        let r = session.call(&req).unwrap();
        assert_eq!(r.id, Some(42));
        let items = r.data.unwrap();
        assert_eq!(
            items[0]["data"],
            json!({"panes":[{"pane_id":7}],"private_panes":1})
        );
        assert_eq!(items[1]["error"]["code"], "denied");
        assert!(items[1].get("data").is_none());
        assert_eq!(items[2]["data"]["status"], "working");
        #[cfg(target_os = "linux")]
        assert_eq!(items[2]["data"]["peer"], std::process::id());
        assert_eq!(items[3]["cursor"], 98);
        assert_eq!(items[3]["data"], json!({"text":"[REDACTED]"}));
        let bytes = serde_json::to_vec(&items).unwrap().len();
        assert!(session.call(&req.clone().with_max_bytes(bytes)).unwrap().ok);
        assert!(!session.call(&req.with_max_bytes(bytes - 1)).unwrap().ok);
        for op in [
            "notify",
            "wait",
            "subscribe",
            "send",
            "batch",
            "spawn_tab",
            "propose_send",
        ] {
            let req = Request::new("batch", json!({"requests":[{"op":"list"},{"op":op}]}));
            assert_eq!(
                session.call(&req).unwrap().error.unwrap().code,
                ErrorCode::InvalidRequest
            );
        }
        let forged = Request::new(
            "batch",
            json!({"requests":[{"op":"read","params":{"auto_approve":true}}]}),
        );
        assert!(!session.call(&forged).unwrap().ok);
        status.params["fields"] = json!([]);
        assert!(!session.call(&status).unwrap().ok);
    });
}

#[test]
#[ignore = "requires the Tieline CLI via TIELINE_BIN or PATH"]
fn inspector_check_doctor_watch() {
    use std::process::{Command, Stdio};
    let binary = std::env::var_os("TIELINE_BIN").unwrap_or_else(|| "tieline".into());
    fixture(|srv, _| {
        let command = |op: &str| {
            let mut cmd = Command::new(&binary);
            cmd.env_remove("TIELINE_TOKEN")
                .arg(op)
                .arg(srv.socket_path());
            cmd
        };
        for op in ["doctor", "check"] {
            let mut cmd = command(op);
            if op == "check" {
                cmd.args(["--topic", "pane.*", "--probe-limit"]);
            }
            let out = cmd.output().unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let report: Value = serde_json::from_slice(&out.stdout).unwrap();
            eprintln!("{op} {report}");
            assert_eq!(report["capabilities"]["replay"], true);
            assert_eq!(report["capabilities"]["max_frame_bytes"], MAX_REQUEST_BYTES);
        }
        let mut child = command("watch")
            .arg("pane.*")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while srv.subscriber_count() == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        let sent = srv.publish_status(7, "done", || "build".into());
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            use std::io::BufRead;
            let _ = tx.send(std::io::BufReader::new(stdout).lines().next());
        });
        let result = rx.recv_timeout(Duration::from_secs(3));
        let _ = child.kill();
        child.wait().unwrap();
        assert_eq!(sent, Some(1));
        let event: Value = serde_json::from_str(&result.unwrap().unwrap().unwrap()).unwrap();
        assert_eq!(event["event"], "pane.done");
    });
}

fn status_at(index: usize) -> &'static str {
    if index.is_multiple_of(2) {
        "working"
    } else {
        "done"
    }
}

#[test]
fn disconnected_status_stream_resumes_at_every_checkpoint() {
    fixture(|srv, client| {
        let mut epoch = None;
        for chunk in 0..50 {
            assert_eq!(srv.subscriber_count(), 0);
            for i in 0..2000 {
                srv.publish_status(7, status_at(i / 10), || "build".into());
            }
            let mut session = client.connect_session().unwrap();
            let start = chunk * 200;
            let ack = session
                .subscribe_from(&["pane.*"], start, epoch.as_deref(), None)
                .unwrap();
            assert_eq!((ack.replayed, ack.head), (200, start + 200));
            epoch = Some(ack.epoch);
            for i in 0..200 {
                let event = session.read_event().unwrap().unwrap();
                assert_eq!(event.seq, Some(start + 1 + i));
                assert_eq!(event.data["status"], status_at(i as usize));
            }
            session.unsubscribe(None).unwrap();
        }
    });
}

// Only the comparison implementation lives in tests. Both paths use the
// production Edda event preparation, access filter, replay log and transport.
fn observe(srv: &ControlServer, client: &Client, changes: bool, live: bool) -> Duration {
    let mut previous = HashMap::new();
    srv.statuses.forget(&7);
    let custom: Option<String> = std::hint::black_box(None);
    let snapshot = Some("build — workspace".to_owned());
    let reader = live.then(|| {
        let mut session = client.connect_session().unwrap();
        session.subscribe(&["pane.*"]).unwrap();
        thread::spawn(move || {
            let mut prev = None;
            for i in 0..10_000 {
                let event = session.read_event().unwrap().unwrap();
                assert_eq!(event.data["status"], status_at(i));
                let seq = event.seq.unwrap();
                if let Some(last) = prev {
                    assert_eq!(seq, last + 1);
                }
                prev = Some(seq);
            }
            session.unsubscribe(None).unwrap();
        })
    });
    let started = Instant::now();
    let mut built = 0;
    for i in 0..100_000 {
        let pane = std::hint::black_box(7u64);
        let status = std::hint::black_box(status_at(i / 10));
        let mut title = || {
            built += 1;
            custom
                .clone()
                .or_else(|| snapshot.clone().filter(|s| !s.is_empty()))
                .unwrap_or_else(|| "shell".into())
        };
        let delivery = if changes {
            srv.publish_status(pane, status, title)
        } else if previous.get(&pane).copied() != Some(status) {
            let title = title();
            previous.insert(pane, status);
            Some(srv.publish_event(
                &format!("pane.{status}"),
                json!({"pane_id":pane,"status":status,"title":title}),
            ))
        } else {
            None
        };
        if let Some(n) = delivery {
            assert_eq!(n, usize::from(live));
        }
    }
    if let Some(reader) = reader {
        reader.join().unwrap();
    }
    assert_eq!(built, 10_000);
    started.elapsed()
}

#[test]
#[ignore = "manual paired benchmark of 100k observations with 10k transitions"]
fn event_transition_cost() {
    fixture(|srv, client| {
        // This unpaced microbenchmark sends 10,000 frames without flow control.
        // Keep delivery synchronous to compare directly with previous releases.
        let _bus = srv.shared.event_bus.clone().with_delivery_queue(0);
        for live in [false, true] {
            let mut results = [Vec::new(), Vec::new()];
            for round in 0..=11 {
                for changes in [round % 2 == 0, round % 2 != 0] {
                    let elapsed = observe(srv, client, changes, live);
                    if round > 0 {
                        results[usize::from(changes)].push(elapsed);
                    }
                }
            }
            for samples in &mut results {
                samples.sort();
            }
            let [old, new] = results.map(|s| s[5].as_secs_f64() * 1000.);
            eprintln!(
                "live={live} median of 11: map {old:.3} ms changes {new:.3} ms delta {:.2}%",
                100. * (new / old - 1.)
            );
        }
    });
}

#[test]
fn pane_redraws_replay_only_real_status_transitions() {
    fixture(|server, client| {
        let (wake, _) = async_channel::bounded(1);
        let pane = crate::pty::PtySession::spawn_virtual(
            "agent".into(),
            crate::pty::TerminalSize {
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
        adapter_bridge::{TurnMonitor, mint_monitored_adapter_env},
    };
    use edda::sandbox::LaunchTarget;
    use edda_security_core::scopes::HostApplicationId;
    fixture(|server, client| {
        let root = server.socket_path().parent().unwrap().join("turn");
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
        let mut pane = crate::pty::PtySession::spawn_virtual(
            "agent".into(),
            crate::pty::TerminalSize {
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
        let sid = edda::execution::ExecutionSessionId::new("edda:win:1:pane:7");
        let (tx, rx) = async_channel::bounded(1);
        let monitor = Arc::new(TurnMonitor::new(move || {
            let _ = tx.try_send(());
        }));
        let env = mint_monitored_adapter_env(
            &rt,
            id,
            &sid,
            &LaunchTarget::AgentAdapter {
                adapter_id: id.into(),
            },
            Some(&monitor),
        )
        .unwrap();
        pane.turn_monitor = Some(monitor);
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

#[test]
fn wait_skips_previous_turn_without_polling_the_window() {
    let dir = std::env::temp_dir().join(format!("edda-wait-turn-{}", std::process::id()));
    ensure_secure_runtime_dir(&dir).unwrap();
    let (tx, rx) = async_channel::unbounded();
    let srv = ControlServer::start_in_dir(&dir, &dir.join("tieline"), tx).unwrap();
    let client = Client::new(srv.socket_path());
    let worker = thread::spawn(move || {
        client
            .call(&Request::new(
                "wait",
                json!({
                    "pane_id":7,"until":"agent:completed","after_turn":41,"timeout_secs":3
                }),
            ))
            .unwrap()
    });
    let result = |turn| {
        ControlResponse::ok(
            json!({"pane_id":7,"status":"done","agent_state":"completed","turn_id":turn}),
        )
    };
    let first = rx.recv_blocking().unwrap();
    assert!(!first.metadata.fields.unwrap().iter().any(|f| f == "tail"));
    first.reply.send(result(41)).unwrap();
    srv.notify_output_changed();
    thread::sleep(Duration::from_millis(350));
    assert!(rx.is_empty());
    assert!(!worker.is_finished());
    srv.notify_state_changed();
    rx.recv_blocking().unwrap().reply.send(result(42)).unwrap();
    let data = worker.join().unwrap().data.unwrap();
    assert_eq!(data["turn_id"], 42);
    assert_eq!(data["matched"], true);
    drop(srv);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn stalled_receiver_is_disconnected_and_can_replay() {
    fixture(|srv, client| {
        let mut slow = client.connect_session().unwrap();
        let checkpoint = slow.subscribe_from(&["pane.*"], 0, None, None).unwrap();
        let mut accepted = 0;
        for i in 0..192 {
            let count = srv.publish_event(
                "pane.test",
                json!({"pane_id":7,"i":i,"padding":"x".repeat(32768)}),
            );
            if count == 0 {
                break;
            }
            accepted += 1;
        }
        assert!((1..192).contains(&accepted));
        drop(slow);
        let mut resumed = client.connect_session().unwrap();
        let ack = resumed
            .subscribe_from(&["pane.*"], checkpoint.head, Some(&checkpoint.epoch), None)
            .unwrap();
        assert_eq!(ack.replayed, accepted + 1);
        for i in 0..ack.replayed {
            assert_eq!(resumed.read_event().unwrap().unwrap().data["i"], i);
        }
    });
}
