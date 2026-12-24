use super::*;
use edda::audit::{AuditEventKind, AuditLog};
use edda::execution::aggregate_coverage_headline;
use edda::process_supervision::{ProcessSupervisor, ProcessTransport, SupervisionError};
use edda::sandbox::net::{AllowedEndpoint, LocalBrokerProxy, NetMediator, NetworkMode};
use edda::sandbox::{ExecutionSandbox, SandboxError, SandboxLevel, SandboxPolicy};
use std::io::Read;
use std::net::{SocketAddr, TcpListener};

fn spawn_offline_echo_server() -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local echo");
    let addr = listener.local_addr().expect("echo addr");
    let handle = thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf) {
                let _ = s.write_all(&buf[..n]);
            }
        }
    });
    (addr, handle)
}

fn write_daemon_json(stream: &mut UnixStream, value: &serde_json::Value) {
    let payload = serde_json::to_vec(value).expect("serialize daemon json");
    let len = u32::try_from(payload.len()).expect("len u32");
    let mut hdr = [0u8; 5];
    hdr[..4].copy_from_slice(&len.to_le_bytes());
    hdr[4] = 1;
    stream.write_all(&hdr).expect("write daemon hdr");
    stream.write_all(&payload).expect("write daemon payload");
    stream.flush().expect("flush daemon");
}

fn read_daemon_json(stream: &mut UnixStream) -> serde_json::Value {
    loop {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).expect("read daemon hdr");
        let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let tag = hdr[4];
        let mut buf = vec![0u8; len];
        if len > 0 {
            stream.read_exact(&mut buf).expect("read daemon body");
        }
        if tag == 1 {
            return serde_json::from_slice(&buf).expect("parse daemon json");
        }
    }
}

/// Scenario B: Real OS-sandboxed PTY (`openpty` + `pre_exec` Landlock/seccomp) & real `edda daemon` PTY.
#[test]
fn scenario_b_real_sandboxed_pty_and_daemon_pty() {
    use edda::sandbox::linux::{PtyInitialSize, spawn_pty_command};

    let env = IsolatedEddaEnv::new("scen-b");
    let allowed_dir = env.root.path().join("workspace");
    let forbidden_dir = env.root.path().join("forbidden");
    std::fs::create_dir_all(&allowed_dir).expect("mkdir allowed");
    std::fs::create_dir_all(&forbidden_dir).expect("mkdir forbidden");
    std::fs::write(forbidden_dir.join("secret.txt"), "top-secret").expect("write forbidden");

    let sb = ExecutionSandbox::new("edda");
    let caps = sb.probe_capabilities();

    // 1. Strict refusal when mandatory capabilities cannot be satisfied (WSL or missing netns).
    let mut wsl_policy = SandboxPolicy::strict_offline_workspace(allowed_dir.clone());
    wsl_policy.level = SandboxLevel::Strict;
    wsl_policy.target_is_wsl_guest = true;
    let wsl_err = sb
        .prepare_launch_plan(
            ExecutionSessionId::new("ses-wsl-strict"),
            LaunchTarget::UserShell,
            wsl_policy,
        )
        .unwrap_err();
    assert!(matches!(
        wsl_err,
        SandboxError::StrictRequirementsUnavailable { .. }
    ));

    // 2. Real Landlock-confined interactive PTY (when Landlock + seccomp + python3 are available).
    if caps.landlock.is_supported()
        && caps.seccomp_bpf.is_supported()
        && Path::new("/usr/bin/python3").exists()
    {
        let (echo_addr, _echo_handle) = spawn_offline_echo_server();
        let mut policy = SandboxPolicy::strict_offline_workspace(allowed_dir.clone());
        policy.level = SandboxLevel::Restricted;
        policy.network_mode = NetworkMode::Disabled;

        let launch_plan = sb
            .prepare_launch_plan(
                ExecutionSessionId::new("ses-pty-sandbox"),
                LaunchTarget::UserShell,
                policy.clone(),
            )
            .expect("prepare Restricted PTY launch plan");

        let ok_file = allowed_dir.join("pty_ok.txt");
        let bad_file = forbidden_dir.join("secret.txt");
        let py_script = format!(
            concat!(
                "import socket, subprocess, sys\n",
                "open({ok:?}, 'w').write('inside-pty')\n",
                "try:\n",
                "  open({bad:?}).read()\n",
                "  sys.exit(31)\n",
                "except PermissionError:\n",
                "  pass\n",
                "# Descendant inherits Landlock confinement\n",
                "rc = subprocess.call([sys.executable, '-c', 'import sys; open({bad:?}).read()'])\n",
                "assert rc != 0\n",
                "try:\n",
                "  s = socket.socket()\n",
                "  s.connect(('127.0.0.1', {port}))\n",
                "  sys.exit(32)\n",
                "except (PermissionError, OSError):\n",
                "  pass\n",
                "print('PTY_SANDBOX_OK')\n",
            ),
            ok = ok_file.to_string_lossy(),
            bad = bad_file.to_string_lossy(),
            port = echo_addr.port(),
        );
        let args = [
            std::ffi::OsString::from("-c"),
            std::ffi::OsString::from(py_script),
        ];
        let cmd = edda::sandbox::SandboxCommand {
            program: std::ffi::OsStr::new("/usr/bin/python3"),
            args: &args,
            cwd: Some(&allowed_dir),
            env_clear: false,
            envs: &[],
        };
        let mut spawned = spawn_pty_command(
            &launch_plan.policy,
            &launch_plan.plan,
            &cmd,
            PtyInitialSize {
                cols: 80,
                rows: 24,
                pixel_width: 640,
                pixel_height: 384,
            },
            &launch_plan.scrub_env_keys,
            None,
        )
        .expect("spawn sandboxed PTY");

        // Verify PTY resize works cleanly on Backend master.
        spawned
            .master
            .resize(PtyInitialSize {
                cols: 120,
                rows: 40,
                pixel_width: 960,
                pixel_height: 640,
            })
            .expect("resize sandboxed PTY");
        let sz = spawned.master.get_size().expect("get PTY size");
        assert_eq!((sz.cols, sz.rows), (120, 40));

        let mut reader = spawned.master.try_clone_reader().expect("PTY reader");
        let read_handle = thread::spawn(move || {
            let mut output = String::new();
            let mut buf = [0u8; 1024];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => output.push_str(&String::from_utf8_lossy(&buf[..n])),
                }
            }
            output
        });
        eprintln!("[scenario_b] spawned PTY, waiting for child...");
        let status = spawned.child.wait().expect("wait PTY child");
        eprintln!("[scenario_b] child exited: {status}, joining reader...");
        drop(spawned.master);
        let output = read_handle.join().expect("join PTY reader");
        eprintln!("[scenario_b] reader joined ({} bytes)", output.len());
        assert!(status.success(), "sandboxed PTY exited with {status}");
        assert!(
            output.contains("PTY_SANDBOX_OK"),
            "unexpected PTY output: {output}"
        );
        assert_eq!(
            std::fs::read_to_string(&ok_file).expect("read pty_ok.txt"),
            "inside-pty"
        );

        // Verify BrokeredEndpoints proxy only forwards configured local mock endpoint.
        let (broker_echo_addr, _broker_echo_handle) = spawn_offline_echo_server();
        let mut broker_proxy =
            LocalBrokerProxy::start(NetMediator::new(NetworkMode::BrokeredEndpoints {
                allow_loopback: false,
                allowed_endpoints: vec![AllowedEndpoint::new(
                    "127.0.0.1",
                    Some(broker_echo_addr.port()),
                    None::<String>,
                )],
            }))
            .expect("start broker proxy");
        let mut b_conn = LocalBrokerProxy::connect_via_broker(
            broker_proxy.addr(),
            "127.0.0.1",
            broker_echo_addr.port(),
            Duration::from_secs(2),
        )
        .expect("allowed brokered connect");
        b_conn.write_all(b"ok").expect("write broker");
        let mut b_reply = [0u8; 2];
        b_conn.read_exact(&mut b_reply).expect("read broker");
        assert_eq!(&b_reply, b"ok");
        drop(b_conn);
        assert!(
            LocalBrokerProxy::connect_via_broker(
                broker_proxy.addr(),
                "198.51.100.1",
                443,
                Duration::from_secs(1),
            )
            .is_err()
        );
        broker_proxy.shutdown();
    }

    // 3. Real `edda daemon` binary: sandboxed Spawn -> Detach -> Reattach -> Kill -> Shutdown.
    let sock_path = env.cache_home.join("edda/daemon.sock");
    let mut daemon_proc = ChildProcessGuard::new(
        env.cmd()
            .args(["daemon", "--ttl-days", "1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn edda daemon"),
    );
    assert!(wait_until(Duration::from_secs(5), || {
        UnixStream::connect(&sock_path).is_ok()
    }));

    let mut s1 = UnixStream::connect(&sock_path).expect("connect daemon");
    s1.set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    write_daemon_json(&mut s1, &serde_json::json!({ "op": "ping" }));
    let pong = read_daemon_json(&mut s1);
    let caps_arr = pong["info"]["capabilities"].as_array().expect("caps");
    assert!(caps_arr.iter().any(|c| c == "sandbox_enforcement"));
    assert!(caps_arr.iter().any(|c| c == "process_supervision"));

    let mut sb_policy = SandboxPolicy::strict_offline_workspace(allowed_dir.clone());
    sb_policy.level = SandboxLevel::Restricted;
    write_daemon_json(
        &mut s1,
        &serde_json::json!({
            "op": "spawn",
            "cwd": allowed_dir,
            "cols": 80,
            "rows": 24,
            "width_px": 640,
            "height_px": 384,
            "direct_command": true,
            "program": "/bin/sh",
            "args": ["-c", "printf 'DAEMON_SB_OK\\n'; sleep 10"],
            "env": [],
            "session_id": "ses-daemon-sb-1",
            "sandbox_policy": sb_policy,
            "launch_target": { "kind": "user_shell" }
        }),
    );
    let att = read_daemon_json(&mut s1);
    assert_eq!(att["op"], "attached");
    let pane_id = att["id"].as_u64().expect("pane id");
    assert_eq!(att["sandbox_applied"]["requested_level"], "restricted");
    assert_eq!(att["sandbox_applied"]["session_id"], "ses-daemon-sb-1");
    assert_eq!(att["process_registration"]["session_id"], "ses-daemon-sb-1");
    assert!(
        att["process_registration"]["fingerprint"]["pid"]
            .as_u64()
            .is_some()
    );

    write_daemon_json(
        &mut s1,
        &serde_json::json!({ "op": "detach", "id": pane_id }),
    );
    let detach_resp = read_daemon_json(&mut s1);
    assert_eq!(detach_resp["op"], "ok");
    drop(s1);

    // Reattach & verify unified ExecutionSessionId + replay + kill + shutdown.
    let mut s2 = UnixStream::connect(&sock_path).expect("reattach");
    s2.set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    write_daemon_json(
        &mut s2,
        &serde_json::json!({
            "op": "attach",
            "shared": false,
            "id": pane_id,
            "cols": 80,
            "rows": 24,
            "width_px": 640,
            "height_px": 384
        }),
    );
    let att2 = read_daemon_json(&mut s2);
    assert_eq!(att2["op"], "attached");
    assert_eq!(att2["sandbox_applied"]["session_id"], "ses-daemon-sb-1");
    assert_eq!(
        att2["process_registration"]["session_id"],
        "ses-daemon-sb-1"
    );
    write_daemon_json(&mut s2, &serde_json::json!({ "op": "kill", "id": pane_id }));
    let kill_resp = read_daemon_json(&mut s2);
    assert!(matches!(kill_resp["op"].as_str(), Some("ok" | "exited")));
    drop(s2);
    let mut s_shutdown = UnixStream::connect(&sock_path).expect("connect shutdown");
    s_shutdown
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("shutdown timeout");
    write_daemon_json(&mut s_shutdown, &serde_json::json!({ "op": "shutdown" }));
    let _ = read_daemon_json(&mut s_shutdown);
    drop(s_shutdown);

    let mut exited_cleanly = false;
    if let Some(child) = daemon_proc.as_mut() {
        exited_cleanly = wait_until(
            Duration::from_secs(4),
            || matches!(child.try_wait(), Ok(Some(st)) if st.success()),
        );
    }
    assert!(exited_cleanly, "edda daemon did not exit cleanly");
}

/// Scenario F: `ProcessSupervisor` degradation, `CoverageRegistry` single source of truth,
/// `aggregate_coverage_headline` honesty (adapter cannot mask degraded OS domains), and `AuditLog`.
#[test]
fn scenario_f_process_supervisor_degradation_and_coverage_consistency() {
    let tmp = temp_dir("scen-f");
    let audit_log = Arc::new(
        AuditLog::open(AuditConfig::new(tmp.path().join("audit"), "edda")).expect("audit"),
    );
    let coord = Arc::new(ExecutionCoordinator::new());
    let cov_reg = coord.shared_coverage_registry();
    let sup = ProcessSupervisor::new("edda").expect("ProcessSupervisor");
    sup.attach_audit_log(Arc::clone(&audit_log));
    sup.attach_coverage_registry(Arc::clone(&cov_reg));

    // Spawn a real fast-exiting child process.
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "sleep 0.05"])
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    ProcessSupervisor::prepare_child_command(&mut cmd);
    let mut child = ChildProcessGuard::new(cmd.spawn().expect("spawn"));
    let pid = child.as_mut().unwrap().id();
    let ses = ExecutionSessionId::new("ses-cov-f");

    let reg = sup
        .register_process(
            ses.clone(),
            pid,
            "/bin/sh",
            ProcessTransport::LocalPty,
            true,
        )
        .expect("register");
    assert_eq!(reg.coverage, ExecutionCoverage::Enforced);
    cov_reg.update_domain(
        &ses,
        CoverageDomain::CommandExec,
        ExecutionCoverage::Cooperative,
        "adapter active",
    );
    cov_reg.update_domain(
        &ses,
        CoverageDomain::ToolCall,
        ExecutionCoverage::Cooperative,
        "adapter active",
    );
    cov_reg.update_domain(
        &ses,
        CoverageDomain::FileSystem,
        ExecutionCoverage::Enforced,
        "landlock",
    );
    cov_reg.update_domain(
        &ses,
        CoverageDomain::Network,
        ExecutionCoverage::Enforced,
        "seccomp",
    );
    cov_reg.update_domain(
        &ses,
        CoverageDomain::CredentialAccess,
        ExecutionCoverage::Enforced,
        "broker",
    );

    let before_snap = cov_reg.snapshot(&ses);
    let before_agg = aggregate_coverage_headline(&before_snap);
    assert_eq!(before_agg.headline, ExecutionCoverage::Cooperative);

    // Wait for child exit; then simulate PID reuse mismatch on attach_existing -> Degraded!
    let _ = child.0.take().unwrap().wait();
    let mut bad_fp = reg.fingerprint;
    bad_fp.start_time = bad_fp.start_time.saturating_add(123_456);
    let ses_reattach = ExecutionSessionId::new("ses-cov-f-reattach");
    cov_reg.set_session_snapshot(
        ses_reattach.clone(),
        SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative),
    );
    let err = sup
        .attach_existing(
            ses_reattach.clone(),
            bad_fp,
            "/bin/sh",
            ProcessTransport::DaemonPty,
            false,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        SupervisionError::IdentityVerificationFailed(_)
    ));

    let degraded_snap = cov_reg.snapshot(&ses_reattach);
    assert_eq!(
        degraded_snap.get(CoverageDomain::ProcessTree),
        ExecutionCoverage::Degraded
    );
    let degraded_agg = aggregate_coverage_headline(&degraded_snap);
    // Cooperative ToolCall/CommandExec MUST NOT mask Degraded ProcessTree!
    assert_eq!(degraded_agg.headline, ExecutionCoverage::Degraded);

    let audit_res = audit_log
        .query(&AuditFilter {
            event_kind: Some(AuditEventKind::SupervisionLost),
            ..Default::default()
        })
        .expect("query SupervisionLost");
    assert!(!audit_res.records.is_empty());

    sup.shutdown();
    audit_log.shutdown();
}
