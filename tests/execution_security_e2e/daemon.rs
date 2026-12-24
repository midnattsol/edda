use super::*;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

fn write_daemon_json(stream: &mut UnixStream, value: &serde_json::Value) {
    let payload = serde_json::to_vec(value).expect("serialize daemon json");
    let len = u32::try_from(payload.len()).expect("len u32");
    let mut hdr = [0u8; 5];
    hdr[..4].copy_from_slice(&len.to_le_bytes());
    hdr[4] = 1; // TAG_JSON
    stream.write_all(&hdr).expect("write hdr");
    stream.write_all(&payload).expect("write payload");
    stream.flush().expect("flush");
}

fn read_daemon_json(stream: &mut UnixStream) -> serde_json::Value {
    loop {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).expect("read daemon frame hdr");
        let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let tag = hdr[4];
        let mut buf = vec![0u8; len];
        if len > 0 {
            stream.read_exact(&mut buf).expect("read daemon frame body");
        }
        if tag == 1 {
            return serde_json::from_slice(&buf).expect("parse daemon json resp");
        }
    }
}

#[test]
fn real_edda_daemon_multi_window_confirm_dedup_and_no_persisted_auth_across_reconnect() {
    let env = IsolatedEddaEnv::new("daemon-dedup");
    let sock_path = env.cache_home.join("edda/daemon.sock");

    let mut daemon_proc = ChildProcessGuard::new(
        env.cmd()
            .args(["daemon", "--ttl-days", "1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn isolated edda daemon"),
    );

    assert!(
        wait_until(Duration::from_secs(5), || {
            UnixStream::connect(&sock_path).is_ok()
        }),
        "isolated edda daemon did not bind {}",
        sock_path.display()
    );

    // 1. Ping and verify `confirm_dedup` and `coverage_tracking` capabilities advertised.
    let mut s1 = UnixStream::connect(&sock_path).expect("connect s1");
    s1.set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set timeout");
    write_daemon_json(&mut s1, &serde_json::json!({ "op": "ping" }));
    let pong = read_daemon_json(&mut s1);
    assert_eq!(pong["op"], "pong");
    let caps = pong["info"]["capabilities"]
        .as_array()
        .expect("daemon capabilities");
    assert!(caps.iter().any(|c| c == "confirm_dedup"));
    assert!(caps.iter().any(|c| c == "coverage_tracking"));

    // 2. Spawn a protected detached-capable PTY session.
    write_daemon_json(
        &mut s1,
        &serde_json::json!({
            "op": "spawn",
            "cwd": env.home,
            "cols": 80,
            "rows": 24,
            "width_px": 640,
            "height_px": 384,
            "direct_command": true,
            "program": "/bin/sh",
            "args": ["-c", "sleep 20"],
            "env": [],
            "protection_override": "protected",
            "protection_origin": "tab_override",
            "effective_protected": true,
            "coverage": {
                "domains": {
                    "command_exec": "observed",
                    "process_tree": "enforced"
                }
            }
        }),
    );
    let attached = read_daemon_json(&mut s1);
    assert_eq!(attached["op"], "attached");
    let pane_id = attached["id"].as_u64().expect("pane id");
    assert_eq!(attached["effective_protected"], true);

    // 3. Multi-window confirm deduplication: Window 10 claims prompt; Window 20 is rejected.
    let mut s_win1 = UnixStream::connect(&sock_path).expect("connect win1");
    s_win1
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set timeout");
    write_daemon_json(
        &mut s_win1,
        &serde_json::json!({
            "op": "claim_confirm_prompt",
            "prompt_key": "auth:pane:1",
            "window_id": 10,
            "pane_id": pane_id,
        }),
    );
    let claim1 = read_daemon_json(&mut s_win1);
    assert_eq!(claim1["op"], "confirm_claim");
    assert_eq!(claim1["accepted"], true);
    assert_eq!(claim1["owner_window_id"], 10);

    let mut s_win2 = UnixStream::connect(&sock_path).expect("connect win2");
    s_win2
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set timeout");
    write_daemon_json(
        &mut s_win2,
        &serde_json::json!({
            "op": "claim_confirm_prompt",
            "prompt_key": "auth:pane:1",
            "window_id": 20,
            "pane_id": pane_id,
        }),
    );
    let claim2 = read_daemon_json(&mut s_win2);
    assert_eq!(claim2["op"], "confirm_claim");
    assert_eq!(claim2["accepted"], false);
    assert_eq!(claim2["owner_window_id"], 10);

    // 4. Disconnect attached client s1 -> daemon releases confirm claims for that pane (never persisted across reconnect).
    drop(s1);
    assert!(wait_until(Duration::from_secs(2), || {
        write_daemon_json(
            &mut s_win2,
            &serde_json::json!({
                "op": "claim_confirm_prompt",
                "prompt_key": "auth:pane:1",
                "window_id": 20,
                "pane_id": pane_id,
            }),
        );
        let resp = read_daemon_json(&mut s_win2);
        resp["accepted"] == serde_json::json!(true)
    }));

    // 5. Reconnect and list: coverage metadata is preserved, and zero single-use auth tokens exist in List/Attached.
    write_daemon_json(&mut s_win2, &serde_json::json!({ "op": "list" }));
    let list_resp = read_daemon_json(&mut s_win2);
    assert_eq!(list_resp["op"], "pane_list");
    let list_str = list_resp.to_string();
    assert!(!list_str.contains("authorization_token"));
    assert_eq!(
        list_resp["panes"][0]["coverage"]["domains"]["command_exec"],
        "observed"
    );

    // 6. Cleanly kill pane and shut down daemon (Kill closes its connection after Ok).
    write_daemon_json(
        &mut s_win2,
        &serde_json::json!({ "op": "kill", "id": pane_id }),
    );
    let _ = read_daemon_json(&mut s_win2);
    drop(s_win2);
    let mut s_shutdown = UnixStream::connect(&sock_path).expect("connect shutdown");
    s_shutdown
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set shutdown timeout");
    write_daemon_json(&mut s_shutdown, &serde_json::json!({ "op": "shutdown" }));
    let _ = read_daemon_json(&mut s_shutdown);
    if let Some(mut child) = daemon_proc.0.take() {
        let _ = child.wait();
    }
}
