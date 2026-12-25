//! Exercise the real UI, daemon, session file and Unix control socket together.

use super::*;

const STARTUP: Duration = Duration::from_secs(10);

fn launch(env: &IsolatedEddaEnv, args: &[&str]) -> ChildProcessGuard {
    ChildProcessGuard::new(
        env.cmd()
            .args(args)
            .current_dir(&env.home)
            .env("ZED_HEADLESS", "1")
            .env("XDG_STATE_HOME", env.root.path().join("state"))
            .env("SHELL", "/bin/sh")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

fn ctl(env: &IsolatedEddaEnv, args: &[&str]) -> std::process::Output {
    env.cmd()
        .args(["ctl", "--socket"])
        .arg(env.runtime_dir.join("edda.sock"))
        .args(args)
        .output()
        .unwrap()
}

fn tabs(env: &IsolatedEddaEnv) -> Option<Vec<u64>> {
    if !env.runtime_dir.join("edda.sock").exists() {
        return None;
    }
    let output = ctl(env, &["list"]);
    let list: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
    let mut indices: Vec<_> = list["panes"]
        .as_array()?
        .iter()
        .map(|p| p["tab_index"].as_u64())
        .collect::<Option<_>>()?;
    indices.sort_unstable();
    Some(indices)
}

fn shells(socket: &Path) -> Vec<(u64, u32, usize)> {
    let mut panes: Vec<_> = edda::daemon::client::inventory(socket)
        .1
        .into_iter()
        .filter(|p| p.alive)
        .map(|p| (p.id, p.shell_pid.unwrap(), p.attached_clients.unwrap()))
        .collect();
    panes.sort_unstable();
    panes
}

#[test]
fn crash_recovers_live_split_and_tab_without_spawning_duplicate_shells() {
    let env = IsolatedEddaEnv::new("recover");
    let dir = env.config_home.join("edda");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("config.toml"),
        r#"
[window]
restore_session = true
persist_sessions = "always"
[control]
enabled = true
allow_spawn = true
allow_read = "all"
[security.audit]
enabled = false
"#,
    )
    .unwrap();
    let socket = env.cache_home.join("edda/daemon.sock");
    let mut daemon = launch(&env, &["daemon", "--ttl-days", "1"]);
    assert!(wait_until(STARTUP, || UnixStream::connect(&socket).is_ok()));
    let ui = launch(&env, &[]);
    assert!(wait_until(STARTUP, || tabs(&env) == Some(vec![0])));
    for args in [&["split", "right"][..], &["tab"]] {
        let out = ctl(&env, args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let checkpoint = |pid: u32| {
        std::fs::read(dir.join("session.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .is_some_and(|s| {
                let w = &s["windows"][0];
                s["windows"].as_array().is_some_and(|v| v.len() == 1)
                    && w["checkpoint_owner"]["pid"] == pid
                    && w["tabs"][0]["root"]["type"] == "split"
                    && w["tabs"][1]["root"]["daemon_pane_id"].is_u64()
            })
    };
    assert!(wait_until(STARTUP, || checkpoint(
        ui.0.as_ref().unwrap().id()
    )));
    let original = shells(&socket);
    assert_eq!(original.len(), 3);
    assert!(original.iter().all(|p| p.2 == 1));

    // The guard sends SIGKILL and waits, bypassing normal window close.
    drop(ui);
    let detached: Vec<_> = original.iter().map(|&(id, pid, _)| (id, pid, 0)).collect();
    assert!(wait_until(STARTUP, || shells(&socket) == detached));
    let reopened = launch(&env, &[]);
    assert!(wait_until(STARTUP, || tabs(&env) == Some(vec![0, 0, 1])));
    assert!(wait_until(STARTUP, || checkpoint(
        reopened.0.as_ref().unwrap().id()
    )));
    assert_eq!(shells(&socket), original);
    drop(reopened);
    let stop = env.cmd().args(["daemon", "stop"]).output().unwrap();
    assert!(
        stop.status.success(),
        "{}",
        String::from_utf8_lossy(&stop.stderr)
    );
    assert!(wait_until(STARTUP, || matches!(
        daemon.as_mut().unwrap().try_wait(), Ok(Some(status)) if status.success()
    )));
}
