#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use edda::plugin_host::{PluginHost, PluginHostConfig, parse_and_validate_manifest};

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "edda-plugin-reg-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct PidCleanupGuard(Option<u32>);

impl PidCleanupGuard {
    fn new(pid: u32) -> Self {
        Self(Some(pid))
    }
}

impl Drop for PidCleanupGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.0.take() {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
        }
    }
}

fn python_bin() -> Option<&'static str> {
    ["python3", "python"].into_iter().find(|bin| {
        std::process::Command::new(bin)
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

fn write_py_plugin(
    plugins_dir: &Path,
    folder: &str,
    id: &str,
    caps: &[&str],
    py_code: &str,
) -> PathBuf {
    let dir = plugins_dir.join(folder);
    std::fs::create_dir_all(dir.join("bin")).expect("create plugin bin dir");
    let bin = dir.join("bin/plugin.py");
    std::fs::write(&bin, format!("#!/usr/bin/env python3\n{py_code}"))
        .expect("write python plugin");
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod plugin");

    let caps_toml = caps
        .iter()
        .map(|x| format!("\"{x}\""))
        .collect::<Vec<_>>()
        .join(", ");

    let toml = format!(
        r#"
schema_version = 1
id = "{id}"
name = "Regression {id}"
version = "0.1.0"
author = "Critic"
description = "Regression test plugin"
min_edda_protocol = "1.0"
max_edda_protocol = "1.0"

[entrypoints]
entrypoint = "bin/plugin.py"
args = []

[activation]
on_startup = false
on_command = true

[capabilities]
requested = [{caps_toml}]
events = []
policies = []

[contributions]
[[contributions.commands]]
id = "run"
title_en = "Run"
title_es = "Ejecutar"
"#
    );
    std::fs::write(dir.join("plugin.toml"), toml).expect("write plugin.toml");
    dir
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    pred()
}

fn proc_is_alive(pid: u32) -> bool {
    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return false;
    };
    !status
        .lines()
        .any(|l| l.starts_with("State:") && l.contains("Z (zombie)"))
}

#[test]
fn reap_kills_process_group_even_when_child_exits_cleanly_after_shutdown() {
    if python_bin().is_none() {
        return;
    }
    let tmp = TempTestDir::new("orphan-gc");
    let pdir = tmp.path().join("plugins");
    let ddir = tmp.path().join("data");
    std::fs::create_dir_all(&pdir).unwrap();
    std::fs::create_dir_all(&ddir).unwrap();

    write_py_plugin(
        &pdir,
        "orphan",
        "com.reg.orphangc",
        &["commands.register"],
        r#"
import json, os, subprocess, sys
gc = subprocess.Popen(
    [sys.executable, "-c", "import time; time.sleep(60)"],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
open(os.path.join(os.environ["EDDA_PLUGIN_DATA_DIR"], "gc.pid"), "w").write(str(gc.pid))
for raw in sys.stdin:
    msg = json.loads(raw)
    m = msg.get("method")
    if m == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocol_version":"1.0"}}) + "\n")
        sys.stdout.flush()
    elif m == "command.execute":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"ok":True}}) + "\n")
        sys.stdout.flush()
    elif m == "shutdown":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"ok":True}}) + "\n")
        sys.stdout.flush()
        break
"#,
    );

    let host = PluginHost::new();
    host.reload(PluginHostConfig {
        search_dirs: vec![pdir],
        data_root: Some(ddir.clone()),
        locale: "en".into(),
        ..Default::default()
    });
    host.approve_consent("com.reg.orphangc").unwrap();
    host.trigger_command("com.reg.orphangc", "run", serde_json::json!({}))
        .unwrap();

    let gc_pid: u32 = std::fs::read_to_string(ddir.join("com.reg.orphangc/gc.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let _guard = PidCleanupGuard::new(gc_pid);

    host.shutdown_all();
    let reaped = wait_until(Duration::from_millis(500), || !proc_is_alive(gc_pid));
    assert!(
        reaped,
        "grandchild PID {gc_pid} remained alive after shutdown_all()"
    );
}

#[test]
fn activate_racing_with_shutdown_all_never_leaks_child_process() {
    if python_bin().is_none() {
        return;
    }
    let tmp = TempTestDir::new("race-shutdown");
    let pdir = tmp.path().join("plugins");
    let ddir = tmp.path().join("data");
    std::fs::create_dir_all(&pdir).unwrap();
    std::fs::create_dir_all(&ddir).unwrap();

    write_py_plugin(
        &pdir,
        "slow",
        "com.reg.slowinit",
        &["commands.register"],
        r#"
import json, os, sys, time
open(os.path.join(os.environ["EDDA_PLUGIN_DATA_DIR"], "pid.txt"), "w").write(str(os.getpid()))
for raw in sys.stdin:
    msg = json.loads(raw)
    m = msg.get("method")
    if m == "initialize":
        time.sleep(0.3)
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocol_version":"1.0"}}) + "\n")
        sys.stdout.flush()
    elif m == "shutdown":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"ok":True}}) + "\n")
        sys.stdout.flush()
        break
"#,
    );

    let host = Arc::new(PluginHost::new());
    host.reload(PluginHostConfig {
        search_dirs: vec![pdir],
        data_root: Some(ddir.clone()),
        locale: "en".into(),
        ..Default::default()
    });
    host.approve_consent("com.reg.slowinit").unwrap();

    let h_act = Arc::clone(&host);
    let handle = thread::spawn(move || h_act.activate_plugin("com.reg.slowinit"));

    assert!(wait_until(Duration::from_secs(2), || {
        ddir.join("com.reg.slowinit/pid.txt").exists()
    }));
    host.shutdown_all();
    let act_res = handle.join().unwrap();

    let child_pid: u32 = std::fs::read_to_string(ddir.join("com.reg.slowinit/pid.txt"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let _guard = PidCleanupGuard::new(child_pid);

    let still_alive = proc_is_alive(child_pid);
    let snap = host.plugin_snapshot("com.reg.slowinit").unwrap();
    host.shutdown_all();

    assert!(
        act_res.is_err() && !snap.state.is_active() && !still_alive,
        "activate_plugin leaked active child {child_pid} (alive={still_alive}, state={:?}) after shutdown_all()",
        snap.state
    );
}

#[test]
fn activate_racing_with_reload_disable_never_activates_disabled_plugin() {
    if python_bin().is_none() {
        return;
    }
    let tmp = TempTestDir::new("race-reload");
    let pdir = tmp.path().join("plugins");
    let ddir = tmp.path().join("data");
    std::fs::create_dir_all(&pdir).unwrap();
    std::fs::create_dir_all(&ddir).unwrap();

    write_py_plugin(
        &pdir,
        "slow",
        "com.reg.slowreload",
        &["commands.register"],
        r#"
import json, os, sys, time
open(os.path.join(os.environ["EDDA_PLUGIN_DATA_DIR"], "pid.txt"), "w").write(str(os.getpid()))
for raw in sys.stdin:
    msg = json.loads(raw)
    m = msg.get("method")
    if m == "initialize":
        time.sleep(0.3)
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocol_version":"1.0"}}) + "\n")
        sys.stdout.flush()
    elif m == "shutdown":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"ok":True}}) + "\n")
        sys.stdout.flush()
        break
"#,
    );

    let host = Arc::new(PluginHost::new());
    let cfg = PluginHostConfig {
        search_dirs: vec![pdir],
        data_root: Some(ddir.clone()),
        locale: "en".into(),
        ..Default::default()
    };
    host.reload(cfg.clone());
    host.approve_consent("com.reg.slowreload").unwrap();

    let h_act = Arc::clone(&host);
    let handle = thread::spawn(move || h_act.activate_plugin("com.reg.slowreload"));

    assert!(wait_until(Duration::from_secs(2), || {
        ddir.join("com.reg.slowreload/pid.txt").exists()
    }));
    // Reload with enabled_plugins empty (plugin disabled).
    host.reload(cfg);
    let _ = handle.join().unwrap();

    let snap = host.plugin_snapshot("com.reg.slowreload").unwrap();
    host.shutdown_all();
    assert!(
        snap.enabled || !snap.state.is_active(),
        "disabled plugin transitioned to Active while disabled: enabled={}, state={:?}",
        snap.enabled,
        snap.state
    );
}

#[test]
fn stderr_invalid_utf8_does_not_kill_reader_or_break_plugin_pipe() {
    if python_bin().is_none() {
        return;
    }
    let tmp = TempTestDir::new("stderr-utf8");
    let pdir = tmp.path().join("plugins");
    let ddir = tmp.path().join("data");
    std::fs::create_dir_all(&pdir).unwrap();
    std::fs::create_dir_all(&ddir).unwrap();

    write_py_plugin(
        &pdir,
        "err-utf8",
        "com.reg.errutf8",
        &["commands.register"],
        r#"
import json, sys
for raw in sys.stdin:
    msg = json.loads(raw)
    m = msg.get("method")
    if m == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocol_version":"1.0"}}) + "\n")
        sys.stdout.flush()
    elif m == "command.execute":
        sys.stderr.buffer.write(b"\xff\xfe invalid utf8\n")
        sys.stderr.buffer.flush()
        sys.stderr.buffer.write(b"post-invalid-utf8 " * 8000 + b"\n")
        sys.stderr.buffer.flush()
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"survived":True}}) + "\n")
        sys.stdout.flush()
    elif m == "shutdown":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"ok":True}}) + "\n")
        sys.stdout.flush()
        break
"#,
    );

    let host = PluginHost::new();
    host.reload(PluginHostConfig {
        search_dirs: vec![pdir],
        data_root: Some(ddir),
        locale: "en".into(),
        ..Default::default()
    });
    host.approve_consent("com.reg.errutf8").unwrap();
    let res = host.trigger_command("com.reg.errutf8", "run", serde_json::json!({}));
    host.shutdown_all();

    let out = res.expect("invalid UTF-8 on stderr must not close stderr pipe or crash plugin");
    assert_eq!(out["survived"], serde_json::json!(true));
}

#[test]
fn validate_semver_accepts_build_metadata_without_prerelease() {
    let tmp = TempTestDir::new("semver-build");
    let pdir = tmp.path().join("plug");
    std::fs::create_dir_all(pdir.join("bin")).unwrap();
    let bin = pdir.join("bin/run");
    std::fs::write(&bin, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    let toml = r#"
schema_version = 1
id = "com.reg.semver"
name = "Semver"
version = "0.1.0+build.1"
author = "Critic"
description = "SemVer build metadata"
min_edda_protocol = "1.0"
max_edda_protocol = "1.0"
[entrypoints]
entrypoint = "bin/run"
"#;
    let res = parse_and_validate_manifest(toml, &pdir, &pdir.join("plugin.toml"));
    assert!(
        res.is_ok(),
        "expected 0.1.0+build.1 to validate, got {res:?}"
    );
}
