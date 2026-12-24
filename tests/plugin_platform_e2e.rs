mod support;
use support::{build_binary, exe_name, temp_dir};

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use edda::plugin_host::{
    ContextGroupSnapshotV1, ContextPaneSnapshotV1, ContextSnapshotV1, ContextTabSnapshotV1,
    ContextWindowSnapshotV1, HostActionError, ManifestError, PluginEventBus, PluginEventKind,
    PluginEventPayload, PluginHost, PluginHostConfig, PluginHostContextProvider, PluginHostError,
    PluginNotification, PluginState, ShellTelemetryCapability, TerminalWriteOutcome,
    build_clean_plugin_env, parse_and_validate_manifest,
};
use edda::policy::{
    PolicyDecisionKind, PolicyEngine, PolicyEvaluationRequest, PolicyHookKind, PolicyHostSettings,
    WriteSource, scan_and_format_paste_preview,
};
use edda::protection::{
    GroupProtectionSummary, ProtectionOrigin, ProtectionOverride, ProtectionTarget,
    ProtectionTargetDigest, resolve_protection,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn set_executable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod executable");
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn ensure_rust_plugin_binary(crate_dir_name: &str, bin_name: &str) -> PathBuf {
    let crate_dir = repo_root().join("plugins").join(crate_dir_name);
    build_binary(&crate_dir, bin_name)
}

fn stage_rust_plugin(crate_dir_name: &str, bin_name: &str, plugins_dir: &Path) -> PathBuf {
    let src_dir = repo_root().join("plugins").join(crate_dir_name);
    let bin_src = ensure_rust_plugin_binary(crate_dir_name, bin_name);

    let dest_dir = plugins_dir.join(crate_dir_name);
    let dest_bin_dir = dest_dir.join("target").join("debug");
    std::fs::create_dir_all(&dest_bin_dir).expect("create staged plugin target/debug dir");
    std::fs::copy(src_dir.join("plugin.toml"), dest_dir.join("plugin.toml"))
        .expect("copy plugin.toml");
    let dest_bin = dest_bin_dir.join(exe_name(bin_name));
    std::fs::copy(&bin_src, &dest_bin).expect("copy plugin binary");
    set_executable(&dest_bin);
    dest_dir
}

fn stage_go_plugin(plugins_dir: &Path) -> Option<PathBuf> {
    let go_ok = Command::new("go")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !go_ok {
        return None;
    }
    let src_dir = repo_root().join("examples").join("go-plugin");
    let dest_dir = plugins_dir.join("go-plugin");
    let dest_bin_dir = dest_dir.join("bin");
    std::fs::create_dir_all(&dest_bin_dir).expect("create staged go-plugin bin dir");
    std::fs::copy(src_dir.join("plugin.toml"), dest_dir.join("plugin.toml"))
        .expect("copy go-plugin plugin.toml");

    let dest_bin = dest_bin_dir.join(exe_name("go-plugin"));
    let out = Command::new("go")
        .arg("build")
        .arg("-o")
        .arg(&dest_bin)
        .arg(".")
        .current_dir(&src_dir)
        .output()
        .expect("run go build for examples/go-plugin");
    assert!(
        out.status.success(),
        "go build failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    set_executable(&dest_bin);
    Some(dest_dir)
}

fn compile_probe_binary(out_dir: &Path) -> PathBuf {
    let src_path = out_dir.join("probe_plugin.rs");
    let bin_path = out_dir.join(exe_name("probe_plugin"));
    let source = r#"
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;

fn extract_raw_id(line: &str) -> Option<String> {
    let key = "\"id\":";
    let start = line.find(key)? + key.len();
    let rest = line[start..].trim_start();
    if let Some(after_quote) = rest.strip_prefix('"') {
        let end = after_quote.find('"')?;
        Some(format!("\"{}\"", &after_quote[..end]))
    } else {
        let end = rest
            .find(|c: char| !c.is_ascii_digit() && c != '-')
            .unwrap_or(rest.len());
        if end == 0 { None } else { Some(rest[..end].to_owned()) }
    }
}

fn extract_str_field(line: &str, field: &str) -> Option<String> {
    let pat = format!("\"{field}\":\"");
    let start = line.find(&pat)? + pat.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

fn extract_u64_field(line: &str, field: &str) -> Option<u64> {
    let pat = format!("\"{field}\":");
    let start = line.find(&pat)? + pat.len();
    let rest = line[start..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 {
        None
    } else {
        rest[..end].parse().ok()
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--crash-marker") {
        if let Ok(data_dir) = std::env::var("EDDA_PLUGIN_DATA_DIR") {
            let marker = PathBuf::from(data_dir).join("should_crash");
            if marker.exists() {
                eprintln!("probe intentional crash via marker");
                std::process::exit(1);
            }
        }
    }

    eprintln!("probe booted");
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut out = stdout.lock();
    let mut events_seen: u64 = 0;

    let mut line = String::new();
    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line) else { break };
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let method = extract_str_field(trimmed, "method").unwrap_or_default();
        let id = extract_raw_id(trimmed);

        match method.as_str() {
            "initialize" => {
                if let Some(id_val) = id {
                    let resp = format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id_val},\"result\":{{\"protocol_version\":\"1.0\",\"name\":\"ProbePlugin\",\"version\":\"0.1.0\",\"capabilities\":[],\"policies\":[]}}}}\n"
                    );
                    let _ = out.write_all(resp.as_bytes());
                    let _ = out.flush();
                }
            }
            "initialized" => {}
            "event.emit" => {
                events_seen += 1;
            }
            "command.execute" => {
                let cmd_id = extract_str_field(trimmed, "command_id").unwrap_or_default();
                let Some(id_val) = id else { continue };
                match cmd_id.as_str() {
                    "oversize" => {
                        let pad = "x".repeat(1_100_000);
                        let huge = format!(
                            "{{\"jsonrpc\":\"2.0\",\"method\":\"huge\",\"params\":\"{pad}\"}}\n"
                        );
                        let _ = out.write_all(huge.as_bytes());
                        let _ = out.flush();
                        let resp = format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{id_val},\"result\":{{\"ok\":true}}}}\n"
                        );
                        let _ = out.write_all(resp.as_bytes());
                        let _ = out.flush();
                    }
                    "call_unauthorized" => {
                        let host_req = "{\"jsonrpc\":\"2.0\",\"id\":777,\"method\":\"terminal.send\",\"params\":{\"pane_id\":\"win:1:pane:1\",\"text\":\"whoami\"}}\n";
                        let _ = out.write_all(host_req.as_bytes());
                        let _ = out.flush();
                        let mut reply = String::new();
                        let _ = reader.read_line(&mut reply);
                        let has_denied = reply.contains("-32002");
                        let resp = format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{id_val},\"result\":{{\"denied\":{has_denied}}}}}\n"
                        );
                        let _ = out.write_all(resp.as_bytes());
                        let _ = out.flush();
                    }
                    "read_buffer_clamp" => {
                        let host_req = "{\"jsonrpc\":\"2.0\",\"id\":778,\"method\":\"terminal.read_buffer\",\"params\":{\"pane_id\":\"win:10:pane:1\",\"max_lines\":99999}}\n";
                        let _ = out.write_all(host_req.as_bytes());
                        let _ = out.flush();
                        let mut reply = String::new();
                        let _ = reader.read_line(&mut reply);
                        let redaction_count = extract_u64_field(&reply, "redaction_count").unwrap_or(0);
                        let has_redacted = reply.contains("[REDACTED");
                        let resp = format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{id_val},\"result\":{{\"redaction_count\":{redaction_count},\"has_redacted\":{has_redacted}}}}}\n"
                        );
                        let _ = out.write_all(resp.as_bytes());
                        let _ = out.flush();
                    }
                    "probe_env" => {
                        let env_keys: Vec<String> = std::env::vars()
                            .map(|(k, _)| format!("\"{k}\""))
                            .collect();
                        let proto = std::env::var("EDDA_PLUGIN_PROTOCOL").unwrap_or_default();
                        let pid = std::process::id();
                        let resp = format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{id_val},\"result\":{{\"pid\":{pid},\"proto\":\"{proto}\",\"env_keys\":[{}]}}}} \n",
                            env_keys.join(",")
                        );
                        let _ = out.write_all(resp.as_bytes());
                        let _ = out.flush();
                    }
                    _ => {
                        let pid = std::process::id();
                        let resp = format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{id_val},\"result\":{{\"pid\":{pid},\"events_seen\":{events_seen}}}}}\n"
                        );
                        let _ = out.write_all(resp.as_bytes());
                        let _ = out.flush();
                    }
                }
            }
            "shutdown" => {
                if let Some(id_val) = id {
                    let resp = format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id_val},\"result\":{{\"ok\":true}}}}\n"
                    );
                    let _ = out.write_all(resp.as_bytes());
                    let _ = out.flush();
                }
                break;
            }
            _ => {
                if let Some(id_val) = id {
                    let resp = format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id_val},\"error\":{{\"code\":-32601,\"message\":\"unknown\"}}}}\n"
                    );
                    let _ = out.write_all(resp.as_bytes());
                    let _ = out.flush();
                }
            }
        }
    }
}
"#;
    std::fs::write(&src_path, source).expect("write probe_plugin.rs");
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let out = Command::new(rustc)
        .args(["--edition", "2024", "-O"])
        .arg(&src_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("compile probe_plugin with rustc");
    assert!(
        out.status.success(),
        "rustc failed to compile probe_plugin: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    set_executable(&bin_path);
    bin_path
}

fn write_probe_plugin_manifest(
    plugins_dir: &Path,
    folder_name: &str,
    id: &str,
    probe_bin: &Path,
    caps: &[&str],
    args: &[&str],
    events: &[&str],
) {
    let dir = plugins_dir.join(folder_name);
    let bin_dir = dir.join("bin");
    std::fs::create_dir_all(&bin_dir).expect("create probe plugin dir");
    let dest_bin = bin_dir.join(exe_name("probe"));
    if std::fs::hard_link(probe_bin, &dest_bin).is_err() {
        std::fs::copy(probe_bin, &dest_bin).expect("copy probe binary");
    }
    set_executable(&dest_bin);

    let rel_bin = format!("bin/{}", exe_name("probe"));
    let caps_toml = caps
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let args_toml = args
        .iter()
        .map(|a| format!("\"{a}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let events_toml = events
        .iter()
        .map(|e| format!("\"{e}\""))
        .collect::<Vec<_>>()
        .join(", ");

    let toml = format!(
        r#"
schema_version = 1
id = "{id}"
name = "Probe {id}"
version = "0.1.0"
author = "Tester"
description = "Compiled probe plugin"
min_edda_protocol = "1.0"
max_edda_protocol = "1.0"

[entrypoints]
entrypoint = "{rel_bin}"
args = [{args_toml}]

[activation]
on_startup = false
on_command = true

[capabilities]
requested = [{caps_toml}]
events = [{events_toml}]
policies = []

[contributions]
[[contributions.commands]]
id = "ping"
title_en = "Ping"
title_es = "Ping"
"#
    );
    std::fs::write(dir.join("plugin.toml"), toml).expect("write probe plugin.toml");
}

struct MockHostProvider {
    snapshot: Mutex<ContextSnapshotV1>,
    buffer: Mutex<String>,
    notifications: Mutex<Vec<PluginNotification>>,
    last_max_lines: Mutex<Option<usize>>,
}

impl MockHostProvider {
    fn with_sample_context(buffer: &str) -> Self {
        let prot = resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, true);
        let pane = ContextPaneSnapshotV1 {
            external_id: "win:10:pane:1".to_owned(),
            window_id: 10,
            tab_id: 1,
            pane_id: 1,
            title: "prod-shell".to_owned(),
            cwd: Some("/srv/prod".to_owned()),
            is_active: true,
            is_remote: false,
            shell_capability: ShellTelemetryCapability::TelemetryAndHook,
            has_running_process: true,
            protection: prot,
        };
        let tab = ContextTabSnapshotV1 {
            external_id: "win:10:tab:1".to_owned(),
            window_id: 10,
            tab_id: 1,
            group_id: Some("win:10:grp:1".to_owned()),
            title: "Production".to_owned(),
            is_active: true,
            protection: prot,
            active_pane_id: Some("win:10:pane:1".to_owned()),
            panes: vec![pane],
        };
        let group = ContextGroupSnapshotV1 {
            profile_id: None,
            external_id: "win:10:grp:1".to_owned(),
            window_id: 10,
            group_id: 1,
            name: "Prod Group".to_owned(),
            default_protected: true,
            protection_summary: GroupProtectionSummary::Full { total_tabs: 1 },
        };
        let window = ContextWindowSnapshotV1 {
            external_id: "win:10".to_owned(),
            window_id: 10,
            is_focused: true,
            active_tab_id: Some("win:10:tab:1".to_owned()),
            tabs: vec![tab],
            groups: vec![group],
        };
        let snapshot = ContextSnapshotV1 {
            schema_version: 1,
            protection_epoch: 3,
            active_window_id: Some("win:10".to_owned()),
            active_tab_id: Some("win:10:tab:1".to_owned()),
            active_pane_id: Some("win:10:pane:1".to_owned()),
            windows: vec![window],
        };
        Self {
            snapshot: Mutex::new(snapshot),
            buffer: Mutex::new(buffer.to_owned()),
            notifications: Mutex::new(Vec::new()),
            last_max_lines: Mutex::new(None),
        }
    }

    fn last_max_lines(&self) -> Option<usize> {
        *self.last_max_lines.lock().expect("lock last_max_lines")
    }

    fn take_notifications(&self) -> Vec<PluginNotification> {
        std::mem::take(&mut *self.notifications.lock().expect("lock mock notifications"))
    }
}

impl PluginHostContextProvider for MockHostProvider {
    fn snapshot(&self) -> ContextSnapshotV1 {
        self.snapshot.lock().expect("lock snapshot").clone()
    }

    fn read_terminal_buffer(
        &self,
        pane_external_id: &str,
        max_lines: usize,
    ) -> Result<String, HostActionError> {
        *self.last_max_lines.lock().expect("lock last_max_lines") = Some(max_lines);
        if pane_external_id == "win:10:pane:1" {
            Ok(self.buffer.lock().expect("lock buffer").clone())
        } else {
            Err(HostActionError::NotFound(pane_external_id.to_owned()))
        }
    }

    fn send_terminal_input(
        &self,
        _plugin_id: &str,
        pane_external_id: &str,
        _text: &str,
        _propose_only: bool,
    ) -> Result<TerminalWriteOutcome, HostActionError> {
        Err(HostActionError::ProtectedDenied(
            pane_external_id.to_owned(),
        ))
    }

    fn notify_ui(&self, notification: PluginNotification) {
        self.notifications
            .lock()
            .expect("lock notifications")
            .push(notification);
    }
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(15));
    }
    pred()
}

#[cfg(target_os = "linux")]
fn assert_pid_reaped(pid: u32) {
    let proc_path = PathBuf::from(format!("/proc/{pid}"));
    let gone = wait_until(Duration::from_secs(2), || !proc_path.exists());
    assert!(gone, "child PID {pid} was not cleanly reaped");
}

#[cfg(not(target_os = "linux"))]
fn assert_pid_reaped(_pid: u32) {}

#[path = "plugin_platform_e2e/capabilities.rs"]
mod capabilities;
#[path = "plugin_platform_e2e/isolation.rs"]
mod isolation;
#[path = "plugin_platform_e2e/reference.rs"]
mod reference;
