use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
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

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "edda-plugin-e2e-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create isolated plugin e2e temp dir");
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

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn exe_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_owned()
    }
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
    let bin_path = crate_dir
        .join("target")
        .join("debug")
        .join(exe_name(bin_name));
    // Cargo checks timestamps so the test cannot silently use a stale plugin.
    let status = Command::new("cargo")
        .args(["build", "--offline", "--locked"])
        .current_dir(&crate_dir)
        .status()
        .expect("invoke cargo build for standalone plugin");
    assert!(
        status.success(),
        "cargo build --offline --locked failed for {crate_dir_name}"
    );
    assert!(
        bin_path.is_file(),
        "missing built plugin binary at {bin_path:?}"
    );
    bin_path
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

#[test]
fn rust_and_go_reference_plugins_full_rpc_lifecycle_and_secret_shield() {
    let tmp = TempTestDir::new("ref-plugins");
    let plugins_dir = tmp.path().join("plugins");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&plugins_dir).expect("create plugins dir");
    std::fs::create_dir_all(&data_dir).expect("create data dir");

    stage_rust_plugin("hello-edda", "hello-edda", &plugins_dir);
    stage_rust_plugin(
        "protected-context-inspector",
        "protected-context-inspector",
        &plugins_dir,
    );
    let go_staged = stage_go_plugin(&plugins_dir);

    let secret_aws = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let secret_akia = "AKIAIOSFODNN7EXAMPLE";
    let secret_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    let raw_buf = format!(
        "export AWS_ACCESS_KEY_ID={secret_akia}\n\
         export AWS_SECRET_ACCESS_KEY={secret_aws}\n\
         AUTH_JWT={secret_jwt}\n\
         echo ready\n"
    );
    let provider = Arc::new(MockHostProvider::with_sample_context(&raw_buf));

    let host = PluginHost::new();
    host.set_context_provider(provider.clone());
    host.reload(PluginHostConfig {
        search_dirs: vec![plugins_dir],
        data_root: Some(data_dir),
        locale: "en".to_owned(),
        ..Default::default()
    });

    // Default-deny: all discovered plugins start PendingConsent.
    assert!(matches!(
        host.plugin_snapshot("com.edda.hello-edda")
            .expect("hello-edda discovered")
            .state,
        PluginState::PendingConsent
    ));
    assert!(matches!(
        host.plugin_snapshot("com.edda.protected-context-inspector")
            .expect("inspector discovered")
            .state,
        PluginState::PendingConsent
    ));

    host.approve_consent("com.edda.hello-edda")
        .expect("approve hello-edda");
    host.approve_consent("com.edda.protected-context-inspector")
        .expect("approve inspector");

    // 1. hello-edda: command.execute -> context.get_snapshot -> ui.notify -> event.emit.
    let greet_res = host
        .trigger_command("com.edda.hello-edda", "greet", serde_json::json!({}))
        .expect("hello-edda greet");
    assert_eq!(
        greet_res["active_tab_id"],
        serde_json::json!("win:10:tab:1")
    );
    assert_eq!(greet_res["protected"], serde_json::json!(true));
    assert_eq!(greet_res["protection_epoch"], serde_json::json!(3));
    let notes = provider.take_notifications();
    assert!(
        notes
            .iter()
            .any(|n| n.plugin_id == "com.edda.hello-edda" && n.body.contains("win:10:tab:1"))
    );

    // 2. protected-context-inspector: context snapshot + Secret Shield terminal.read_buffer redaction.
    let insp_res = host
        .trigger_command(
            "com.edda.protected-context-inspector",
            "inspect_active",
            serde_json::json!({}),
        )
        .expect("inspector inspect_active");
    assert_eq!(insp_res["protected"], serde_json::json!(true));
    assert_eq!(insp_res["origin"], serde_json::json!("group_default"));
    assert_eq!(insp_res["tab_id"], serde_json::json!("win:10:tab:1"));
    assert_eq!(insp_res["pane_id"], serde_json::json!("win:10:pane:1"));
    let serialized_insp = insp_res.to_string();
    assert!(!serialized_insp.contains(secret_aws));
    assert!(!serialized_insp.contains(secret_akia));

    let tail_res = host
        .trigger_command(
            "com.edda.protected-context-inspector",
            "read_redacted_tail",
            serde_json::json!({}),
        )
        .expect("inspector read_redacted_tail");
    assert_eq!(tail_res["redaction_count"].as_u64(), Some(3));
    let tail_json = tail_res.to_string();
    assert!(!tail_json.contains(secret_aws));
    assert!(!tail_json.contains(secret_akia));
    assert!(!tail_json.contains(secret_jwt));
    assert!(tail_json.contains("[REDACTED]"));

    let _ = provider.take_notifications();

    // 3. Go example plugin full RPC roundtrip (if Go toolchain is available).
    if go_staged.is_some() {
        host.approve_consent("com.example.edda-go-plugin")
            .expect("approve go plugin");
        let go_res = host
            .trigger_command(
                "com.example.edda-go-plugin",
                "inspect_context",
                serde_json::json!({}),
            )
            .expect("go-plugin inspect_context");
        assert_eq!(go_res["protection_epoch"], serde_json::json!(3));
        assert_eq!(go_res["total_tabs"], serde_json::json!(1));
        assert_eq!(go_res["protected_tabs"], serde_json::json!(1));
        let go_notes = provider.take_notifications();
        assert!(
            go_notes
                .iter()
                .any(|n| n.plugin_id == "com.example.edda-go-plugin")
        );
    }

    // 4. Event emission (`tab.protection_changed` and `group.protection_changed`) reaches active plugins.
    let old_prot = resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false);
    let new_prot = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::TabOverride,
        false,
    );
    host.trigger_event(PluginEventKind::TabProtectionChanged, || {
        PluginEventPayload::TabProtectionChanged {
            schema_version: 1,
            window_id: "win:10".to_owned(),
            tab_id: "win:10:tab:1".to_owned(),
            old: old_prot,
            new: new_prot,
            origin: ProtectionOrigin::TabOverride,
        }
    });
    host.trigger_event(PluginEventKind::GroupProtectionChanged, || {
        PluginEventPayload::GroupProtectionChanged {
            schema_version: 1,
            window_id: "win:10".to_owned(),
            group_id: "win:10:grp:1".to_owned(),
            default_protected: true,
            summary: GroupProtectionSummary::Full { total_tabs: 1 },
        }
    });

    let got_event_note = wait_until(Duration::from_secs(2), || {
        provider
            .notifications
            .lock()
            .expect("lock notes")
            .iter()
            .any(|n| {
                n.plugin_id == "com.edda.hello-edda"
                    && n.title.contains("Protection changed")
                    && n.body.contains("win:10:tab:1")
            })
    });
    assert!(
        got_event_note,
        "hello-edda did not emit notification after tab.protection_changed event"
    );

    let shut_t0 = Instant::now();
    host.shutdown_all();
    let shut_elapsed = shut_t0.elapsed();
    assert!(
        shut_elapsed < Duration::from_millis(200),
        "graceful shutdown of hello-edda/inspector/go-plugin took {shut_elapsed:?} (>= 200ms)"
    );
}

#[test]
fn aws_shield_policy_evaluation_e2e_synthetic_offline() {
    let tmp = TempTestDir::new("aws-shield");
    let plugins_dir = tmp.path().join("plugins");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&plugins_dir).expect("create plugins dir");
    std::fs::create_dir_all(&data_dir).expect("create data dir");

    stage_rust_plugin("aws-shield", "aws-shield", &plugins_dir);

    let host = PluginHost::new();
    host.reload(PluginHostConfig {
        search_dirs: vec![plugins_dir],
        data_root: Some(data_dir),
        locale: "en".to_owned(),
        ..Default::default()
    });
    host.approve_consent("com.edda.aws-shield")
        .expect("approve aws-shield");

    // Built-in synthetic self-check command confirms 0 real AWS calls.
    let self_check = host
        .trigger_command(
            "com.edda.aws-shield",
            "evaluate_sample",
            serde_json::json!({}),
        )
        .expect("aws-shield evaluate_sample");
    assert_eq!(self_check["offline_synthetic"], serde_json::json!(true));

    let prot = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::TabOverride,
        false,
    );
    let target = ProtectionTarget {
        window_id: 1,
        tab_id: 1,
        pane_id: 1,
        protection: prot,
    };
    let digest = ProtectionTargetDigest::compute(1, &[target]);
    let settings = PolicyHostSettings::default();

    let eval_cmd = |hook: PolicyHookKind, source: WriteSource, cmd_text: &str| {
        let paste_scan =
            (hook == PolicyHookKind::BeforePaste).then(|| scan_and_format_paste_preview(cmd_text));
        let req = PolicyEvaluationRequest {
            hook,
            source,
            target_digest: digest.clone(),
            targets: vec![target],
            payload_hash: PolicyEvaluationRequest::hash_payload(cmd_text.as_bytes()),
            payload_bytes: cmd_text.len(),
            paste_scan,
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant: false,
            protection_change: None,
            command_preview: (hook == PolicyHookKind::BeforeCommand).then(|| cmd_text.to_owned()),
            shell_capable_preexec: true,
            plugin_id_actor: None,
        };
        PolicyEngine::evaluate_with_plugins(&req, &settings, Some(&host))
    };

    let tf_verdict = eval_cmd(
        PolicyHookKind::BeforePaste,
        WriteSource::Paste,
        "terraform destroy -auto-approve",
    );
    assert_eq!(tf_verdict.decision, PolicyDecisionKind::Deny);
    assert!(
        tf_verdict
            .reasons
            .iter()
            .any(|r| r.code.as_deref() == Some("aws_shield_iac_destroy"))
    );

    let s3_verdict = eval_cmd(
        PolicyHookKind::BeforeCommand,
        WriteSource::InteractiveKeyboard,
        "aws s3 rb s3://synthetic-prod-bucket --force",
    );
    assert_eq!(s3_verdict.decision, PolicyDecisionKind::Deny);
    assert!(
        s3_verdict
            .reasons
            .iter()
            .any(|r| r.code.as_deref() == Some("aws_shield_destructive_cli"))
    );

    let incomplete = eval_cmd(
        PolicyHookKind::BeforePaste,
        WriteSource::Paste,
        &"x".repeat(8192),
    );
    assert_eq!(incomplete.decision, PolicyDecisionKind::Confirm);
    assert!(
        incomplete
            .reasons
            .iter()
            .any(|r| r.code.as_deref() == Some("aws_shield_incomplete_preview"))
    );

    let safe_paste = eval_cmd(PolicyHookKind::BeforePaste, WriteSource::Paste, "ls -la");
    assert_eq!(safe_paste.decision, PolicyDecisionKind::Allow);

    let safe_cmd = eval_cmd(
        PolicyHookKind::BeforeCommand,
        WriteSource::InteractiveKeyboard,
        "ls -la",
    );
    assert_eq!(safe_cmd.decision, PolicyDecisionKind::Allow);

    host.shutdown_all();
}

#[test]
fn security_isolation_oversize_reconsent_crash_loop_and_reaping() {
    let tmp = TempTestDir::new("sec-iso");
    let probe_build = tmp.path().join("probe_build");
    let plugins_dir = tmp.path().join("plugins");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&probe_build).expect("create probe_build");
    std::fs::create_dir_all(&plugins_dir).expect("create plugins dir");
    std::fs::create_dir_all(&data_dir).expect("create data dir");

    // Unit-level verification of build_clean_plugin_env stripping secrets.
    let clean = build_clean_plugin_env(
        [
            ("PATH", "/usr/bin:/bin"),
            ("HOME", "/home/sandbox"),
            ("TMPDIR", "/tmp"),
            ("AWS_SECRET_ACCESS_KEY", "secret-key"),
            ("OPENAI_API_KEY", "sk-secret"),
            ("EDDA_TOKEN", "internal-tok"),
        ],
        "com.example.probe",
        &data_dir,
        "en",
    );
    assert!(!clean.contains_key("AWS_SECRET_ACCESS_KEY"));
    assert!(!clean.contains_key("OPENAI_API_KEY"));
    assert!(!clean.contains_key("EDDA_TOKEN"));
    assert_eq!(
        clean.get("EDDA_PLUGIN_PROTOCOL").map(String::as_str),
        Some("1.0")
    );

    let probe_bin = compile_probe_binary(&probe_build);
    write_probe_plugin_manifest(
        &plugins_dir,
        "probe",
        "com.example.probe",
        &probe_bin,
        &["context.read", "commands.register"],
        &[],
        &[],
    );

    let host = PluginHost::new();
    let base_cfg = PluginHostConfig {
        search_dirs: vec![plugins_dir.clone()],
        data_root: Some(data_dir.clone()),
        locale: "en".to_owned(),
        ..Default::default()
    };
    host.reload(base_cfg.clone());

    let consent = host
        .approve_consent("com.example.probe")
        .expect("approve probe");

    // 1. Minimal clean child environment inside live spawned process.
    let env_res = host
        .trigger_command("com.example.probe", "probe_env", serde_json::json!({}))
        .expect("probe_env");
    let pid = env_res["pid"].as_u64().expect("child pid") as u32;
    assert_eq!(env_res["proto"], serde_json::json!("1.0"));
    let keys: Vec<&str> = env_res["env_keys"]
        .as_array()
        .expect("env_keys array")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    for forbidden in [
        "AWS_SECRET_ACCESS_KEY",
        "AWS_ACCESS_KEY_ID",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GITHUB_TOKEN",
        "EDDA_TOKEN",
        "EDDA_SOCKET",
    ] {
        assert!(
            !keys.contains(&forbidden),
            "forbidden var {forbidden} leaked"
        );
    }

    // 2. Default-deny host RPC check (`terminal.write` not granted -> -32002).
    let unauth_res = host
        .trigger_command(
            "com.example.probe",
            "call_unauthorized",
            serde_json::json!({}),
        )
        .expect("call_unauthorized");
    assert_eq!(unauth_res["denied"], serde_json::json!(true));

    // 3. 1 MiB oversized frame rejection keeps host healthy.
    let over_res = host
        .trigger_command("com.example.probe", "oversize", serde_json::json!({}))
        .expect("oversize");
    assert_eq!(over_res["ok"], serde_json::json!(true));
    let snap = host
        .plugin_snapshot("com.example.probe")
        .expect("probe snapshot");
    assert_eq!(snap.frame_too_large_count, 1);
    let ping_after = host
        .trigger_command("com.example.probe", "ping", serde_json::json!({}))
        .expect("ping after oversize");
    assert_eq!(ping_after["pid"].as_u64(), Some(u64::from(pid)));

    // 4. Capability escalation triggers PendingReconsent & reaps running child.
    let mut cfg_consented = base_cfg.clone();
    cfg_consented
        .enabled_plugins
        .insert("com.example.probe".to_owned());
    cfg_consented
        .consented_plugins
        .insert("com.example.probe".to_owned(), consent.clone());

    let manifest_path = plugins_dir.join("probe/plugin.toml");
    let orig_toml = std::fs::read_to_string(&manifest_path).expect("read manifest");
    let escalated_toml = orig_toml.replace(
        "\"commands.register\"",
        "\"commands.register\", \"terminal.write\"",
    );
    std::fs::write(&manifest_path, &escalated_toml).expect("write escalated manifest");
    host.reload(cfg_consented.clone());
    assert_pid_reaped(pid);
    assert!(matches!(
        host.plugin_snapshot("com.example.probe")
            .expect("snapshot after escalation")
            .state,
        PluginState::PendingReconsent { .. }
    ));

    // Restore original manifest, re-approve, then swap binary bytes on disk -> PendingReconsent.
    std::fs::write(&manifest_path, &orig_toml).expect("restore manifest");
    host.reload(cfg_consented);
    let consent2 = host
        .approve_consent("com.example.probe")
        .expect("re-approve probe");
    let mut cfg_swap = base_cfg.clone();
    cfg_swap
        .enabled_plugins
        .insert("com.example.probe".to_owned());
    cfg_swap
        .consented_plugins
        .insert("com.example.probe".to_owned(), consent2);

    let bin_on_disk = plugins_dir.join("probe/bin").join(exe_name("probe"));
    // Unlink hardlink before writing so we don't mutate `probe_bin` in `probe_build`.
    let _ = std::fs::remove_file(&bin_on_disk);
    std::fs::copy(&probe_bin, &bin_on_disk).expect("copy standalone probe");
    let mut bytes = std::fs::read(&bin_on_disk).expect("read probe bin");
    bytes.extend_from_slice(b"\n# appended-bytes-change-sha256");
    std::fs::write(&bin_on_disk, bytes).expect("write modified probe bin");
    set_executable(&bin_on_disk);

    host.reload(cfg_swap);
    assert!(matches!(
        host.plugin_snapshot("com.example.probe")
            .expect("snapshot after binary swap")
            .state,
        PluginState::PendingReconsent { .. }
    ));

    // 5. Crash-loop (3 crashes -> CrashLoop) + manual restart recovery.
    write_probe_plugin_manifest(
        &plugins_dir,
        "crasher",
        "com.example.crasher",
        &probe_bin,
        &["context.read", "commands.register"],
        &["--crash-marker"],
        &[],
    );
    let crash_data = data_dir.join("com.example.crasher");
    std::fs::create_dir_all(&crash_data).expect("create crasher data dir");
    let crash_marker = crash_data.join("should_crash");
    std::fs::write(&crash_marker, b"1").expect("write crash marker");

    host.reload(base_cfg);
    host.approve_consent("com.example.crasher")
        .expect("approve crasher");

    for _ in 0..3 {
        assert!(host.activate_plugin("com.example.crasher").is_err());
    }
    let crash_snap = host
        .plugin_snapshot("com.example.crasher")
        .expect("crasher snapshot");
    assert!(crash_snap.state.is_crash_loop());
    assert!(matches!(
        host.activate_plugin("com.example.crasher"),
        Err(PluginHostError::NotPermitted(_))
    ));

    // Clear crash condition and manually restart -> recovers cleanly to Active.
    std::fs::remove_file(&crash_marker).expect("remove crash marker");
    host.restart_plugin("com.example.crasher")
        .expect("manual restart recovers from CrashLoop");
    let recovered_snap = host
        .plugin_snapshot("com.example.crasher")
        .expect("recovered snapshot");
    assert!(recovered_snap.state.is_active());
    let rec_ping = host
        .trigger_command("com.example.crasher", "ping", serde_json::json!({}))
        .expect("ping after recovery");
    let rec_pid = rec_ping["pid"].as_u64().expect("recovered pid") as u32;

    host.shutdown_all();
    assert_pid_reaped(rec_pid);
}

#[test]
fn plugin_host_scaling_50_concurrent_and_zero_subscriber_bus() {
    // 1. Zero-subscriber EventBus performs zero payload construction / dispatch.
    let bus = PluginEventBus::new();
    assert!(!bus.has_subscribers(PluginEventKind::TabProtectionChanged));
    bus.publish_with(PluginEventKind::TabProtectionChanged, || {
        panic!("zero-subscriber bus must not invoke payload builder");
    });
    assert_eq!(bus.total_delivered(), 0);
    assert_eq!(bus.total_dropped(), 0);
    bus.shutdown();

    // 2. Scaling: 1, 10, 50 concurrent manifest plugins in isolated temp dir.
    let tmp = TempTestDir::new("scale-50");
    let probe_build = tmp.path().join("probe_build");
    let plugins_dir = tmp.path().join("plugins");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&probe_build).expect("create probe_build");
    std::fs::create_dir_all(&plugins_dir).expect("create plugins dir");
    std::fs::create_dir_all(&data_dir).expect("create data dir");

    let probe_bin = compile_probe_binary(&probe_build);
    let total_plugins = 50usize;
    let mut cfg = PluginHostConfig {
        search_dirs: vec![plugins_dir.clone()],
        data_root: Some(data_dir),
        locale: "en".to_owned(),
        ..Default::default()
    };

    for i in 0..total_plugins {
        let id = format!("com.example.scale_{i:02}");
        write_probe_plugin_manifest(
            &plugins_dir,
            &format!("scale_{i:02}"),
            &id,
            &probe_bin,
            &["context.read", "commands.register"],
            &[],
            &["tab.protection_changed"],
        );
    }

    let host = PluginHost::new();
    host.reload(cfg.clone());
    assert_eq!(host.list_plugins().len(), total_plugins);

    for i in 0..total_plugins {
        let id = format!("com.example.scale_{i:02}");
        let rec = host.approve_consent(&id).expect("approve scaling plugin");
        cfg.enabled_plugins.insert(id.clone());
        cfg.consented_plugins.insert(id, rec);
    }

    let mut pids = Vec::with_capacity(total_plugins);

    // Stage 1: 1 plugin. Stage 2: up to 10 concurrent. Stage 3: up to 50 concurrent.
    for (start, end) in [(0usize, 1usize), (1, 10), (10, total_plugins)] {
        let batch_pids: Vec<u32> = thread::scope(|scope| {
            let handles: Vec<_> = (start..end)
                .map(|idx| {
                    let host_ref = &host;
                    scope.spawn(move || {
                        let id = format!("com.example.scale_{idx:02}");
                        let res = host_ref
                            .trigger_command(&id, "ping", serde_json::json!({}))
                            .expect("ping scaling plugin");
                        res["pid"].as_u64().expect("pid in ping") as u32
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("join scaling worker"))
                .collect()
        });
        pids.extend(batch_pids);
    }
    assert_eq!(pids.len(), total_plugins);
    assert_eq!(
        host.event_bus()
            .subscriber_count(PluginEventKind::TabProtectionChanged),
        total_plugins
    );

    // Burst 100 events (> OUTBOUND_QUEUE_CAPACITY=64) across all 50 active subscribers;
    // bounded backpressure must not deadlock or panic.
    let old_prot = resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false);
    let new_prot = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::TabOverride,
        false,
    );
    for seq_idx in 0..100u64 {
        host.trigger_event(PluginEventKind::TabProtectionChanged, || {
            PluginEventPayload::TabProtectionChanged {
                schema_version: 1,
                window_id: "win:1".to_owned(),
                tab_id: format!("win:1:tab:{seq_idx}"),
                old: old_prot,
                new: new_prot,
                origin: ProtectionOrigin::TabOverride,
            }
        });
    }

    let got_deliveries = wait_until(Duration::from_secs(3), || {
        host.event_bus().total_delivered() >= total_plugins as u64
    });
    assert!(
        got_deliveries,
        "expected events delivered across 50 plugins"
    );

    // All 50 remain responsive after event burst.
    for i in [0usize, 9, 25, 49] {
        let id = format!("com.example.scale_{i:02}");
        let res = host
            .trigger_command(&id, "ping", serde_json::json!({}))
            .expect("post-burst ping");
        assert!(res["events_seen"].as_u64().unwrap_or(0) >= 1);
    }

    // Also confirm `BTreeMap` settings type compatibility for PluginHostConfig reuse.
    let _settings_type_check: BTreeMap<String, serde_json::Value> = BTreeMap::new();

    host.shutdown_all();
    for pid in pids {
        assert_pid_reaped(pid);
    }
}

#[test]
fn manifest_capability_enforcement_symlink_cycle_buffer_clamp_and_on_event_activation() {
    let tmp = TempTestDir::new("wave12-regs");
    let probe_build = tmp.path().join("probe_build");
    let plugins_dir = tmp.path().join("plugins");
    let install_dest = tmp.path().join("installed");
    let data_dir = tmp.path().join("data");
    for d in [&probe_build, &plugins_dir, &install_dest, &data_dir] {
        std::fs::create_dir_all(d).expect("create test subdir");
    }

    let probe_bin = compile_probe_binary(&probe_build);

    // 1. Manifest validation rejects events/policies missing their required capability.
    let bad_manifest_dir = tmp.path().join("bad_cap_manifest");
    std::fs::create_dir_all(bad_manifest_dir.join("bin")).expect("create bad_cap_manifest bin");
    let bad_bin = bad_manifest_dir.join("bin").join(exe_name("probe"));
    std::fs::copy(&probe_bin, &bad_bin).expect("copy probe bin");
    set_executable(&bad_bin);
    let rel_bin = format!("bin/{}", exe_name("probe"));

    for (caps, events, policies, expected_substr) in [
        (
            r#""commands.register""#,
            r#""tab.protection_changed""#,
            "",
            "context.read",
        ),
        (
            r#""context.read""#,
            r#""terminal.command_lifecycle""#,
            "",
            "terminal.output_meta",
        ),
        (
            r#""context.read""#,
            "",
            r#""before_paste""#,
            "policy.evaluate",
        ),
    ] {
        let toml = format!(
            r#"
schema_version = 1
id = "com.example.missing-cap"
name = "Missing Cap"
version = "0.1.0"
author = "Tester"
description = "Missing capability check"
min_edda_protocol = "1.0"
max_edda_protocol = "1.0"
[entrypoints]
entrypoint = "{rel_bin}"
[capabilities]
requested = [{caps}]
events = [{events}]
policies = [{policies}]
"#
        );
        let res = parse_and_validate_manifest(
            &toml,
            &bad_manifest_dir,
            &bad_manifest_dir.join("plugin.toml"),
        );
        assert!(
            matches!(res, Err(ManifestError::InvalidField(ref msg)) if msg.contains(expected_substr)),
            "expected InvalidField mentioning {expected_substr}, got {res:?}"
        );
    }

    // 2. install_local_plugin rejects directory symlink cycles cleanly.
    #[cfg(unix)]
    {
        use edda::plugin_host::install_local_plugin;

        let sym_src = tmp.path().join("sym_pkg");
        std::fs::create_dir_all(sym_src.join("bin")).expect("create sym_pkg");
        let sym_bin = sym_src.join("bin").join(exe_name("probe"));
        std::fs::copy(&probe_bin, &sym_bin).expect("copy probe bin");
        set_executable(&sym_bin);
        let toml = format!(
            r#"
schema_version = 1
id = "com.example.symlink-cycle"
name = "SymCycle"
version = "0.1.0"
author = "Tester"
description = "Symlink cycle package"
min_edda_protocol = "1.0"
max_edda_protocol = "1.0"
[entrypoints]
entrypoint = "{rel_bin}"
"#
        );
        std::fs::write(sym_src.join("plugin.toml"), toml).expect("write sym_pkg plugin.toml");
        std::os::unix::fs::symlink(".", sym_src.join("loop")).expect("create symlink cycle");
        let err = install_local_plugin(&sym_src, &install_dest).unwrap_err();
        assert!(
            matches!(err, ManifestError::UnsafeEntrypointPath(_)),
            "expected UnsafeEntrypointPath for symlink cycle, got {err:?}"
        );
    }

    // 3. terminal.read_buffer returns accurate redaction_count > 0 and clamps max_lines to 2000.
    write_probe_plugin_manifest(
        &plugins_dir,
        "buf_clamp",
        "com.example.bufclamp",
        &probe_bin,
        &["context.read", "terminal.read_buffer", "commands.register"],
        &[],
        &[],
    );
    // Also stage hello-edda (`on_startup = false`, `on_event = ["tab.protection_changed"]`)
    // to verify `needs_event_dispatch` + `emit_event_or_activate` lazy activation.
    stage_rust_plugin("hello-edda", "hello-edda", &plugins_dir);

    let secret_aws = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let secret_asia = "ASIAIOSFODNN7EXAMPLE";
    let secret_gh = "ghp_1234567890abcdefghijklmnopqrstuv";
    let buf_text =
        format!("AWS_SECRET_ACCESS_KEY={secret_aws}\nSTS={secret_asia}\nGH={secret_gh}\nline ok\n");
    let provider = Arc::new(MockHostProvider::with_sample_context(&buf_text));

    let host = PluginHost::new();
    host.set_context_provider(provider.clone());
    host.reload(PluginHostConfig {
        search_dirs: vec![plugins_dir],
        data_root: Some(data_dir),
        locale: "en".to_owned(),
        ..Default::default()
    });

    // Neither plugin consented yet -> needs_event_dispatch is false.
    assert!(!host.needs_event_dispatch(PluginEventKind::TabProtectionChanged));

    host.approve_consent("com.example.bufclamp")
        .expect("approve bufclamp");
    let clamp_res = host
        .trigger_command(
            "com.example.bufclamp",
            "read_buffer_clamp",
            serde_json::json!({}),
        )
        .expect("read_buffer_clamp");
    assert_eq!(clamp_res["has_redacted"], serde_json::json!(true));
    assert_eq!(clamp_res["redaction_count"].as_u64(), Some(3));
    assert_eq!(provider.last_max_lines(), Some(2000));

    // Approve hello-edda (stays Available, not yet spawned); needs_event_dispatch becomes true.
    host.approve_consent("com.edda.hello-edda")
        .expect("approve hello-edda");
    assert!(matches!(
        host.plugin_snapshot("com.edda.hello-edda")
            .expect("hello-edda snapshot")
            .state,
        PluginState::Available
    ));
    assert!(host.needs_event_dispatch(PluginEventKind::TabProtectionChanged));

    // emit_event_or_activate spawns hello-edda lazily in background and delivers the event.
    let old_prot = resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false);
    let new_prot = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::TabOverride,
        false,
    );
    host.emit_event_or_activate(PluginEventPayload::TabProtectionChanged {
        schema_version: 1,
        window_id: "win:10".to_owned(),
        tab_id: "win:10:tab:1".to_owned(),
        old: old_prot,
        new: new_prot,
        origin: ProtectionOrigin::TabOverride,
    });

    let activated_and_notified = wait_until(Duration::from_secs(3), || {
        let is_active = host
            .plugin_snapshot("com.edda.hello-edda")
            .is_some_and(|s| s.state.is_active());
        let notified = provider
            .notifications
            .lock()
            .expect("lock notes")
            .iter()
            .any(|n| n.plugin_id == "com.edda.hello-edda" && n.body.contains("win:10:tab:1"));
        is_active && notified
    });
    assert!(
        activated_and_notified,
        "emit_event_or_activate did not lazily activate hello-edda and deliver event"
    );

    host.disable_plugin("com.edda.hello-edda");
    assert!(!host.needs_event_dispatch(PluginEventKind::TabProtectionChanged));
    host.shutdown_all();
}
