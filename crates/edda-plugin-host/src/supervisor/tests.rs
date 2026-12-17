use super::*;
#[cfg(unix)]
use edda_security_core::execution::ExecutionPolicy;
#[cfg(unix)]
use edda_security_core::policy::PolicyScopeLevel;
#[cfg(unix)]
use edda_security_core::protection::ScopeTargetDigest;
#[cfg(unix)]
use edda_security_core::scopes::HostCapability;

#[test]
fn clean_env_strips_secrets_and_internal_tokens() {
    let vars = [
        ("PATH", "/usr/bin:/bin"),
        ("HOME", "/home/tester"),
        ("TMPDIR", "/tmp"),
        ("SystemDrive", "C:"),
        ("WINDIR", "C:\\Windows"),
        ("COMSPEC", "C:\\Windows\\System32\\cmd.exe"),
        ("PATHEXT", ".COM;.EXE;.BAT"),
        ("TEMP", "C:\\Temp"),
        ("TMP", "C:\\Temp"),
        ("USERPROFILE", "C:\\Users\\tester"),
        ("APPDATA", "C:\\Users\\tester\\AppData\\Roaming"),
        ("LOCALAPPDATA", "C:\\Users\\tester\\AppData\\Local"),
        ("SYSTEMROOT", "C:\\Windows"),
        ("AWS_SECRET_ACCESS_KEY", "supersecret"),
        ("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE"),
        ("GITHUB_TOKEN", "ghp_secret"),
        ("OPENAI_API_KEY", "sk-secret"),
        ("ANTHROPIC_API_KEY", "sk-ant-secret"),
        ("SSH_AUTH_SOCK", "/tmp/ssh-agent.sock"),
        ("EDDA_SOCKET", "/tmp/edda.sock"),
        ("EDDA_TOKEN", "internal-token"),
    ];
    let clean = build_clean_plugin_env(
        vars,
        "com.example.test",
        Path::new("/tmp/data/com.example.test"),
        "es",
    );

    assert_eq!(
        clean.get("EDDA_PLUGIN_PROTOCOL").map(String::as_str),
        Some("1.0")
    );
    assert_eq!(
        clean.get("EDDA_PLUGIN_ID").map(String::as_str),
        Some("com.example.test")
    );
    assert_eq!(clean.get("EDDA_LOCALE").map(String::as_str), Some("es"));
    assert!(clean.contains_key("EDDA_PLUGIN_DATA_DIR"));

    for forbidden in [
        "AWS_SECRET_ACCESS_KEY",
        "AWS_ACCESS_KEY_ID",
        "GITHUB_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "SSH_AUTH_SOCK",
        "EDDA_SOCKET",
        "EDDA_TOKEN",
    ] {
        assert!(
            !clean.contains_key(forbidden),
            "secret env {forbidden} leaked into clean plugin env"
        );
    }
}

#[cfg(unix)]
fn fresh_temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("edda-sup-test-{label}-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
mod negotiation;
#[cfg(unix)]
struct MockContextProvider {
    buffer: String,
}

#[cfg(unix)]
impl PluginHostContextProvider for MockContextProvider {
    fn snapshot(&self) -> crate::ContextSnapshotV1 {
        crate::ContextSnapshotV1 {
            schema_version: 1,
            protection_epoch: 7,
            active_window_id: Some("win:1".to_owned()),
            active_tab_id: Some("win:1:tab:2".to_owned()),
            active_pane_id: Some("win:1:pane:3".to_owned()),
            windows: Vec::new(),
        }
    }

    fn read_terminal_buffer(
        &self,
        _pane_external_id: &str,
        _max_lines: usize,
    ) -> Result<String, HostActionError> {
        Ok(self.buffer.clone())
    }

    fn send_terminal_input(
        &self,
        _plugin_id: &str,
        _pane_external_id: &str,
        _text: &str,
        propose_only: bool,
    ) -> Result<crate::TerminalWriteOutcome, HostActionError> {
        if propose_only {
            Ok(crate::TerminalWriteOutcome::ProposalQueued)
        } else {
            Err(HostActionError::RequiresConfirmation(
                "protected tab".to_owned(),
            ))
        }
    }

    fn notify_ui(&self, _notification: PluginNotification) {}
}

#[cfg(unix)]
fn write_unix_plugin(
    plugins_dir: &Path,
    dir_name: &str,
    id: &str,
    caps: &str,
    policies: &str,
    on_startup: bool,
    script_body: &str,
) {
    use std::os::unix::fs::PermissionsExt;
    let pdir = plugins_dir.join(dir_name);
    std::fs::create_dir_all(pdir.join("bin")).unwrap();
    let bin_path = pdir.join("bin/plugin");
    std::fs::write(&bin_path, script_body).unwrap();
    std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    let toml = format!(
        r#"
schema_version = 1
id = "{id}"
name = "Test Plugin {id}"
version = "0.1.0"
author = "Test Suite"
description = "Mock stdio JSON-RPC plugin"
min_edda_protocol = "1.0"
max_edda_protocol = "1.0"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_startup = {on_startup}
on_command = true

[capabilities]
requested = [{caps}]
events = ["tab.protection_changed"]
policies = [{policies}]

[contributions]
[[contributions.commands]]
id = "inspect"
title_en = "Inspect"
title_es = "Inspeccionar"
"#
    );
    std::fs::write(pdir.join("plugin.toml"), toml).unwrap();
}

#[cfg(unix)]
mod lifecycle;
#[cfg(unix)]
fn write_raw_unix_plugin(plugin_dir: &Path, script_body: &str, manifest_toml: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(plugin_dir.join("bin")).unwrap();
    let bin_path = plugin_dir.join("bin/plugin");
    std::fs::write(&bin_path, format!("#!/usr/bin/env python3\n{script_body}")).unwrap();
    std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(plugin_dir.join("plugin.toml"), manifest_toml).unwrap();
}

#[cfg(unix)]
mod agent;
#[cfg(unix)]
mod shutdown;
