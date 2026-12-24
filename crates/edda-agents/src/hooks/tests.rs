use super::*;

#[test]
fn native_antigravity_hooks_preserve_other_groups() {
    let mut adapter = Adapter::find("agy").unwrap();
    let exe = std::env::current_exe().unwrap();
    static BIN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    adapter.binary = BIN.get_or_init(|| exe.file_stem().unwrap().to_str().unwrap().to_owned());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hooks.json");
    let user = serde_json::json!({"lint":{"enabled":false}});
    std::fs::write(&path, user.to_string()).unwrap();
    let consent = InstallConsent::allow_update();
    adapter.update_hooks(&path, true, &consent).unwrap();
    assert_eq!(adapter.hook_status(&path), HookStatus::Configured);
    let read =
        || serde_json::from_slice::<serde_json::Value>(&std::fs::read(&path).unwrap()).unwrap();
    let group = &read()[adapter.adapter_id];
    assert_eq!(group["enabled"], true);
    for event in ["SessionStart", "PreInvocation", "Stop"] {
        let handlers = group[event].as_array().expect("event handlers array");
        assert_eq!(handlers.len(), 1);
        assert_eq!(handlers[0]["type"], "command");
        assert_eq!(handlers[0]["timeout"], 5);
        assert!(
            handlers[0]["command"]
                .as_str()
                .unwrap()
                .ends_with(" turn-hook")
        );
    }
    assert!(
        !adapter
            .update_hooks(&path, true, &consent)
            .unwrap()
            .modified
    );

    // Legacy group without `"enabled": true` / `"timeout"` is Stale and upgrades cleanly.
    let mut legacy = read();
    legacy[adapter.adapter_id] = serde_json::json!({
        "SessionStart": [{ "type": "command", "command": "old turn-hook" }],
        "PreInvocation": [{ "type": "command", "command": "old turn-hook" }],
        "Stop": [{ "type": "command", "command": "old turn-hook" }],
    });
    std::fs::write(&path, serde_json::to_vec_pretty(&legacy).unwrap()).unwrap();
    assert_eq!(adapter.hook_status(&path), HookStatus::Stale);
    assert!(
        adapter
            .update_hooks(&path, true, &consent)
            .unwrap()
            .modified
    );
    assert_eq!(adapter.hook_status(&path), HookStatus::Configured);

    adapter.update_hooks(&path, false, &consent).unwrap();
    assert_eq!(read(), user);
}

#[test]
fn repair_updates_only_managed_claude_hooks() {
    let mut adapter = Adapter::find("claude").unwrap();
    // Exercise the real path resolver without requiring a system adapter.
    let exe = std::env::current_exe().unwrap();
    static BIN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    adapter.binary = BIN.get_or_init(|| exe.file_stem().unwrap().to_str().unwrap().to_owned());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let stale = serde_json::json!({"edda_adapter_id":adapter.adapter_id,"hooks":[{"command":"edda-adapter-claude-code hook"}]});
    let user = serde_json::json!({"hooks":[{"command":"echo edda-adapter-claude"}]});
    std::fs::write(
        &path,
        serde_json::json!({"hooks":{"PreToolUse":[user]}}).to_string(),
    )
    .unwrap();
    assert_eq!(adapter.hook_status(&path), HookStatus::Missing);
    std::fs::write(
        &path,
        serde_json::json!({"hooks":{"PreToolUse":[user,stale,stale]}}).to_string(),
    )
    .unwrap();
    assert_eq!(adapter.hook_status(&path), HookStatus::Stale);
    let consent = InstallConsent::allow_update();
    let _ = adapter.update_hooks(&path, true, &consent).unwrap();
    assert!(
        !adapter
            .update_hooks(&path, true, &consent)
            .unwrap()
            .modified
    );
    assert_eq!(adapter.hook_status(&path), HookStatus::Configured);
    let root: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(root["hooks"]["PreToolUse"][0], user);
    assert!(
        root["hooks"]["Stop"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .ends_with(" turn-hook")
    );
    adapter.update_hooks(&path, false, &consent).unwrap();
    let root: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(root["hooks"]["PreToolUse"], serde_json::json!([user]));
    assert_eq!(root["hooks"]["Stop"], serde_json::json!([]));
}

#[cfg(unix)]
#[test]
fn shell_receives_a_single_literal_executable_path() {
    let path = "/Applications/Daniel's Edda $HOME.app/Contents/MacOS/edda";
    let result = std::process::Command::new("/bin/sh")
        .args(["-c", &format!("printf '%s' {}", quote_path(path))])
        .output()
        .unwrap();
    assert!(result.status.success());
    assert_eq!(result.stdout, path.as_bytes());
}

#[test]
fn cli_aliases_select_the_same_hooks_as_settings() {
    for (alias, key) in [
        ("agy", "antigravity"),
        ("claude-code", "claude"),
        ("gemini-cli", "gemini"),
        ("codex", "codex"),
    ] {
        let from_settings = Adapter::all().find(|a| a.key == key).unwrap();
        let from_cli = Adapter::find(alias).unwrap();
        assert_eq!(from_cli, from_settings);
        assert_eq!(from_cli.hook_entry().ok(), from_settings.hook_entry().ok());
    }
    assert!(Adapter::find("unknown").is_none());
}

#[test]
fn adapter_install_builds_real_adapter_hook_command() {
    let entry = Adapter::find("claude")
        .unwrap()
        .hook_entry_for(std::path::Path::new("/opt/edda/edda-adapter-claude-code"))
        .unwrap();
    let hook = &entry["hooks"][0];
    assert!(
        hook["command"]
            .as_str()
            .unwrap()
            .ends_with("edda-adapter-claude-code' managed-hook")
    );
    assert_eq!(hook["onFailure"], "block");
}
