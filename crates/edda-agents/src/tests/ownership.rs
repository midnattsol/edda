use super::*;
use serde_json::{Value, json};

fn record(path: &Path) -> PathBuf {
    let name = path.file_name().unwrap().to_str().unwrap();
    path.with_file_name(format!(".{name}.edda-state.json"))
}

fn assert_preserved(profile: &Profile, kind: Harness) {
    let paths = profile.paths(kind);
    let path = &paths.mcp_path;
    let before = fs::read(path).unwrap();
    let state = fs::read(record(path)).ok();
    assert_eq!(
        profile.inspect(kind, Command::Saved, None).mcp_status,
        ConfigStatus::Missing
    );
    assert!(matches!(
        setup(profile, Command::Default).apply(&[kind]),
        Err(InstallError::OverwriteRequiresConsent(_))
    ));
    assert_eq!(fs::read(path).unwrap(), before);
    assert_eq!(fs::read(record(path)).ok(), state);
    let removed = remove(profile).apply(&[kind]).unwrap();
    assert!(!removed[0].mcp);
    assert_eq!(fs::read(path).unwrap(), before);
    assert_eq!(fs::read(record(path)).ok(), state);
}

fn manual(kind: Harness, command: &str) -> String {
    match kind.mcp.format {
        McpFormat::TomlStdio => format!(
            "[mcp_servers.edda]\ncommand = {}\nargs = [\"mcp\"]\nenv_vars = [\"EDDA_SOCKET\", \"EDDA_PANE_ID\"]\n",
            toml_edit::Value::from(command)
        ),
        McpFormat::JsonLocal => json!({
            "mcp": { "servers": { "edda": {
                "type": "local", "command": [command, "mcp"],
                "environment": {"EDDA_SOCKET": "{env:EDDA_SOCKET}", "EDDA_PANE_ID": "{env:EDDA_PANE_ID}"}
            }}}
        }).to_string(),
        _ => json!({"mcpServers": {"edda": {
            "command": command, "args": ["mcp"], "env":{"TEAM":"user"}
        }}}).to_string(),
    }
}

#[test]
fn executable_names_and_forwarded_environment_do_not_establish_ownership() {
    let dir = tempfile::tempdir().unwrap();
    let profile = profile(dir.path());
    for kind in Harness::all() {
        let path = profile.paths(kind).mcp_path;
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        for name in [
            "edda",
            "edda.exe",
            "/opt/manual/bin/edda",
            "edda-custom-mcp",
            "éabc",
            "café",
            "árbol.exe",
            "ñ",
            &resolve_edda_mcp_command(),
        ] {
            fs::write(&path, manual(kind, name)).unwrap();
            assert_preserved(&profile, kind);
            assert!(!record(&path).exists());
        }
    }
}

#[test]
fn neighboring_comments_do_not_mark_a_codex_server() {
    let dir = tempfile::tempdir().unwrap();
    let profile = profile(dir.path());
    let kind = harness("codex");
    let path = profile.paths(kind).mcp_path;
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    for prefix in [
        "# BEGIN EDDA MCP\n[mcp_servers.work]\ncommand = \"test\"\n# END EDDA MCP\n",
        "# edda_adapter_id = \"com.edda.mcp.codex\"\n[mcp_servers.work]\ncommand = \"test\"\n",
        "# example: edda_adapter_id = \"com.edda.mcp.codex\"\n",
    ] {
        fs::write(
            &path,
            format!("{prefix}{}", manual(kind, &resolve_edda_mcp_command())),
        )
        .unwrap();
        assert_preserved(&profile, kind);
    }
}

#[test]
fn replacing_the_executable_revokes_ownership_even_when_the_marker_survives() {
    for kind in Harness::all() {
        for command in [Command::Default, Command::Explicit("/opt/custom/launcher")] {
            let dir = tempfile::tempdir().unwrap();
            let profile = profile(dir.path());
            setup(&profile, command).apply(&[kind]).unwrap();
            let path = profile.paths(kind).mcp_path;
            let source = fs::read_to_string(&path).unwrap();
            let replacement = "/opt/team/edda-custom-mcp";
            let changed = if kind == harness("codex") {
                let mut doc: toml_edit::DocumentMut = source.parse().unwrap();
                doc["mcp_servers"]["edda"]["command"] = toml_edit::value(replacement);
                doc.to_string()
            } else {
                let mut doc: Value = serde_json::from_str(&source).unwrap();
                if kind == harness("opencode") {
                    doc["mcp"]["servers"]["edda"]["command"][0] = json!(replacement);
                } else {
                    doc["mcpServers"]["edda"]["command"] = json!(replacement);
                }
                doc.to_string()
            };
            assert_ne!(source, changed);
            fs::write(path, changed).unwrap();
            assert_preserved(&profile, kind);
        }
    }
}

#[test]
fn changing_arguments_or_transport_also_revokes_ownership() {
    let dir = tempfile::tempdir().unwrap();
    let profile = profile(dir.path());
    for kind in Harness::all() {
        setup(&profile, Command::Explicit("launcher"))
            .apply(&[kind])
            .unwrap();
        let path = profile.paths(kind).mcp_path;
        let text = fs::read_to_string(&path).unwrap();
        let altered = match kind.mcp.format {
            McpFormat::JsonLocal => text.replace("\"local\"", "\"remote\""),
            _ => text.replace("\"mcp\"", "\"different\""),
        };
        assert_ne!(text, altered);
        fs::write(&path, altered).unwrap();
        assert_preserved(&profile, kind);
    }
}

#[test]
fn state_is_private_and_removed_when_no_longer_needed() {
    let dir = tempfile::tempdir().unwrap();
    let profile = profile(dir.path());
    let custom = "/opt/launch/edda-custom";
    setup(&profile, Command::Explicit(custom))
        .apply(&Harness::all().collect::<Vec<_>>())
        .unwrap();
    for kind in Harness::all() {
        let path = profile.paths(kind).mcp_path;
        let state = record(&path);
        let parsed: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
        assert_eq!(parsed["installed_command"], custom);
        assert_eq!(parsed["edda_adapter_id"], kind.mcp_managed_id());
        assert_eq!(parsed["custom_edda_bin"], true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&state).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(
            profile.inspect(kind, Command::Saved, None).mcp_status,
            ConfigStatus::Configured
        );
        assert_eq!(
            profile
                .inspect(kind, Command::Explicit("/other"), None)
                .mcp_status,
            ConfigStatus::Stale
        );

        // Updating the skill in Settings must retain the saved binary.
        let result = setup(&profile, Command::Saved).apply(&[kind]).unwrap();
        assert!(!result[0].any_modified());
        assert_eq!(
            fs::read_to_string(&path).unwrap().matches(custom).count(),
            1
        );
        setup(&profile, Command::Default).apply(&[kind]).unwrap();
        if kind == harness("opencode") {
            let parsed: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
            assert_eq!(parsed["custom_edda_bin"], false);
        } else {
            assert!(!state.exists());
        }
        remove(&profile).apply(&[kind]).unwrap();
        assert!(!state.exists());
    }
}

#[test]
fn opencode_without_a_record_is_never_claimed_or_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let profile = profile(dir.path());
    let kind = harness("opencode");
    setup(&profile, Command::Default).apply(&[kind]).unwrap();
    let path = profile.paths(kind).mcp_path;
    fs::remove_file(record(&path)).unwrap();
    assert_preserved(&profile, kind);
}

#[cfg(unix)]
#[test]
fn sidecar_symlinks_are_rejected_before_touching_the_config() {
    let dir = tempfile::tempdir().unwrap();
    let profile = profile(dir.path());
    let outside = dir.path().join("unrelated");
    fs::write(&outside, "original").unwrap();
    for kind in Harness::all() {
        let path = profile.paths(kind).mcp_path;
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, record(&path)).unwrap();
        let result = setup(&profile, Command::Explicit("/bin/custom")).apply(&[kind]);
        assert!(matches!(result, Err(InstallError::UnsafeTargetPath(_))));
        assert!(!path.exists());
        assert_eq!(fs::read_to_string(&outside).unwrap(), "original");
    }
}
