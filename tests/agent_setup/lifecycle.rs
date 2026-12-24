use super::*;

#[test]
fn agents_cli_setup_idempotency_status_isolation_and_uninstall_e2e() {
    let target_home = temp_dir("target-home");
    let decoy_home = temp_dir("decoy-home");
    let decoy_xdg = temp_dir("decoy-xdg");
    let runtime_dir = temp_dir("runtime");

    // Pre-seed realistic existing user configs across all 4 harnesses inside target_home.
    let agy_dir = target_home.path().join(".gemini/config");
    fs::create_dir_all(&agy_dir).unwrap();
    let agy_mcp_path = agy_dir.join("mcp_config.json");
    let agy_initial = json!({
        "theme": "nord",
        "mcpServers": {
            "other": { "command": "other-agy-mcp", "args": ["--stdio"] }
        }
    });
    fs::write(
        &agy_mcp_path,
        serde_json::to_string_pretty(&agy_initial).unwrap(),
    )
    .unwrap();

    let claude_dir = target_home.path().join(".claude");
    fs::create_dir_all(&claude_dir).unwrap();
    let claude_mcp_path = target_home.path().join(".claude.json");
    let claude_initial = json!({
        "numStartups": 12,
        "hooks": {
            "PreToolUse": [{ "matcher": "Bash", "hooks": [{ "type": "command", "command": "echo user-hook" }] }]
        },
        "mcpServers": {
            "other": { "command": "other-claude-mcp", "args": [] }
        }
    });
    fs::write(
        &claude_mcp_path,
        serde_json::to_string_pretty(&claude_initial).unwrap(),
    )
    .unwrap();

    let codex_dir = target_home.path().join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();
    let codex_mcp_path = codex_dir.join("config.toml");
    let codex_initial = "\
# Personal Codex config comment
model = \"o3\"
# [mcp_servers.edda]
# command = \"commented-out\"

[mcp_servers.other]
command = \"other-codex-mcp\"
args = [\"serve\"]
";
    fs::write(&codex_mcp_path, codex_initial).unwrap();

    let opencode_dir = target_home.path().join(".config/opencode");
    fs::create_dir_all(&opencode_dir).unwrap();
    let opencode_mcp_path = opencode_dir.join("opencode.json");
    let opencode_initial = json!({
        "$schema": "https://opencode.ai/config.json",
        "mcp": {
            "other": { "type": "remote", "url": "https://mcp.example.com/sse" }
        }
    });
    fs::write(
        &opencode_mcp_path,
        serde_json::to_string_pretty(&opencode_initial).unwrap(),
    )
    .unwrap();

    let home_str = target_home.path().to_str().unwrap();

    // 1. Without --yes, mutating setup must fail with exit code 2 and leave files untouched.
    let no_yes = run_edda_agents(
        decoy_home.path(),
        Some(decoy_xdg.path()),
        runtime_dir.path(),
        &["setup", "all", "--home", home_str],
    );
    assert_eq!(
        no_yes.status.code(),
        Some(2),
        "expected exit 2 without --yes, got {:?}",
        no_yes.status
    );
    assert!(backup_files_in(&agy_dir).is_empty());
    assert!(backup_files_in(target_home.path()).is_empty());
    assert!(backup_files_in(&codex_dir).is_empty());
    assert!(backup_files_in(&opencode_dir).is_empty());
    assert_eq!(fs::read_to_string(&codex_mcp_path).unwrap(), codex_initial);

    // 2. Setup all with explicit --home, --edda-bin, and --yes (ignoring decoy HOME & XDG_CONFIG_HOME).
    let setup_custom_bin = run_edda_agents(
        decoy_home.path(),
        Some(decoy_xdg.path()),
        runtime_dir.path(),
        &[
            "setup",
            "all",
            "--home",
            home_str,
            "--edda-bin",
            "/usr/local/bin/edda",
            "--yes",
        ],
    );
    assert!(
        setup_custom_bin.status.success(),
        "setup failed: {}",
        String::from_utf8_lossy(&setup_custom_bin.stderr)
    );

    // Verify backups were created for all 4 pre-existing config files.
    let agy_baks_1 = backup_files_in(&agy_dir);
    let claude_baks_1 = backup_files_in(target_home.path());
    let codex_baks_1 = backup_files_in(&codex_dir);
    let opencode_baks_1 = backup_files_in(&opencode_dir);
    assert_eq!(agy_baks_1.len(), 1, "expected 1 Antigravity backup");
    assert_eq!(claude_baks_1.len(), 1, "expected 1 Claude backup");
    assert_eq!(codex_baks_1.len(), 1, "expected 1 Codex backup");
    assert_eq!(opencode_baks_1.len(), 1, "expected 1 OpenCode backup");

    // Verify decoy HOME and decoy XDG_CONFIG_HOME were completely untouched.
    assert_eq!(fs::read_dir(decoy_home.path()).unwrap().count(), 0);
    assert_eq!(fs::read_dir(decoy_xdg.path()).unwrap().count(), 0);

    // Verify all 4 MCP configs & preserved user entries.
    let agy_after: Value =
        serde_json::from_str(&fs::read_to_string(&agy_mcp_path).unwrap()).unwrap();
    assert_eq!(agy_after["theme"], "nord");
    assert_eq!(agy_after["mcpServers"]["other"]["command"], "other-agy-mcp");
    assert_eq!(
        agy_after["mcpServers"]["edda"],
        json!({
            "command": "/usr/local/bin/edda",
            "args": ["mcp"],
            "edda_adapter_id": "com.edda.mcp.antigravity"
        })
    );

    let claude_after: Value =
        serde_json::from_str(&fs::read_to_string(&claude_mcp_path).unwrap()).unwrap();
    assert_eq!(claude_after["numStartups"], 12);
    assert_eq!(claude_after["hooks"], claude_initial["hooks"]);
    assert_eq!(
        claude_after["mcpServers"]["other"]["command"],
        "other-claude-mcp"
    );
    assert_eq!(
        claude_after["mcpServers"]["edda"],
        json!({
            "command": "/usr/local/bin/edda",
            "args": ["mcp"],
            "edda_adapter_id": "com.edda.mcp.claude-code"
        })
    );

    let codex_after = fs::read_to_string(&codex_mcp_path).unwrap();
    assert!(codex_after.contains("# Personal Codex config comment"));
    assert!(codex_after.contains("# [mcp_servers.edda]"));
    assert!(codex_after.contains("[mcp_servers.other]"));
    assert!(codex_after.contains("edda_adapter_id = \"com.edda.mcp.codex\""));
    assert!(codex_after.contains("[mcp_servers.edda]"));
    assert!(codex_after.contains("command = \"/usr/local/bin/edda\""));
    assert!(codex_after.contains("args = [\"mcp\"]"));
    assert!(
        codex_after.contains("env_vars = [\"EDDA_SOCKET\", \"EDDA_PANE_ID\", \"XDG_RUNTIME_DIR\"]")
    );

    let opencode_after: Value =
        serde_json::from_str(&fs::read_to_string(&opencode_mcp_path).unwrap()).unwrap();
    assert_eq!(opencode_after["$schema"], "https://opencode.ai/config.json");
    assert_eq!(
        opencode_after["mcp"]["other"]["url"],
        "https://mcp.example.com/sse"
    );
    assert_eq!(
        opencode_after["mcp"]["servers"]["edda"],
        json!({
            "type": "local",
            "command": ["/usr/local/bin/edda", "mcp"],
            "environment": {
                "EDDA_SOCKET": "{env:EDDA_SOCKET}",
                "EDDA_PANE_ID": "{env:EDDA_PANE_ID}",
                "XDG_RUNTIME_DIR": "{env:XDG_RUNTIME_DIR}",
            }
        })
    );
    assert!(opencode_after["mcp"].get("edda").is_none());
    assert!(
        opencode_after["mcp"]["servers"]["edda"]
            .get("enabled")
            .is_none()
    );
    assert!(
        opencode_after["mcp"]["servers"]["edda"]
            .get("edda_adapter_id")
            .is_none()
    );

    // Verify all 4 SKILL.md files exist, are byte-identical, and embed the resolved Tieline version and marker.
    let skill_paths = [
        target_home
            .path()
            .join(".gemini/config/skills/edda-tieline/SKILL.md"),
        target_home
            .path()
            .join(".claude/skills/edda-tieline/SKILL.md"),
        target_home
            .path()
            .join(".codex/skills/edda-tieline/SKILL.md"),
        target_home
            .path()
            .join(".config/opencode/skills/edda-tieline/SKILL.md"),
    ];
    let first_skill = fs::read_to_string(&skill_paths[0]).expect("read antigravity SKILL.md");
    assert!(first_skill.contains("edda_adapter_id: com.edda.skill.edda-tieline"));
    assert!(first_skill.contains(concat!("tieline_version: ", env!("EDDA_TIELINE_VERSION"))));
    assert!(first_skill.contains("hub"));
    assert!(first_skill.contains("op=\"refresh\""));
    assert!(!first_skill.contains("hub.refresh"));
    assert!(first_skill.contains("whoami"));
    assert!(first_skill.contains("after_turn"));
    assert!(first_skill.contains("propose_send"));
    for path in &skill_paths[1..] {
        assert_eq!(
            fs::read_to_string(path).expect("read harness SKILL.md"),
            first_skill,
            "SKILL.md differed at {}",
            path.display()
        );
    }

    // 3. Re-run setup with same --edda-bin -> strictly idempotent (no new backups, modified=false).
    let setup_idem = run_edda_agents(
        decoy_home.path(),
        Some(decoy_xdg.path()),
        runtime_dir.path(),
        &[
            "setup",
            "all",
            "--home",
            home_str,
            "--edda-bin",
            "/usr/local/bin/edda",
            "--yes",
        ],
    );
    assert!(setup_idem.status.success());
    let idem_stdout = String::from_utf8_lossy(&setup_idem.stdout);
    assert!(
        idem_stdout.contains("modified=false"),
        "expected idempotent modified=false output, got: {idem_stdout}"
    );
    assert_eq!(backup_files_in(&agy_dir), agy_baks_1);
    assert_eq!(backup_files_in(target_home.path()), claude_baks_1);
    assert_eq!(backup_files_in(&codex_dir), codex_baks_1);
    assert_eq!(backup_files_in(&opencode_dir), opencode_baks_1);

    // 4. Update to the active test `edda` binary (default without --edda-bin) and verify `status --json`.
    let setup_default_bin = run_edda_agents(
        decoy_home.path(),
        Some(decoy_xdg.path()),
        runtime_dir.path(),
        &["setup", "all", "--home", home_str, "--yes"],
    );
    assert!(setup_default_bin.status.success());

    let status_out = run_edda_agents(
        decoy_home.path(),
        Some(decoy_xdg.path()),
        runtime_dir.path(),
        &["status", "--home", home_str, "--json"],
    );
    assert!(status_out.status.success());
    let status_json: Value =
        serde_json::from_slice(&status_out.stdout).expect("parse agents status json");
    assert_eq!(status_json["tieline_version"], env!("EDDA_TIELINE_VERSION"));
    let harnesses = status_json["harnesses"]
        .as_array()
        .expect("harnesses array");
    assert_eq!(harnesses.len(), 4);
    for h in harnesses {
        assert_eq!(h["detected"], true, "{h}");
        assert_eq!(h["mcp_status"], "configured", "{h}");
        assert_eq!(h["skill_status"], "configured", "{h}");
    }
    // Decoy XDG still untouched even after status & setup.
    assert_eq!(fs::read_dir(decoy_home.path()).unwrap().count(), 0);
    assert_eq!(fs::read_dir(decoy_xdg.path()).unwrap().count(), 0);

    // 5. Uninstall all removes Edda MCP entries and managed SKILL.md while preserving user configs.
    let uninstall_out = run_edda_agents(
        decoy_home.path(),
        Some(decoy_xdg.path()),
        runtime_dir.path(),
        &["uninstall", "all", "--home", home_str, "--yes"],
    );
    assert!(uninstall_out.status.success());

    for path in &skill_paths {
        assert!(
            !path.exists(),
            "expected managed SKILL.md to be removed: {}",
            path.display()
        );
    }

    let agy_uninst: Value =
        serde_json::from_str(&fs::read_to_string(&agy_mcp_path).unwrap()).unwrap();
    assert_eq!(agy_uninst, agy_initial);

    let claude_uninst: Value =
        serde_json::from_str(&fs::read_to_string(&claude_mcp_path).unwrap()).unwrap();
    assert_eq!(claude_uninst, claude_initial);

    let codex_uninst = fs::read_to_string(&codex_mcp_path).unwrap();
    assert!(!codex_uninst.contains("# BEGIN EDDA MCP"));
    assert!(!codex_uninst.contains("# END EDDA MCP"));
    assert!(codex_uninst.contains("# Personal Codex config comment"));
    assert!(codex_uninst.contains("# [mcp_servers.edda]"));
    assert!(codex_uninst.contains("[mcp_servers.other]"));

    let opencode_uninst: Value =
        serde_json::from_str(&fs::read_to_string(&opencode_mcp_path).unwrap()).unwrap();
    assert_eq!(opencode_uninst["$schema"], opencode_initial["$schema"]);
    assert_eq!(
        opencode_uninst["mcp"]["other"],
        opencode_initial["mcp"]["other"]
    );
    assert!(opencode_uninst["mcp"].get("edda").is_none());
    assert!(opencode_uninst["mcp"]["servers"].get("edda").is_none());

    // 6. User-authored SKILL.md without `edda_adapter_id` must NOT be deleted by uninstall.
    let custom_skill_path = target_home
        .path()
        .join(".claude/skills/edda-tieline/SKILL.md");
    fs::create_dir_all(custom_skill_path.parent().unwrap()).unwrap();
    let custom_skill_body = "---\nname: edda-tieline\n---\nUser custom skill content.\n";
    fs::write(&custom_skill_path, custom_skill_body).unwrap();

    let uninstall_custom = run_edda_agents(
        decoy_home.path(),
        Some(decoy_xdg.path()),
        runtime_dir.path(),
        &[
            "uninstall",
            "claude",
            "--skill",
            "--home",
            home_str,
            "--yes",
        ],
    );
    assert!(uninstall_custom.status.success());
    assert!(custom_skill_path.exists());
    assert_eq!(
        fs::read_to_string(&custom_skill_path).unwrap(),
        custom_skill_body
    );
}
