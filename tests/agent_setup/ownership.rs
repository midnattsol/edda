use super::*;

#[test]
fn unequivocal_identification_codex_and_opencode_e2e() {
    let home = temp_dir("home");
    let runtime = temp_dir("rt");
    let home_str = home.path().to_str().unwrap();

    let codex_path = home.path().join(".codex/config.toml");
    fs::create_dir_all(codex_path.parent().unwrap()).unwrap();
    let codex_seeded = "\
[mcp_servers.edda]
command = \"edda-custom-mcp\"
args = [\"mcp\"]
env_vars = [\"EDDA_SOCKET\", \"EDDA_PANE_ID\", \"XDG_RUNTIME_DIR\"]
";
    fs::write(&codex_path, codex_seeded).unwrap();

    let opencode_path = home.path().join(".config/opencode/opencode.json");
    fs::create_dir_all(opencode_path.parent().unwrap()).unwrap();
    let opencode_seeded = serde_json::to_string_pretty(&json!({
        "mcp": {
            "servers": {
                "edda": {
                    "type": "local",
                    "command": ["edda-custom-mcp", "mcp"],
                    "environment": {
                        "EDDA_SOCKET": "{env:EDDA_SOCKET}",
                        "EDDA_PANE_ID": "{env:EDDA_PANE_ID}",
                        "XDG_RUNTIME_DIR": "{env:XDG_RUNTIME_DIR}"
                    }
                }
            }
        }
    }))
    .unwrap();
    fs::write(&opencode_path, &opencode_seeded).unwrap();

    let status = read_status_json(home.path(), runtime.path(), &["--home", home_str]);
    for harness in ["codex", "opencode"] {
        assert_eq!(
            harness_status(&status, harness)["mcp_status"],
            "missing",
            "third-party edda-custom-mcp in {harness} must report missing"
        );
    }

    for (harness, config_path, seeded) in [
        ("codex", &codex_path, codex_seeded),
        ("opencode", &opencode_path, opencode_seeded.as_str()),
    ] {
        let setup_res = run_edda_agents(
            home.path(),
            None,
            runtime.path(),
            &["setup", harness, "--mcp", "--home", home_str, "--yes"],
        );
        assert!(
            !setup_res.status.success(),
            "setup {harness} must refuse overwriting third-party edda-custom-mcp"
        );
        assert_eq!(fs::read_to_string(config_path).unwrap(), seeded);
        assert!(backup_files_in(config_path.parent().unwrap()).is_empty());

        let uninst_res = run_edda_agents(
            home.path(),
            None,
            runtime.path(),
            &["uninstall", harness, "--mcp", "--home", home_str, "--yes"],
        );
        assert!(
            uninst_res.status.success(),
            "uninstall {harness} failed: {}",
            String::from_utf8_lossy(&uninst_res.stderr)
        );
        assert_eq!(fs::read_to_string(config_path).unwrap(), seeded);
    }
}

#[test]
fn partial_installation_custom_skill_preserved_e2e() {
    let home = temp_dir("home");
    let runtime = temp_dir("rt");
    let home_str = home.path().to_str().unwrap();

    // Pre-install Claude MCP only, then add a user-authored custom SKILL.md.
    let pre_mcp = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &["setup", "claude", "--mcp", "--home", home_str, "--yes"],
    );
    assert!(
        pre_mcp.status.success(),
        "pre-install MCP failed: {}",
        String::from_utf8_lossy(&pre_mcp.stderr)
    );

    let custom_skill_path = home.path().join(".claude/skills/edda-tieline/SKILL.md");
    fs::create_dir_all(custom_skill_path.parent().unwrap()).unwrap();
    let custom_skill = "---\nname: edda-tieline\n---\nUser custom skill body.\n";
    fs::write(&custom_skill_path, custom_skill).unwrap();

    // Combined setup (`setup claude --yes` and `setup all --yes`) must succeed and keep custom skill intact.
    for args in [
        vec!["setup", "claude", "--home", home_str, "--yes"],
        vec!["setup", "all", "--home", home_str, "--yes"],
    ] {
        let out = run_edda_agents(home.path(), None, runtime.path(), &args);
        assert!(
            out.status.success(),
            "combined setup {args:?} failed with custom skill: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            fs::read_to_string(&custom_skill_path).unwrap(),
            custom_skill
        );
    }

    let status = read_status_json(home.path(), runtime.path(), &["--home", home_str]);
    assert_eq!(
        harness_status(&status, "claude")["mcp_status"],
        "configured"
    );
    assert_eq!(harness_status(&status, "claude")["skill_status"], "custom");
    assert_eq!(
        harness_status(&status, "codex")["skill_status"],
        "configured"
    );

    // Explicit skill-only setup on a custom non-Edda skill still errors cleanly.
    let skill_only = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &["setup", "claude", "--skill", "--home", home_str, "--yes"],
    );
    assert!(!skill_only.status.success());
    assert_eq!(
        fs::read_to_string(&custom_skill_path).unwrap(),
        custom_skill
    );

    // Updating a stale Edda-managed skill when MCP is already installed succeeds cleanly.
    let codex_skill_path = home.path().join(".codex/skills/edda-tieline/SKILL.md");
    fs::write(
        &codex_skill_path,
        "<!-- edda_adapter_id: com.edda.skill.edda-tieline; tieline_version: old; edda_version: old -->\nold skill\n",
    )
    .unwrap();
    let update_stale_skill = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &["setup", "codex", "--skill", "--home", home_str, "--yes"],
    );
    assert!(
        update_stale_skill.status.success(),
        "updating stale Edda skill failed: {}",
        String::from_utf8_lossy(&update_stale_skill.stderr)
    );
    let updated_skill = fs::read_to_string(&codex_skill_path).unwrap();
    assert!(updated_skill.contains("op=\"refresh\""));
    assert!(!updated_skill.contains("hub.refresh"));
}
