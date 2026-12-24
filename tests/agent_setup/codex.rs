use super::*;

#[test]
fn codex_config_toml_preservation_env_vars_and_conflicts() {
    let home = temp_dir("codex-home");
    let runtime = temp_dir("codex-rt");
    let home_str = home.path().to_str().unwrap();
    let codex_dir = home.path().join(".codex");
    let config_path = codex_dir.join("config.toml");

    // 1. Fresh install generates env_vars forwarding EDDA_SOCKET, EDDA_PANE_ID, XDG_RUNTIME_DIR.
    let install_first = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &[
            "setup",
            "codex",
            "--mcp",
            "--home",
            home_str,
            "--edda-bin",
            "/opt/edda-first/bin/edda",
            "--yes",
        ],
    );
    assert!(
        install_first.status.success(),
        "codex install failed: {}",
        String::from_utf8_lossy(&install_first.stderr)
    );
    let after_first = fs::read_to_string(&config_path).unwrap();
    let parsed_first: toml::Table = toml::from_str(&after_first).expect("valid TOML after install");
    let edda_first = parsed_first["mcp_servers"]["edda"].as_table().unwrap();
    assert_eq!(
        edda_first["command"].as_str(),
        Some("/opt/edda-first/bin/edda")
    );
    assert_eq!(
        edda_first["env_vars"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<Vec<_>>(),
        vec!["EDDA_SOCKET", "EDDA_PANE_ID", "XDG_RUNTIME_DIR"]
    );

    // Simulate profile edits followed by a third-party server added by Codex.
    let with_inside_other = format!(
        r#"[profile]
name = "dev"
# preamble comment belonging to [profile]
tier = "fast"

{after_first}

[mcp_servers.other]
# Third-party comment
command = "other-codex-mcp"
args = ["--stdio"]

[mcp_servers.other.env]
API_KEY = "secret-value"
"#
    );
    fs::write(&config_path, with_inside_other).unwrap();

    let update_second = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &[
            "setup",
            "codex",
            "--mcp",
            "--home",
            home_str,
            "--edda-bin",
            "/opt/edda-second/bin/edda",
            "--yes",
        ],
    );
    assert!(
        update_second.status.success(),
        "codex update failed: {}",
        String::from_utf8_lossy(&update_second.stderr)
    );
    let after_second = fs::read_to_string(&config_path).unwrap();
    let parsed_second: toml::Table =
        toml::from_str(&after_second).expect("valid TOML after update");
    assert_eq!(parsed_second["profile"]["name"].as_str(), Some("dev"));
    assert_eq!(parsed_second["profile"]["tier"].as_str(), Some("fast"));
    assert_eq!(
        parsed_second["mcp_servers"]["edda"]["command"].as_str(),
        Some("/opt/edda-second/bin/edda")
    );
    assert_eq!(
        parsed_second["mcp_servers"]["other"]["command"].as_str(),
        Some("other-codex-mcp")
    );
    assert_eq!(
        parsed_second["mcp_servers"]["other"]["env"]["API_KEY"].as_str(),
        Some("secret-value")
    );
    assert!(after_second.contains("# preamble comment belonging to [profile]"));
    assert!(after_second.contains("# Third-party comment"));

    // 3. Add user options (`enabled = false`, `disabled_tools`), `[mcp_servers.edda.env]`,
    // and another server `[mcp_servers.late_add]`, verify second update preserves all of them
    // and uninstall removes both `[mcp_servers.edda]` and `[mcp_servers.edda.env]` with no orphan.
    let before_second_update = format!(
        "{}\n\n[mcp_servers.edda.env]\nEDDA_CUSTOM = \"keep\"\n\n[mcp_servers.late_add]\n# late addition comment\ncommand = \"late-mcp\"\n\n[mcp_servers.late_add.env]\nTOKEN = \"abc\"\n",
        after_second.replacen(
            "args = [\"mcp\"]",
            "args = [\"mcp\"]\nenabled = false\ndisabled_tools = [\"tieline_write\"]",
            1
        )
    );
    fs::write(&config_path, before_second_update).unwrap();

    let update_third = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &[
            "setup",
            "codex",
            "--mcp",
            "--home",
            home_str,
            "--edda-bin",
            "/opt/edda-third/bin/edda",
            "--yes",
        ],
    );
    assert!(
        update_third.status.success(),
        "second codex update failed: {}",
        String::from_utf8_lossy(&update_third.stderr)
    );
    let after_third = fs::read_to_string(&config_path).unwrap();
    let parsed_third: toml::Table =
        toml::from_str(&after_third).expect("valid TOML after third update");
    assert_eq!(
        parsed_third["mcp_servers"]["edda"]["command"].as_str(),
        Some("/opt/edda-third/bin/edda")
    );
    assert_eq!(
        parsed_third["mcp_servers"]["edda"]["enabled"].as_bool(),
        Some(false)
    );
    assert_eq!(
        parsed_third["mcp_servers"]["edda"]["disabled_tools"]
            .as_array()
            .unwrap()[0]
            .as_str(),
        Some("tieline_write")
    );
    assert_eq!(
        parsed_third["mcp_servers"]["edda"]["env"]["EDDA_CUSTOM"].as_str(),
        Some("keep")
    );
    assert!(
        parsed_third["mcp_servers"]["other"]
            .as_table()
            .unwrap()
            .get("enabled")
            .is_none()
    );
    assert!(
        parsed_third["mcp_servers"]["late_add"]
            .as_table()
            .unwrap()
            .get("enabled")
            .is_none()
    );

    // Repeating setup with third must succeed idempotently.
    let repeat_third = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &[
            "setup",
            "codex",
            "--mcp",
            "--home",
            home_str,
            "--edda-bin",
            "/opt/edda-third/bin/edda",
            "--yes",
        ],
    );
    assert!(
        repeat_third.status.success(),
        "repeat codex setup failed: {}",
        String::from_utf8_lossy(&repeat_third.stderr)
    );

    let uninstall = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &["uninstall", "codex", "--mcp", "--home", home_str, "--yes"],
    );
    assert!(
        uninstall.status.success(),
        "codex uninstall failed: {}",
        String::from_utf8_lossy(&uninstall.stderr)
    );
    let after_uninst = fs::read_to_string(&config_path).unwrap();
    assert!(!after_uninst.contains("# BEGIN EDDA MCP"));
    assert!(!after_uninst.contains("# END EDDA MCP"));
    assert!(!after_uninst.contains("[mcp_servers.edda.env]"));
    let parsed_uninst: toml::Table =
        toml::from_str(&after_uninst).expect("valid TOML after uninstall");
    assert_eq!(parsed_uninst["profile"]["tier"].as_str(), Some("fast"));
    assert!(parsed_uninst["mcp_servers"].get("edda").is_none());
    assert_eq!(
        parsed_uninst["mcp_servers"]["other"]["env"]["API_KEY"].as_str(),
        Some("secret-value")
    );
    assert_eq!(
        parsed_uninst["mcp_servers"]["late_add"]["env"]["TOKEN"].as_str(),
        Some("abc")
    );
    assert!(after_uninst.contains("# preamble comment belonging to [profile]"));
    assert!(after_uninst.contains("# late addition comment"));
    assert!(after_uninst.contains("# Third-party comment"));

    // 4. Quoted [mcp_servers."edda"] is a user-owned table.
    let quoted_conflict = "\
[mcp_servers.\"edda\"]
command = \"user-custom-edda\"
args = [\"--custom\"]
";
    fs::write(&config_path, quoted_conflict).unwrap();
    let quoted_res = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &["setup", "codex", "--mcp", "--home", home_str, "--yes"],
    );
    assert!(!quoted_res.status.success());
    assert_eq!(fs::read_to_string(&config_path).unwrap(), quoted_conflict);

    // 5. Inline `mcp_servers = { ... }` conflict returns a clean error without corrupting config.toml.
    let inline_conflict = "mcp_servers = { other = { command = \"x\" } }\n";
    fs::write(&config_path, inline_conflict).unwrap();
    let inline_res = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &["setup", "codex", "--mcp", "--home", home_str, "--yes"],
    );
    assert!(!inline_res.status.success());
    assert_eq!(fs::read_to_string(&config_path).unwrap(), inline_conflict);
}

#[test]
fn codex_multiline_strings_containing_fence_markers_do_not_corrupt_toml() {
    let home = temp_dir("multiline-fence");
    let runtime = temp_dir("multiline-rt");
    let home_str = home.path().to_str().unwrap();
    let codex_dir = home.path().join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();
    let config_path = codex_dir.join("config.toml");

    let initial = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &[
            "setup",
            "codex",
            "--mcp",
            "--edda-bin",
            "/opt/edda-first/bin/edda",
            "--yes",
        ],
    );
    assert!(initial.status.success());
    // Marker-like text in a multiline prompt belongs to the other server.
    let with_end_in_multiline = "\
# edda_adapter_id = \"com.edda.mcp.codex\"
[mcp_servers.edda]
command = \"/opt/edda-first/bin/edda\"
args = [\"mcp\"]

[mcp_servers.other]
prompt = \"\"\"
# END EDDA MCP
\"\"\"
key = \"val\"
# END EDDA MCP
";
    fs::write(&config_path, with_end_in_multiline).unwrap();

    let upd = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &[
            "setup",
            "codex",
            "--mcp",
            "--home",
            home_str,
            "--edda-bin",
            "/opt/edda-second/bin/edda",
            "--yes",
        ],
    );
    assert!(
        upd.status.success(),
        "codex update failed: {}",
        String::from_utf8_lossy(&upd.stderr)
    );
    let after_upd = fs::read_to_string(&config_path).unwrap();
    let parsed_upd: toml::Table = toml::from_str(&after_upd).expect("valid TOML after update");
    assert_eq!(
        parsed_upd["mcp_servers"]["edda"]["command"].as_str(),
        Some("/opt/edda-second/bin/edda")
    );
    assert_eq!(
        parsed_upd["mcp_servers"]["other"]["key"].as_str(),
        Some("val")
    );
    assert!(
        parsed_upd["mcp_servers"]["other"]["prompt"]
            .as_str()
            .is_some_and(|s| s.contains("# END EDDA MCP")),
        "multiline string inside [mcp_servers.other] was corrupted: {after_upd}"
    );

    // Same with literal multiline string ''' on uninstall.
    let with_end_in_literal = "\
# edda_adapter_id = \"com.edda.mcp.codex\"
[mcp_servers.edda]
command = \"/opt/edda-second/bin/edda\"
args = [\"mcp\"]
env_vars = [\"EDDA_SOCKET\", \"EDDA_PANE_ID\", \"XDG_RUNTIME_DIR\"]

[mcp_servers.other]
prompt = '''
# END EDDA MCP
'''
after_key = 123
# END EDDA MCP
";
    fs::write(&config_path, with_end_in_literal).unwrap();
    let uninst = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &["uninstall", "codex", "--mcp", "--home", home_str, "--yes"],
    );
    assert!(uninst.status.success());
    let after_uninst = fs::read_to_string(&config_path).unwrap();
    let parsed_uninst: toml::Table =
        toml::from_str(&after_uninst).expect("valid TOML after uninstall");
    assert!(parsed_uninst["mcp_servers"].get("edda").is_none());
    assert!(
        parsed_uninst["mcp_servers"]["other"]["prompt"]
            .as_str()
            .is_some_and(|s| s.contains("# END EDDA MCP")),
        "literal multiline string inside [mcp_servers.other] was corrupted on uninstall: {after_uninst}"
    );

    // 2. Multiline string containing `# BEGIN EDDA MCP` is ordinary data.
    let with_begin_in_multiline = "\
[mcp_servers.other]
note = \"\"\"
# BEGIN EDDA MCP (edda_adapter_id = \"com.edda.mcp.codex\")
\"\"\"
";
    fs::write(&config_path, with_begin_in_multiline).unwrap();
    let inst = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &[
            "setup",
            "codex",
            "--mcp",
            "--home",
            home_str,
            "--edda-bin",
            "/opt/edda-second/bin/edda",
            "--yes",
        ],
    );
    assert!(
        inst.status.success(),
        "install failed when `# BEGIN EDDA MCP` appeared in multiline string: {}",
        String::from_utf8_lossy(&inst.stderr)
    );
    let after_inst = fs::read_to_string(&config_path).unwrap();
    let parsed_inst: toml::Table = toml::from_str(&after_inst).expect("valid TOML after install");
    assert_eq!(
        parsed_inst["mcp_servers"]["edda"]["command"].as_str(),
        Some("/opt/edda-second/bin/edda")
    );
    assert!(
        parsed_inst["mcp_servers"]["other"]["note"]
            .as_str()
            .is_some_and(|s| s.contains("# BEGIN EDDA MCP"))
    );
}
