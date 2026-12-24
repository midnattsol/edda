use super::*;

#[test]
fn claude_home_permissions_path_override_containment_and_symlinks() {
    let root = temp_dir("root");
    let home = root.path().join("home");
    let xdg = root.path().join("xdg");
    let outside = root.path().join("outside");
    let decoy_home = root.path().join("decoy-home");
    let runtime = temp_dir("rt");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&xdg).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&decoy_home).unwrap();

    // 1. Set temp $HOME to 0o755; Claude install & uninstall must preserve 0o755.
    fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
    let home_str = home.to_str().unwrap();
    let xdg_str = xdg.to_str().unwrap();

    let claude_setup = run_edda_agents(
        &decoy_home,
        None,
        runtime.path(),
        &[
            "setup", "claude", "--mcp", "--skill", "--home", home_str, "--yes",
        ],
    );
    assert!(
        claude_setup.status.success(),
        "claude setup failed: {}",
        String::from_utf8_lossy(&claude_setup.stderr)
    );
    assert_eq!(
        fs::metadata(&home).unwrap().permissions().mode() & 0o777,
        0o755,
        "$HOME mode changed during Claude install"
    );

    let claude_uninst = run_edda_agents(
        &decoy_home,
        None,
        runtime.path(),
        &[
            "uninstall",
            "claude",
            "--mcp",
            "--skill",
            "--home",
            home_str,
            "--yes",
        ],
    );
    assert!(claude_uninst.status.success());
    assert_eq!(
        fs::metadata(&home).unwrap().permissions().mode() & 0o777,
        0o755,
        "$HOME mode changed during Claude uninstall"
    );

    // 2. `--path` honored by `edda adapters install/uninstall claude --mcp` and `--skill`,
    // and multi-mode + `--path` fails with exit code 2.
    let path_home = root.path().join("path-home");
    fs::create_dir_all(&path_home).unwrap();
    let path_home_str = path_home.to_str().unwrap();
    let custom_mcp_file = path_home.join("custom-claude.json");
    let custom_mcp_str = custom_mcp_file.to_str().unwrap();
    fs::write(&custom_mcp_file, r#"{"otherKey": 1}"#).unwrap();

    let multi_mode = run_edda_adapters(
        &decoy_home,
        None,
        runtime.path(),
        &[
            "install",
            "claude",
            "--mcp",
            "--skill",
            "--path",
            custom_mcp_str,
            "--home",
            path_home_str,
            "--yes",
        ],
    );
    assert_eq!(multi_mode.status.code(), Some(2));

    let path_mcp_install = run_edda_adapters(
        &decoy_home,
        None,
        runtime.path(),
        &[
            "install",
            "claude",
            "--mcp",
            "--path",
            custom_mcp_str,
            "--home",
            path_home_str,
            "--edda-bin",
            "/opt/custom/edda",
            "--yes",
        ],
    );
    assert!(
        path_mcp_install.status.success(),
        "adapters install --mcp --path failed: {}",
        String::from_utf8_lossy(&path_mcp_install.stderr)
    );
    assert!(!path_home.join(".claude.json").exists());
    let custom_mcp_json: Value =
        serde_json::from_str(&fs::read_to_string(&custom_mcp_file).unwrap()).unwrap();
    assert_eq!(custom_mcp_json["otherKey"], 1);
    assert_eq!(
        custom_mcp_json["mcpServers"]["edda"]["command"],
        "/opt/custom/edda"
    );

    let path_mcp_uninst = run_edda_adapters(
        &decoy_home,
        None,
        runtime.path(),
        &[
            "uninstall",
            "claude",
            "--mcp",
            "--path",
            custom_mcp_str,
            "--home",
            path_home_str,
            "--yes",
        ],
    );
    assert!(path_mcp_uninst.status.success());
    let custom_mcp_after: Value =
        serde_json::from_str(&fs::read_to_string(&custom_mcp_file).unwrap()).unwrap();
    assert_eq!(custom_mcp_after["otherKey"], 1);
    assert!(custom_mcp_after["mcpServers"].get("edda").is_none());

    let custom_skill_file = path_home.join("custom-skills/edda-tieline/SKILL.md");
    let custom_skill_str = custom_skill_file.to_str().unwrap();
    let path_skill_install = run_edda_adapters(
        &decoy_home,
        None,
        runtime.path(),
        &[
            "install",
            "claude",
            "--skill",
            "--path",
            custom_skill_str,
            "--home",
            path_home_str,
            "--yes",
        ],
    );
    assert!(path_skill_install.status.success());
    assert!(custom_skill_file.is_file());
    let path_skill_uninst = run_edda_adapters(
        &decoy_home,
        None,
        runtime.path(),
        &[
            "uninstall",
            "claude",
            "--skill",
            "--path",
            custom_skill_str,
            "--home",
            path_home_str,
            "--yes",
        ],
    );
    assert!(path_skill_uninst.status.success());
    assert!(!custom_skill_file.exists());

    // 3. `--hooks --home` and `--path` with `--xdg-config-home` validate containment.
    let outside_hooks = outside.join("hooks.json");
    fs::write(&outside_hooks, "{}").unwrap();
    let hooks_escape = run_edda_adapters(
        &decoy_home,
        None,
        runtime.path(),
        &[
            "install",
            "claude",
            "--hooks",
            "--path",
            outside_hooks.to_str().unwrap(),
            "--home",
            home_str,
            "--yes",
        ],
    );
    assert!(!hooks_escape.status.success());
    assert_eq!(fs::read_to_string(&outside_hooks).unwrap(), "{}");

    let dotdot_escape = home.join("../outside/dotdot.json");
    let dotdot_res = run_edda_adapters(
        &decoy_home,
        None,
        runtime.path(),
        &[
            "install",
            "claude",
            "--mcp",
            "--path",
            dotdot_escape.to_str().unwrap(),
            "--home",
            home_str,
            "--yes",
        ],
    );
    assert!(!dotdot_res.status.success());
    assert!(!outside.join("dotdot.json").exists());

    let xdg_valid = xdg.join("opencode/custom-opencode.json");
    let xdg_ok = run_edda_adapters(
        &decoy_home,
        None,
        runtime.path(),
        &[
            "install",
            "opencode",
            "--mcp",
            "--path",
            xdg_valid.to_str().unwrap(),
            "--home",
            home_str,
            "--xdg-config-home",
            xdg_str,
            "--yes",
        ],
    );
    assert!(
        xdg_ok.status.success(),
        "opencode --path inside --xdg-config-home failed: {}",
        String::from_utf8_lossy(&xdg_ok.stderr)
    );
    assert!(xdg_valid.is_file());

    let xdg_escape = outside.join("opencode-escape.json");
    let xdg_bad = run_edda_adapters(
        &decoy_home,
        None,
        runtime.path(),
        &[
            "install",
            "opencode",
            "--mcp",
            "--path",
            xdg_escape.to_str().unwrap(),
            "--home",
            home_str,
            "--xdg-config-home",
            xdg_str,
            "--yes",
        ],
    );
    assert!(!xdg_bad.status.success());
    assert!(!xdg_escape.exists());

    // 4. Symlinked intermediate dirs fail pre-flight without partial writes & leave outside targets untouched.
    // 4a. Symlinked `.claude/skills` prevents `.claude.json` from being written in `setup claude`.
    let sym_home = root.path().join("sym-home");
    fs::create_dir_all(sym_home.join(".claude")).unwrap();
    let outside_skill_sentinel = outside.join("edda-tieline/SKILL.md");
    fs::create_dir_all(outside_skill_sentinel.parent().unwrap()).unwrap();
    fs::write(&outside_skill_sentinel, "do not touch\n").unwrap();
    symlink(&outside, sym_home.join(".claude/skills")).unwrap();

    let sym_claude_res = run_edda_agents(
        &decoy_home,
        None,
        runtime.path(),
        &[
            "setup",
            "claude",
            "--home",
            sym_home.to_str().unwrap(),
            "--yes",
        ],
    );
    assert!(!sym_claude_res.status.success());
    assert!(
        !sym_home.join(".claude.json").exists(),
        "partial write to .claude.json occurred despite symlinked .claude/skills"
    );
    assert_eq!(
        fs::read_to_string(&outside_skill_sentinel).unwrap(),
        "do not touch\n"
    );

    // 4b. Symlinked `.claude`, `.codex`, `.gemini`, `.config/opencode` fail pre-flight & status ignores symlinks.
    let sym_all_home = root.path().join("sym-all-home");
    fs::create_dir_all(sym_all_home.join(".config")).unwrap();
    let outside_claude_json = outside.join("real-claude.json");
    fs::write(
        &outside_claude_json,
        r#"{"mcpServers":{"edda":{"command":"edda","args":["mcp"],"edda_adapter_id":"com.edda.mcp.claude-code"}}}"#,
    )
    .unwrap();
    let outside_codex_toml = outside.join("config.toml");
    fs::write(&outside_codex_toml, "model = \"keep\"\n").unwrap();
    let outside_agy_mcp = outside.join("mcp_config.json");
    fs::write(&outside_agy_mcp, "{}").unwrap();
    let outside_opencode_json = outside.join("opencode.json");
    fs::write(&outside_opencode_json, "{}").unwrap();

    symlink(&outside, sym_all_home.join(".claude")).unwrap();
    symlink(&outside_claude_json, sym_all_home.join(".claude.json")).unwrap();
    symlink(&outside, sym_all_home.join(".codex")).unwrap();
    symlink(&outside, sym_all_home.join(".gemini")).unwrap();
    symlink(&outside, sym_all_home.join(".config/opencode")).unwrap();

    for harness in ["claude", "codex", "agy", "opencode"] {
        let res = run_edda_agents(
            &decoy_home,
            None,
            runtime.path(),
            &[
                "setup",
                harness,
                "--home",
                sym_all_home.to_str().unwrap(),
                "--yes",
            ],
        );
        assert!(
            !res.status.success(),
            "expected symlink failure for {harness}"
        );
    }
    assert_eq!(
        fs::read_to_string(&outside_codex_toml).unwrap(),
        "model = \"keep\"\n"
    );
    assert_eq!(fs::read_to_string(&outside_agy_mcp).unwrap(), "{}");
    assert_eq!(fs::read_to_string(&outside_opencode_json).unwrap(), "{}");

    // 5. `edda agents status` does not read through symlinks.
    let status_out = run_edda_agents(
        &decoy_home,
        None,
        runtime.path(),
        &["status", "--home", sym_all_home.to_str().unwrap(), "--json"],
    );
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    for h in status_json["harnesses"].as_array().unwrap() {
        assert_eq!(h["detected"], false, "symlink leaked detection: {h}");
        assert_eq!(h["mcp_status"], "missing", "symlink leaked mcp_status: {h}");
        assert_eq!(
            h["skill_status"], "missing",
            "symlink leaked skill_status: {h}"
        );
    }
}

#[test]
fn adapters_cli_hooks_plus_mcp_fails_preflight_without_partial_write() {
    let root = temp_dir("adapters-preflight");
    let home = root.path().join("home");
    let outside = root.path().join("outside");
    let bin_dir = root.path().join("bin");
    let decoy_home = root.path().join("decoy");
    let runtime = root.path().join("rt");
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&decoy_home).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&runtime).unwrap();

    let outside_claude_json = outside.join("outside-claude.json");
    fs::write(&outside_claude_json, "{}").unwrap();
    symlink(&outside_claude_json, home.join(".claude.json")).unwrap();

    let stub_adapter = bin_dir.join("edda-adapter-claude-code");
    fs::write(&stub_adapter, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&stub_adapter, fs::Permissions::from_mode(0o755)).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_edda"))
        .env("PATH", &bin_dir)
        .env("HOME", &decoy_home)
        .env("XDG_RUNTIME_DIR", &runtime)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("EDDA_SOCKET")
        .env_remove("EDDA_PANE_ID")
        .args([
            "adapters",
            "install",
            "claude",
            "--hooks",
            "--mcp",
            "--home",
            home.to_str().unwrap(),
            "--yes",
        ])
        .output()
        .expect("run edda adapters install --hooks --mcp");

    assert!(
        !out.status.success(),
        "expected preflight failure due to symlinked .claude.json"
    );
    assert!(
        !home.join(".claude/settings.json").exists(),
        "partial write to .claude/settings.json occurred before --mcp preflight check failed"
    );
    assert_eq!(fs::read_to_string(&outside_claude_json).unwrap(), "{}");
}
