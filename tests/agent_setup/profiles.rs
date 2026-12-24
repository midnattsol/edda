use super::*;

#[test]
fn codex_home_env_and_flag_isolation_e2e() {
    let root = temp_dir("root");
    let home = root.path().join("home");
    let codex_profile = root.path().join("codex-profile");
    let isolated_home = root.path().join("isolated-home");
    let explicit_codex = root.path().join("explicit-codex");
    let bin_dir = root.path().join("bin");
    let runtime = temp_dir("rt");

    fs::create_dir_all(home.join(".codex")).unwrap();
    fs::create_dir_all(&codex_profile).unwrap();
    fs::create_dir_all(&isolated_home).unwrap();
    fs::create_dir_all(&explicit_codex).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let home_codex_toml = home.join(".codex/config.toml");
    let untouched_seed = "model = \"keep-home-codex-untouched\"\n";
    fs::write(&home_codex_toml, untouched_seed).unwrap();

    // 1. With HOME=<temp_home> and CODEX_HOME=<temp_codex_profile>, `edda agents` operates on CODEX_HOME only.
    let mut setup_env = edda_cmd(&home, None, runtime.path());
    setup_env
        .env("CODEX_HOME", &codex_profile)
        .args(["agents", "setup", "codex", "--yes"]);
    let setup_out = setup_env.output().expect("setup codex via CODEX_HOME");
    assert!(
        setup_out.status.success(),
        "setup via CODEX_HOME failed: {}",
        String::from_utf8_lossy(&setup_out.stderr)
    );
    assert!(codex_profile.join("config.toml").is_file());
    assert!(codex_profile.join("skills/edda-tieline/SKILL.md").is_file());
    assert_eq!(
        fs::read_to_string(&home_codex_toml).unwrap(),
        untouched_seed
    );
    assert!(backup_files_in(&home.join(".codex")).is_empty());
    assert!(!home.join(".codex/skills/edda-tieline/SKILL.md").exists());

    let mut status_env = edda_cmd(&home, None, runtime.path());
    status_env
        .env("CODEX_HOME", &codex_profile)
        .args(["agents", "status", "--json"]);
    let status_out = status_env.output().expect("status via CODEX_HOME");
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    let codex_status = harness_status(&status_json, "codex");
    assert_eq!(codex_status["mcp_status"], "configured");
    assert_eq!(codex_status["skill_status"], "configured");
    assert_eq!(
        codex_status["mcp_path"].as_str(),
        codex_profile.join("config.toml").to_str()
    );

    let mut uninst_env = edda_cmd(&home, None, runtime.path());
    uninst_env
        .env("CODEX_HOME", &codex_profile)
        .args(["agents", "uninstall", "codex", "--yes"]);
    let uninst_out = uninst_env.output().expect("uninstall via CODEX_HOME");
    assert!(uninst_out.status.success());
    assert!(!codex_profile.join("skills/edda-tieline/SKILL.md").exists());
    let profile_toml_after = fs::read_to_string(codex_profile.join("config.toml")).unwrap();
    assert!(!profile_toml_after.contains("[mcp_servers.edda]"));
    assert_eq!(
        fs::read_to_string(&home_codex_toml).unwrap(),
        untouched_seed
    );

    // 2. `edda adapters install/uninstall codex --hooks --mcp --skill --yes` respects CODEX_HOME.
    let stub_codex_adapter = bin_dir.join("edda-adapter-codex");
    fs::write(&stub_codex_adapter, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&stub_codex_adapter, fs::Permissions::from_mode(0o755)).unwrap();

    let adapters_inst = Command::new(env!("CARGO_BIN_EXE_edda"))
        .env("PATH", &bin_dir)
        .env("HOME", &home)
        .env("CODEX_HOME", &codex_profile)
        .env("XDG_RUNTIME_DIR", runtime.path())
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("EDDA_SOCKET")
        .env_remove("EDDA_PANE_ID")
        .args([
            "adapters", "install", "codex", "--hooks", "--mcp", "--skill", "--yes",
        ])
        .output()
        .expect("edda adapters install codex");
    assert!(
        adapters_inst.status.success(),
        "adapters install codex failed: {}",
        String::from_utf8_lossy(&adapters_inst.stderr)
    );
    assert!(codex_profile.join("hooks.json").is_file());
    assert!(codex_profile.join("config.toml").is_file());
    assert!(codex_profile.join("skills/edda-tieline/SKILL.md").is_file());
    assert!(!home.join(".codex/hooks.json").exists());
    assert_eq!(
        fs::read_to_string(&home_codex_toml).unwrap(),
        untouched_seed
    );

    let adapters_uninst = Command::new(env!("CARGO_BIN_EXE_edda"))
        .env("PATH", &bin_dir)
        .env("HOME", &home)
        .env("CODEX_HOME", &codex_profile)
        .env("XDG_RUNTIME_DIR", runtime.path())
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("EDDA_SOCKET")
        .env_remove("EDDA_PANE_ID")
        .args([
            "adapters",
            "uninstall",
            "codex",
            "--hooks",
            "--mcp",
            "--skill",
            "--yes",
        ])
        .output()
        .expect("edda adapters uninstall codex");
    assert!(
        adapters_uninst.status.success(),
        "adapters uninstall codex failed: {}",
        String::from_utf8_lossy(&adapters_uninst.stderr)
    );
    let hooks_after_str = fs::read_to_string(codex_profile.join("hooks.json")).unwrap();
    assert!(
        !hooks_after_str.contains("edda-adapter-codex"),
        "expected edda-adapter-codex hook to be uninstalled: {hooks_after_str}"
    );
    let hooks_after: Value = serde_json::from_str(&hooks_after_str).unwrap();
    assert!(
        hooks_after["hooks"].as_object().is_none_or(|m| m
            .values()
            .all(|arr| arr.as_array().is_some_and(|a| a.is_empty()))),
        "expected no remaining hook entries in {hooks_after}"
    );
    assert!(!codex_profile.join("skills/edda-tieline/SKILL.md").exists());
    assert_eq!(
        fs::read_to_string(&home_codex_toml).unwrap(),
        untouched_seed
    );

    // 3. `--home <isolated_home>` ignores host `$CODEX_HOME` unless `--codex-home` is explicitly passed.
    let profile_before = fs::read_to_string(codex_profile.join("config.toml")).unwrap();
    let mut iso_setup = edda_cmd(&home, None, runtime.path());
    iso_setup.env("CODEX_HOME", &codex_profile).args([
        "agents",
        "setup",
        "codex",
        "--home",
        isolated_home.to_str().unwrap(),
        "--yes",
    ]);
    assert!(iso_setup.output().unwrap().status.success());
    assert!(isolated_home.join(".codex/config.toml").is_file());
    assert_eq!(
        fs::read_to_string(codex_profile.join("config.toml")).unwrap(),
        profile_before,
        "--home must ignore host $CODEX_HOME"
    );

    let mut explicit_setup = edda_cmd(&home, None, runtime.path());
    explicit_setup.env("CODEX_HOME", &codex_profile).args([
        "agents",
        "setup",
        "codex",
        "--home",
        isolated_home.to_str().unwrap(),
        "--codex-home",
        explicit_codex.to_str().unwrap(),
        "--yes",
    ]);
    assert!(explicit_setup.output().unwrap().status.success());
    assert!(explicit_codex.join("config.toml").is_file());
    assert!(
        explicit_codex
            .join("skills/edda-tieline/SKILL.md")
            .is_file()
    );
    assert_eq!(
        fs::read_to_string(codex_profile.join("config.toml")).unwrap(),
        profile_before
    );
}

#[test]
fn custom_edda_bin_status_not_stale_across_all_4_clients_e2e() {
    let custom_bins = [
        ("wrapper", "/opt/custom/my-edda-wrapper"),
        ("edda-name", "/opt/custom/edda"),
    ];
    let clients = ["agy", "claude", "codex", "opencode"];

    for (label, custom_bin) in custom_bins {
        let home = temp_dir(label);
        let runtime = temp_dir(&format!("rt-{label}"));
        let home_str = home.path().to_str().unwrap();

        let setup_custom = run_edda_agents(
            home.path(),
            None,
            runtime.path(),
            &[
                "setup",
                "all",
                "--home",
                home_str,
                "--edda-bin",
                custom_bin,
                "--yes",
            ],
        );
        assert!(
            setup_custom.status.success(),
            "case {label}: setup --edda-bin failed: {}",
            String::from_utf8_lossy(&setup_custom.stderr)
        );

        // Immediately run `status --json` WITHOUT `--edda-bin` -> all 4 clients must be "configured".
        let status_no_flag = read_status_json(home.path(), runtime.path(), &["--home", home_str]);
        for client in clients {
            let entry = harness_status(&status_no_flag, client);
            assert_eq!(
                entry["mcp_status"], "configured",
                "case {label}: expected configured for {client} without --edda-bin: {entry}"
            );
            assert_eq!(entry["skill_status"], "configured", "{entry}");
        }

        // `status --edda-bin /other/bin --json` must report "stale" across all 4 clients.
        let status_other = read_status_json(
            home.path(),
            runtime.path(),
            &["--home", home_str, "--edda-bin", "/other/bin"],
        );
        for client in clients {
            assert_eq!(
                harness_status(&status_other, client)["mcp_status"],
                "stale",
                "case {label}: expected stale for {client} against /other/bin"
            );
        }

        // Default `setup all --yes` without `--edda-bin` resets back to default and reports "configured".
        let setup_default = run_edda_agents(
            home.path(),
            None,
            runtime.path(),
            &["setup", "all", "--home", home_str, "--yes"],
        );
        assert!(setup_default.status.success());
        let status_default = read_status_json(home.path(), runtime.path(), &["--home", home_str]);
        for client in clients {
            assert_eq!(
                harness_status(&status_default, client)["mcp_status"],
                "configured",
                "case {label}: expected configured after default setup for {client}"
            );
        }

        // `uninstall all --yes` cleans up configs, skills, and sidecars cleanly.
        let uninst = run_edda_agents(
            home.path(),
            None,
            runtime.path(),
            &["uninstall", "all", "--home", home_str, "--yes"],
        );
        assert!(uninst.status.success());
        let status_after_uninst =
            read_status_json(home.path(), runtime.path(), &["--home", home_str]);
        for client in clients {
            let entry = harness_status(&status_after_uninst, client);
            assert_eq!(entry["mcp_status"], "missing", "{entry}");
            assert_eq!(entry["skill_status"], "missing", "{entry}");
        }
    }
}

#[test]
fn adapter_listing_uses_selected_hook_profiles() {
    let home = temp_dir("selected home");
    let ambient = temp_dir("ambient home");
    let selected = temp_dir("selected codex");
    let runtime = temp_dir("runtime");
    fs::write(selected.path().join("hooks.json"), "{}").unwrap();
    let result = edda_cmd(ambient.path(), None, runtime.path())
        .env("CODEX_HOME", ambient.path().join("wrong"))
        .args(["adapters", "list", "--json", "--home"])
        .arg(home.path())
        .arg("--codex-home")
        .arg(selected.path())
        .output()
        .unwrap();
    assert!(result.status.success());
    let json: Value = serde_json::from_slice(&result.stdout).unwrap();
    let entries = json["adapters"].as_array().unwrap();
    let find = |name: &str| entries.iter().find(|e| e["agent"] == name).unwrap();
    assert_eq!(
        find("codex")["config_path"],
        json!(selected.path().join("hooks.json"))
    );
    assert_eq!(find("codex")["config_exists"], true);
    assert_eq!(
        find("claude")["config_path"],
        json!(home.path().join(".claude/settings.json"))
    );
}
