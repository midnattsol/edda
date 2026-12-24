use super::*;

#[test]
fn custom_skill_opencode_and_antigravity_session_start() {
    let home = temp_dir("home");
    let runtime = temp_dir("rt");
    let home_str = home.path().to_str().unwrap();

    // 1. Custom non-Edda SKILL.md is neither overwritten by setup --yes nor deleted by uninstall --yes.
    let custom_skill = home.path().join(".claude/skills/edda-tieline/SKILL.md");
    fs::create_dir_all(custom_skill.parent().unwrap()).unwrap();
    let custom_body = "---\nname: edda-tieline\n---\nUser custom skill body.\n";
    fs::write(&custom_skill, custom_body).unwrap();

    let overwrite_attempt = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &["setup", "claude", "--skill", "--home", home_str, "--yes"],
    );
    assert!(!overwrite_attempt.status.success());
    assert_eq!(fs::read_to_string(&custom_skill).unwrap(), custom_body);

    let uninstall_attempt = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &[
            "uninstall",
            "claude",
            "--skill",
            "--home",
            home_str,
            "--yes",
        ],
    );
    assert!(uninstall_attempt.status.success());
    assert_eq!(fs::read_to_string(&custom_skill).unwrap(), custom_body);

    // 2. OpenCode preserves `edda-custom-mcp`, `edda-proxy`, `disabled`, and custom env vars;
    // supports custom `--edda-bin` names on uninstall; and refuses foreign `mcp.servers.edda`.
    let opencode_json = home.path().join(".config/opencode/opencode.json");
    fs::create_dir_all(opencode_json.parent().unwrap()).unwrap();
    fs::write(
        &opencode_json,
        serde_json::to_string_pretty(&json!({
            "mcp": {
                "edda-custom-mcp": {
                    "type": "local",
                    "command": ["edda-custom-mcp", "mcp"]
                },
                "servers": {
                    "edda-proxy": {
                        "type": "local",
                        "command": ["edda-proxy", "mcp"]
                    },
                    "accented": {
                        "type": "local",
                        "command": ["/tmp/café/éabc", "mcp"]
                    }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let oc_setup = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &[
            "setup",
            "opencode",
            "--mcp",
            "--home",
            home_str,
            "--edda-bin",
            "/opt/my-custom-launcher",
            "--yes",
        ],
    );
    assert!(
        oc_setup.status.success(),
        "opencode setup failed: {}",
        String::from_utf8_lossy(&oc_setup.stderr)
    );
    let mut oc_after: Value =
        serde_json::from_str(&fs::read_to_string(&opencode_json).unwrap()).unwrap();
    assert_eq!(
        oc_after["mcp"]["edda-custom-mcp"]["command"],
        json!(["edda-custom-mcp", "mcp"])
    );
    assert_eq!(
        oc_after["mcp"]["servers"]["edda-proxy"]["command"],
        json!(["edda-proxy", "mcp"])
    );
    assert_eq!(
        oc_after["mcp"]["servers"]["edda"],
        json!({
            "type": "local",
            "command": ["/opt/my-custom-launcher", "mcp"],
            "environment": {
                "EDDA_SOCKET": "{env:EDDA_SOCKET}",
                "EDDA_PANE_ID": "{env:EDDA_PANE_ID}",
                "XDG_RUNTIME_DIR": "{env:XDG_RUNTIME_DIR}",
            }
        })
    );

    // Status does not panic on accented executable names in opencode.json.
    let oc_status = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &["status", "--home", home_str, "--json"],
    );
    assert!(
        oc_status.status.success(),
        "agents status panicked/failed with accented executable names: {}",
        String::from_utf8_lossy(&oc_status.stderr)
    );

    // Adding `disabled: true` and custom env vars is preserved across updates,
    // and uninstall removes Edda even when installed with a custom `--edda-bin` name.
    oc_after["mcp"]["servers"]["edda"]["disabled"] = json!(true);
    oc_after["mcp"]["servers"]["edda"]["environment"]["USER_VAR"] = json!("preserve");
    fs::write(
        &opencode_json,
        serde_json::to_string_pretty(&oc_after).unwrap(),
    )
    .unwrap();
    let oc_update = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &[
            "setup",
            "opencode",
            "--mcp",
            "--home",
            home_str,
            "--edda-bin",
            "/opt/another-custom-bin",
            "--yes",
        ],
    );
    assert!(oc_update.status.success());
    let oc_updated: Value =
        serde_json::from_str(&fs::read_to_string(&opencode_json).unwrap()).unwrap();
    assert_eq!(
        oc_updated["mcp"]["servers"]["edda"]["command"],
        json!(["/opt/another-custom-bin", "mcp"])
    );
    assert_eq!(oc_updated["mcp"]["servers"]["edda"]["disabled"], true);
    assert_eq!(
        oc_updated["mcp"]["servers"]["edda"]["environment"]["USER_VAR"],
        "preserve"
    );

    let oc_uninst_custom = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &[
            "uninstall",
            "opencode",
            "--mcp",
            "--home",
            home_str,
            "--yes",
        ],
    );
    assert!(oc_uninst_custom.status.success());
    let oc_after_uninst: Value =
        serde_json::from_str(&fs::read_to_string(&opencode_json).unwrap()).unwrap();
    assert!(
        oc_after_uninst["mcp"]["servers"].get("edda").is_none(),
        "uninstall failed to remove custom --edda-bin OpenCode entry: {oc_after_uninst}"
    );

    // Foreign `mcp.servers.edda` is refused by install and preserved by uninstall.
    fs::write(
        &opencode_json,
        serde_json::to_string_pretty(&json!({
            "mcp": {
                "servers": {
                    "edda": {
                        "type": "local",
                        "command": ["edda-custom-mcp", "mcp"]
                    }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let oc_refuse_foreign = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &["setup", "opencode", "--mcp", "--home", home_str, "--yes"],
    );
    assert!(!oc_refuse_foreign.status.success());
    let oc_uninst_foreign = run_edda_agents(
        home.path(),
        None,
        runtime.path(),
        &[
            "uninstall",
            "opencode",
            "--mcp",
            "--home",
            home_str,
            "--yes",
        ],
    );
    assert!(oc_uninst_foreign.status.success());
    let oc_foreign_after: Value =
        serde_json::from_str(&fs::read_to_string(&opencode_json).unwrap()).unwrap();
    assert_eq!(
        oc_foreign_after["mcp"]["servers"]["edda"]["command"],
        json!(["edda-custom-mcp", "mcp"])
    );

    // 3. Antigravity `hooks.json` schema + `edda-adapter-antigravity` SessionStart output.
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let agy_bin = crate::support::build_binary(
        &manifest_dir.join("adapters/antigravity"),
        "edda-adapter-antigravity",
    );
    let agy_bin_dir = agy_bin.parent().unwrap().to_path_buf();
    assert!(agy_bin.is_file(), "missing {}", agy_bin.display());

    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut path_entries = vec![agy_bin_dir];
    path_entries.extend(std::env::split_paths(&orig_path));
    let joined_path = std::env::join_paths(path_entries).unwrap();

    let mut install_agy_hooks = edda_cmd(home.path(), None, runtime.path());
    install_agy_hooks.env("PATH", &joined_path).args([
        "adapters", "install", "agy", "--hooks", "--home", home_str, "--yes",
    ]);
    let agy_hooks_out = install_agy_hooks.output().expect("install agy hooks");
    assert!(
        agy_hooks_out.status.success(),
        "edda adapters install agy --hooks failed: {}",
        String::from_utf8_lossy(&agy_hooks_out.stderr)
    );

    let hooks_path = home.path().join(".gemini/config/hooks.json");
    let hooks_json: Value =
        serde_json::from_str(&fs::read_to_string(&hooks_path).unwrap()).unwrap();
    let group = &hooks_json["com.edda.adapter.antigravity"];
    assert_eq!(group["enabled"], true);
    for event in ["SessionStart", "PreInvocation", "Stop"] {
        let handlers = group[event].as_array().expect("event handler array");
        assert_eq!(handlers.len(), 1);
        assert_eq!(handlers[0]["type"], "command");
        assert_eq!(handlers[0]["timeout"], 5);
        assert!(
            handlers[0]["command"].as_str().is_some_and(
                |c| c.contains("edda-adapter-antigravity") && c.ends_with(" turn-hook")
            )
        );
    }

    // Invoke `edda-adapter-antigravity turn-hook` binary directly:
    // 3a. Non-subagent SessionStart inside Edda -> `injectSteps` with `systemMessage.systemMessage`.
    let run_agy_hook = |payload: &str, in_edda: bool| -> Output {
        let mut cmd = Command::new(&agy_bin);
        cmd.arg("turn-hook")
            .env("HOME", home.path())
            .env("XDG_RUNTIME_DIR", runtime.path())
            .env_remove("EDDA_EXECUTION_SESSION_ID")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if in_edda {
            cmd.env("EDDA_SOCKET", "/tmp/edda-agy-e2e.sock")
                .env("EDDA_PANE_ID", "7");
        } else {
            cmd.env_remove("EDDA_SOCKET").env_remove("EDDA_PANE_ID");
        }
        let mut child = cmd.spawn().expect("spawn edda-adapter-antigravity");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };

    let session_start_in_edda = run_agy_hook(
        r#"{"hookEventName":"SessionStart","conversationId":"c1","rootConversationId":"c1"}"#,
        true,
    );
    assert!(session_start_in_edda.status.success());
    let hook_out: Value = serde_json::from_slice(&session_start_in_edda.stdout)
        .expect("SessionStart should output valid JSON");
    assert!(hook_out.get("hookSpecificOutput").is_none());
    let steps = hook_out["injectSteps"]
        .as_array()
        .expect("injectSteps array");
    assert_eq!(steps.len(), 1);
    let sys_msg = steps[0]["systemMessage"]["systemMessage"]
        .as_str()
        .expect("injectSteps[0].systemMessage.systemMessage string");
    assert!(sys_msg.contains("EDDA_PANE_ID=7"));
    assert!(sys_msg.contains("EDDA_SOCKET=/tmp/edda-agy-e2e.sock"));

    // 3b. Subagent SessionStart inside Edda -> no output.
    let subagent = run_agy_hook(
        r#"{"hookEventName":"SessionStart","conversationId":"child","rootConversationId":"root"}"#,
        true,
    );
    assert!(subagent.status.success());
    assert!(String::from_utf8_lossy(&subagent.stdout).trim().is_empty());

    // 3c. Non-subagent SessionStart outside Edda -> no output.
    let outside_edda = run_agy_hook(
        r#"{"hookEventName":"SessionStart","conversationId":"c1","rootConversationId":"c1"}"#,
        false,
    );
    assert!(outside_edda.status.success());
    assert!(
        String::from_utf8_lossy(&outside_edda.stdout)
            .trim()
            .is_empty()
    );

    // 3d. Stop inside Edda -> no injectSteps output.
    let stop_in_edda = run_agy_hook(
        r#"{"hookEventName":"Stop","conversationId":"c1","rootConversationId":"c1"}"#,
        true,
    );
    assert!(stop_in_edda.status.success());
    assert!(
        String::from_utf8_lossy(&stop_in_edda.stdout)
            .trim()
            .is_empty()
    );
}
