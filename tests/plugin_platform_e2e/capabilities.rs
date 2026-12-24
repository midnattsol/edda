use super::*;

#[test]
fn manifest_capability_enforcement_symlink_cycle_buffer_clamp_and_on_event_activation() {
    let tmp = temp_dir("wave12-regs");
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
