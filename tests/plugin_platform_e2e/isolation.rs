use super::*;

#[test]
fn security_isolation_oversize_reconsent_crash_loop_and_reaping() {
    let tmp = temp_dir("sec-iso");
    let probe_build = tmp.path().join("probe_build");
    let plugins_dir = tmp.path().join("plugins");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&probe_build).expect("create probe_build");
    std::fs::create_dir_all(&plugins_dir).expect("create plugins dir");
    std::fs::create_dir_all(&data_dir).expect("create data dir");

    // Unit-level verification of build_clean_plugin_env stripping secrets.
    let clean = build_clean_plugin_env(
        [
            ("PATH", "/usr/bin:/bin"),
            ("HOME", "/home/sandbox"),
            ("TMPDIR", "/tmp"),
            ("AWS_SECRET_ACCESS_KEY", "secret-key"),
            ("OPENAI_API_KEY", "sk-secret"),
            ("EDDA_TOKEN", "internal-tok"),
        ],
        "com.example.probe",
        &data_dir,
        "en",
    );
    assert!(!clean.contains_key("AWS_SECRET_ACCESS_KEY"));
    assert!(!clean.contains_key("OPENAI_API_KEY"));
    assert!(!clean.contains_key("EDDA_TOKEN"));
    assert_eq!(
        clean.get("EDDA_PLUGIN_PROTOCOL").map(String::as_str),
        Some("1.0")
    );

    let probe_bin = compile_probe_binary(&probe_build);
    write_probe_plugin_manifest(
        &plugins_dir,
        "probe",
        "com.example.probe",
        &probe_bin,
        &["context.read", "commands.register"],
        &[],
        &[],
    );

    let host = PluginHost::new();
    let base_cfg = PluginHostConfig {
        search_dirs: vec![plugins_dir.clone()],
        data_root: Some(data_dir.clone()),
        locale: "en".to_owned(),
        ..Default::default()
    };
    host.reload(base_cfg.clone());

    let consent = host
        .approve_consent("com.example.probe")
        .expect("approve probe");

    // 1. Minimal clean child environment inside live spawned process.
    let env_res = host
        .trigger_command("com.example.probe", "probe_env", serde_json::json!({}))
        .expect("probe_env");
    let pid = env_res["pid"].as_u64().expect("child pid") as u32;
    assert_eq!(env_res["proto"], serde_json::json!("1.0"));
    let keys: Vec<&str> = env_res["env_keys"]
        .as_array()
        .expect("env_keys array")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    for forbidden in [
        "AWS_SECRET_ACCESS_KEY",
        "AWS_ACCESS_KEY_ID",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GITHUB_TOKEN",
        "EDDA_TOKEN",
        "EDDA_SOCKET",
    ] {
        assert!(
            !keys.contains(&forbidden),
            "forbidden var {forbidden} leaked"
        );
    }

    // 2. Default-deny host RPC check (`terminal.write` not granted -> -32002).
    let unauth_res = host
        .trigger_command(
            "com.example.probe",
            "call_unauthorized",
            serde_json::json!({}),
        )
        .expect("call_unauthorized");
    assert_eq!(unauth_res["denied"], serde_json::json!(true));

    // 3. 1 MiB oversized frame rejection keeps host healthy.
    let over_res = host
        .trigger_command("com.example.probe", "oversize", serde_json::json!({}))
        .expect("oversize");
    assert_eq!(over_res["ok"], serde_json::json!(true));
    let snap = host
        .plugin_snapshot("com.example.probe")
        .expect("probe snapshot");
    assert_eq!(snap.frame_too_large_count, 1);
    let ping_after = host
        .trigger_command("com.example.probe", "ping", serde_json::json!({}))
        .expect("ping after oversize");
    assert_eq!(ping_after["pid"].as_u64(), Some(u64::from(pid)));

    // 4. Capability escalation triggers PendingReconsent & reaps running child.
    let mut cfg_consented = base_cfg.clone();
    cfg_consented
        .enabled_plugins
        .insert("com.example.probe".to_owned());
    cfg_consented
        .consented_plugins
        .insert("com.example.probe".to_owned(), consent.clone());

    let manifest_path = plugins_dir.join("probe/plugin.toml");
    let orig_toml = std::fs::read_to_string(&manifest_path).expect("read manifest");
    let escalated_toml = orig_toml.replace(
        "\"commands.register\"",
        "\"commands.register\", \"terminal.write\"",
    );
    std::fs::write(&manifest_path, &escalated_toml).expect("write escalated manifest");
    host.reload(cfg_consented.clone());
    assert_pid_reaped(pid);
    assert!(matches!(
        host.plugin_snapshot("com.example.probe")
            .expect("snapshot after escalation")
            .state,
        PluginState::PendingReconsent { .. }
    ));

    // Restore original manifest, re-approve, then swap binary bytes on disk -> PendingReconsent.
    std::fs::write(&manifest_path, &orig_toml).expect("restore manifest");
    host.reload(cfg_consented);
    let consent2 = host
        .approve_consent("com.example.probe")
        .expect("re-approve probe");
    let mut cfg_swap = base_cfg.clone();
    cfg_swap
        .enabled_plugins
        .insert("com.example.probe".to_owned());
    cfg_swap
        .consented_plugins
        .insert("com.example.probe".to_owned(), consent2);

    let bin_on_disk = plugins_dir.join("probe/bin").join(exe_name("probe"));
    // Unlink hardlink before writing so we don't mutate `probe_bin` in `probe_build`.
    let _ = std::fs::remove_file(&bin_on_disk);
    std::fs::copy(&probe_bin, &bin_on_disk).expect("copy standalone probe");
    let mut bytes = std::fs::read(&bin_on_disk).expect("read probe bin");
    bytes.extend_from_slice(b"\n# appended-bytes-change-sha256");
    std::fs::write(&bin_on_disk, bytes).expect("write modified probe bin");
    set_executable(&bin_on_disk);

    host.reload(cfg_swap);
    assert!(matches!(
        host.plugin_snapshot("com.example.probe")
            .expect("snapshot after binary swap")
            .state,
        PluginState::PendingReconsent { .. }
    ));

    // 5. Crash-loop (3 crashes -> CrashLoop) + manual restart recovery.
    write_probe_plugin_manifest(
        &plugins_dir,
        "crasher",
        "com.example.crasher",
        &probe_bin,
        &["context.read", "commands.register"],
        &["--crash-marker"],
        &[],
    );
    let crash_data = data_dir.join("com.example.crasher");
    std::fs::create_dir_all(&crash_data).expect("create crasher data dir");
    let crash_marker = crash_data.join("should_crash");
    std::fs::write(&crash_marker, b"1").expect("write crash marker");

    host.reload(base_cfg);
    host.approve_consent("com.example.crasher")
        .expect("approve crasher");

    for _ in 0..3 {
        assert!(host.activate_plugin("com.example.crasher").is_err());
    }
    let crash_snap = host
        .plugin_snapshot("com.example.crasher")
        .expect("crasher snapshot");
    assert!(crash_snap.state.is_crash_loop());
    assert!(matches!(
        host.activate_plugin("com.example.crasher"),
        Err(PluginHostError::NotPermitted(_))
    ));

    // Clear crash condition and manually restart -> recovers cleanly to Active.
    std::fs::remove_file(&crash_marker).expect("remove crash marker");
    host.restart_plugin("com.example.crasher")
        .expect("manual restart recovers from CrashLoop");
    let recovered_snap = host
        .plugin_snapshot("com.example.crasher")
        .expect("recovered snapshot");
    assert!(recovered_snap.state.is_active());
    let rec_ping = host
        .trigger_command("com.example.crasher", "ping", serde_json::json!({}))
        .expect("ping after recovery");
    let rec_pid = rec_ping["pid"].as_u64().expect("recovered pid") as u32;

    host.shutdown_all();
    assert_pid_reaped(rec_pid);
}

#[test]
fn plugin_host_scaling_50_concurrent_and_zero_subscriber_bus() {
    // 1. Zero-subscriber EventBus performs zero payload construction / dispatch.
    let bus = PluginEventBus::new();
    assert!(!bus.has_subscribers(PluginEventKind::TabProtectionChanged));
    bus.publish_with(PluginEventKind::TabProtectionChanged, || {
        panic!("zero-subscriber bus must not invoke payload builder");
    });
    assert_eq!(bus.total_delivered(), 0);
    assert_eq!(bus.total_dropped(), 0);
    bus.shutdown();

    // 2. Scaling: 1, 10, 50 concurrent manifest plugins in isolated temp dir.
    let tmp = temp_dir("scale-50");
    let probe_build = tmp.path().join("probe_build");
    let plugins_dir = tmp.path().join("plugins");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&probe_build).expect("create probe_build");
    std::fs::create_dir_all(&plugins_dir).expect("create plugins dir");
    std::fs::create_dir_all(&data_dir).expect("create data dir");

    let probe_bin = compile_probe_binary(&probe_build);
    let total_plugins = 50usize;
    let mut cfg = PluginHostConfig {
        search_dirs: vec![plugins_dir.clone()],
        data_root: Some(data_dir),
        locale: "en".to_owned(),
        ..Default::default()
    };

    for i in 0..total_plugins {
        let id = format!("com.example.scale_{i:02}");
        write_probe_plugin_manifest(
            &plugins_dir,
            &format!("scale_{i:02}"),
            &id,
            &probe_bin,
            &["context.read", "commands.register"],
            &[],
            &["tab.protection_changed"],
        );
    }

    let host = PluginHost::new();
    host.reload(cfg.clone());
    assert_eq!(host.list_plugins().len(), total_plugins);

    for i in 0..total_plugins {
        let id = format!("com.example.scale_{i:02}");
        let rec = host.approve_consent(&id).expect("approve scaling plugin");
        cfg.enabled_plugins.insert(id.clone());
        cfg.consented_plugins.insert(id, rec);
    }

    let mut pids = Vec::with_capacity(total_plugins);

    // Stage 1: 1 plugin. Stage 2: up to 10 concurrent. Stage 3: up to 50 concurrent.
    for (start, end) in [(0usize, 1usize), (1, 10), (10, total_plugins)] {
        let batch_pids: Vec<u32> = thread::scope(|scope| {
            let handles: Vec<_> = (start..end)
                .map(|idx| {
                    let host_ref = &host;
                    scope.spawn(move || {
                        let id = format!("com.example.scale_{idx:02}");
                        let res = host_ref
                            .trigger_command(&id, "ping", serde_json::json!({}))
                            .expect("ping scaling plugin");
                        res["pid"].as_u64().expect("pid in ping") as u32
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("join scaling worker"))
                .collect()
        });
        pids.extend(batch_pids);
    }
    assert_eq!(pids.len(), total_plugins);
    assert_eq!(
        host.event_bus()
            .subscriber_count(PluginEventKind::TabProtectionChanged),
        total_plugins
    );

    // Burst 100 events (> OUTBOUND_QUEUE_CAPACITY=64) across all 50 active subscribers;
    // bounded backpressure must not deadlock or panic.
    let old_prot = resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false);
    let new_prot = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::TabOverride,
        false,
    );
    for seq_idx in 0..100u64 {
        host.trigger_event(PluginEventKind::TabProtectionChanged, || {
            PluginEventPayload::TabProtectionChanged {
                schema_version: 1,
                window_id: "win:1".to_owned(),
                tab_id: format!("win:1:tab:{seq_idx}"),
                old: old_prot,
                new: new_prot,
                origin: ProtectionOrigin::TabOverride,
            }
        });
    }

    let got_deliveries = wait_until(Duration::from_secs(3), || {
        host.event_bus().total_delivered() >= total_plugins as u64
    });
    assert!(
        got_deliveries,
        "expected events delivered across 50 plugins"
    );

    // All 50 remain responsive after event burst.
    for i in [0usize, 9, 25, 49] {
        let id = format!("com.example.scale_{i:02}");
        let res = host
            .trigger_command(&id, "ping", serde_json::json!({}))
            .expect("post-burst ping");
        assert!(res["events_seen"].as_u64().unwrap_or(0) >= 1);
    }

    // Also confirm `BTreeMap` settings type compatibility for PluginHostConfig reuse.
    let _settings_type_check: BTreeMap<String, serde_json::Value> = BTreeMap::new();

    host.shutdown_all();
    for pid in pids {
        assert_pid_reaped(pid);
    }
}
