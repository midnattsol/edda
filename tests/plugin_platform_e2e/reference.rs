use super::*;

#[test]
fn rust_and_go_reference_plugins_full_rpc_lifecycle_and_secret_shield() {
    let tmp = temp_dir("ref-plugins");
    let plugins_dir = tmp.path().join("plugins");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&plugins_dir).expect("create plugins dir");
    std::fs::create_dir_all(&data_dir).expect("create data dir");

    stage_rust_plugin("hello-edda", "hello-edda", &plugins_dir);
    stage_rust_plugin(
        "protected-context-inspector",
        "protected-context-inspector",
        &plugins_dir,
    );
    let go_staged = stage_go_plugin(&plugins_dir);

    let secret_aws = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let secret_akia = "AKIAIOSFODNN7EXAMPLE";
    let secret_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    let raw_buf = format!(
        "export AWS_ACCESS_KEY_ID={secret_akia}\n\
         export AWS_SECRET_ACCESS_KEY={secret_aws}\n\
         AUTH_JWT={secret_jwt}\n\
         echo ready\n"
    );
    let provider = Arc::new(MockHostProvider::with_sample_context(&raw_buf));

    let host = PluginHost::new();
    host.set_context_provider(provider.clone());
    host.reload(PluginHostConfig {
        search_dirs: vec![plugins_dir],
        data_root: Some(data_dir),
        locale: "en".to_owned(),
        ..Default::default()
    });

    // Default-deny: all discovered plugins start PendingConsent.
    assert!(matches!(
        host.plugin_snapshot("com.edda.hello-edda")
            .expect("hello-edda discovered")
            .state,
        PluginState::PendingConsent
    ));
    assert!(matches!(
        host.plugin_snapshot("com.edda.protected-context-inspector")
            .expect("inspector discovered")
            .state,
        PluginState::PendingConsent
    ));

    host.approve_consent("com.edda.hello-edda")
        .expect("approve hello-edda");
    host.approve_consent("com.edda.protected-context-inspector")
        .expect("approve inspector");

    // 1. hello-edda: command.execute -> context.get_snapshot -> ui.notify -> event.emit.
    let greet_res = host
        .trigger_command("com.edda.hello-edda", "greet", serde_json::json!({}))
        .expect("hello-edda greet");
    assert_eq!(
        greet_res["active_tab_id"],
        serde_json::json!("win:10:tab:1")
    );
    assert_eq!(greet_res["protected"], serde_json::json!(true));
    assert_eq!(greet_res["protection_epoch"], serde_json::json!(3));
    let notes = provider.take_notifications();
    assert!(
        notes
            .iter()
            .any(|n| n.plugin_id == "com.edda.hello-edda" && n.body.contains("win:10:tab:1"))
    );

    // 2. protected-context-inspector: context snapshot + Secret Shield terminal.read_buffer redaction.
    let insp_res = host
        .trigger_command(
            "com.edda.protected-context-inspector",
            "inspect_active",
            serde_json::json!({}),
        )
        .expect("inspector inspect_active");
    assert_eq!(insp_res["protected"], serde_json::json!(true));
    assert_eq!(insp_res["origin"], serde_json::json!("group_default"));
    assert_eq!(insp_res["tab_id"], serde_json::json!("win:10:tab:1"));
    assert_eq!(insp_res["pane_id"], serde_json::json!("win:10:pane:1"));
    let serialized_insp = insp_res.to_string();
    assert!(!serialized_insp.contains(secret_aws));
    assert!(!serialized_insp.contains(secret_akia));

    let tail_res = host
        .trigger_command(
            "com.edda.protected-context-inspector",
            "read_redacted_tail",
            serde_json::json!({}),
        )
        .expect("inspector read_redacted_tail");
    assert_eq!(tail_res["redaction_count"].as_u64(), Some(3));
    let tail_json = tail_res.to_string();
    assert!(!tail_json.contains(secret_aws));
    assert!(!tail_json.contains(secret_akia));
    assert!(!tail_json.contains(secret_jwt));
    assert!(tail_json.contains("[REDACTED]"));

    let _ = provider.take_notifications();

    // 3. Go example plugin full RPC roundtrip (if Go toolchain is available).
    if go_staged.is_some() {
        host.approve_consent("com.example.edda-go-plugin")
            .expect("approve go plugin");
        let go_res = host
            .trigger_command(
                "com.example.edda-go-plugin",
                "inspect_context",
                serde_json::json!({}),
            )
            .expect("go-plugin inspect_context");
        assert_eq!(go_res["protection_epoch"], serde_json::json!(3));
        assert_eq!(go_res["total_tabs"], serde_json::json!(1));
        assert_eq!(go_res["protected_tabs"], serde_json::json!(1));
        let go_notes = provider.take_notifications();
        assert!(
            go_notes
                .iter()
                .any(|n| n.plugin_id == "com.example.edda-go-plugin")
        );
    }

    // 4. Event emission (`tab.protection_changed` and `group.protection_changed`) reaches active plugins.
    let old_prot = resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false);
    let new_prot = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::TabOverride,
        false,
    );
    host.trigger_event(PluginEventKind::TabProtectionChanged, || {
        PluginEventPayload::TabProtectionChanged {
            schema_version: 1,
            window_id: "win:10".to_owned(),
            tab_id: "win:10:tab:1".to_owned(),
            old: old_prot,
            new: new_prot,
            origin: ProtectionOrigin::TabOverride,
        }
    });
    host.trigger_event(PluginEventKind::GroupProtectionChanged, || {
        PluginEventPayload::GroupProtectionChanged {
            schema_version: 1,
            window_id: "win:10".to_owned(),
            group_id: "win:10:grp:1".to_owned(),
            default_protected: true,
            summary: GroupProtectionSummary::Full { total_tabs: 1 },
        }
    });

    let got_event_note = wait_until(Duration::from_secs(2), || {
        provider
            .notifications
            .lock()
            .expect("lock notes")
            .iter()
            .any(|n| {
                n.plugin_id == "com.edda.hello-edda"
                    && n.title.contains("Protection changed")
                    && n.body.contains("win:10:tab:1")
            })
    });
    assert!(
        got_event_note,
        "hello-edda did not emit notification after tab.protection_changed event"
    );

    let shut_t0 = Instant::now();
    host.shutdown_all();
    let shut_elapsed = shut_t0.elapsed();
    assert!(
        shut_elapsed < Duration::from_millis(200),
        "graceful shutdown of hello-edda/inspector/go-plugin took {shut_elapsed:?} (>= 200ms)"
    );
}

#[test]
fn aws_shield_policy_evaluation_e2e_synthetic_offline() {
    let tmp = temp_dir("aws-shield");
    let plugins_dir = tmp.path().join("plugins");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&plugins_dir).expect("create plugins dir");
    std::fs::create_dir_all(&data_dir).expect("create data dir");

    stage_rust_plugin("aws-shield", "aws-shield", &plugins_dir);

    let host = PluginHost::new();
    host.reload(PluginHostConfig {
        search_dirs: vec![plugins_dir],
        data_root: Some(data_dir),
        locale: "en".to_owned(),
        ..Default::default()
    });
    host.approve_consent("com.edda.aws-shield")
        .expect("approve aws-shield");

    // Built-in synthetic self-check command confirms 0 real AWS calls.
    let self_check = host
        .trigger_command(
            "com.edda.aws-shield",
            "evaluate_sample",
            serde_json::json!({}),
        )
        .expect("aws-shield evaluate_sample");
    assert_eq!(self_check["offline_synthetic"], serde_json::json!(true));

    let prot = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::TabOverride,
        false,
    );
    let target = ProtectionTarget {
        window_id: 1,
        tab_id: 1,
        pane_id: 1,
        protection: prot,
    };
    let digest = ProtectionTargetDigest::compute(1, &[target]);
    let settings = PolicyHostSettings::default();

    let eval_cmd = |hook: PolicyHookKind, source: WriteSource, cmd_text: &str| {
        let paste_scan =
            (hook == PolicyHookKind::BeforePaste).then(|| scan_and_format_paste_preview(cmd_text));
        let req = PolicyEvaluationRequest {
            hook,
            source,
            target_digest: digest.clone(),
            targets: vec![target],
            payload_hash: PolicyEvaluationRequest::hash_payload(cmd_text.as_bytes()),
            payload_bytes: cmd_text.len(),
            paste_scan,
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant: false,
            protection_change: None,
            command_preview: (hook == PolicyHookKind::BeforeCommand).then(|| cmd_text.to_owned()),
            shell_capable_preexec: true,
            plugin_id_actor: None,
        };
        PolicyEngine::evaluate_with_plugins(&req, &settings, Some(&host))
    };

    let tf_verdict = eval_cmd(
        PolicyHookKind::BeforePaste,
        WriteSource::Paste,
        "terraform destroy -auto-approve",
    );
    assert_eq!(tf_verdict.decision, PolicyDecisionKind::Deny);
    assert!(
        tf_verdict
            .reasons
            .iter()
            .any(|r| r.code.as_deref() == Some("aws_shield_iac_destroy"))
    );

    let s3_verdict = eval_cmd(
        PolicyHookKind::BeforeCommand,
        WriteSource::InteractiveKeyboard,
        "aws s3 rb s3://synthetic-prod-bucket --force",
    );
    assert_eq!(s3_verdict.decision, PolicyDecisionKind::Deny);
    assert!(
        s3_verdict
            .reasons
            .iter()
            .any(|r| r.code.as_deref() == Some("aws_shield_destructive_cli"))
    );

    let incomplete = eval_cmd(
        PolicyHookKind::BeforePaste,
        WriteSource::Paste,
        &"x".repeat(8192),
    );
    assert_eq!(incomplete.decision, PolicyDecisionKind::Confirm);
    assert!(
        incomplete
            .reasons
            .iter()
            .any(|r| r.code.as_deref() == Some("aws_shield_incomplete_preview"))
    );

    let safe_paste = eval_cmd(PolicyHookKind::BeforePaste, WriteSource::Paste, "ls -la");
    assert_eq!(safe_paste.decision, PolicyDecisionKind::Allow);

    let safe_cmd = eval_cmd(
        PolicyHookKind::BeforeCommand,
        WriteSource::InteractiveKeyboard,
        "ls -la",
    );
    assert_eq!(safe_cmd.decision, PolicyDecisionKind::Allow);

    host.shutdown_all();
}
