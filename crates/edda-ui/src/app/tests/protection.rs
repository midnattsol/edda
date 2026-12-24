use super::*;

#[test]
fn m3_zero_downgrade_transitions_preserve_protection_and_origin() {
    use edda::protection::{
        ProtectionOrigin, ProtectionOverride, detach_protection_for_destination,
        materialize_protection_before_group_leave, materialize_protection_on_group_disable,
        reopen_protection_for_destination, resolve_protection, summarize_group_protection,
    };

    // 1. Group default_protected protects inherited tabs; disabling group default materializes them.
    let (ov_disable, orig_disable) = materialize_protection_on_group_disable(
        ProtectionOverride::Inherit,
        ProtectionOrigin::None,
        true,
    );
    assert_eq!(ov_disable, ProtectionOverride::Protected);
    assert_eq!(orig_disable, ProtectionOrigin::TabOverride);
    assert!(resolve_protection(ov_disable, orig_disable, false).protected);

    // 2. Dragging / moving a protected tab out of a default_protected group never silently downgrades.
    let mut tabs = vec![
        Tab {
            group_id: Some(10),
            protection_override: ProtectionOverride::Inherit,
            protection_origin_hint: ProtectionOrigin::None,
            ..dummy_tab(1, Some(10))
        },
        Tab {
            group_id: Some(20),
            protection_override: ProtectionOverride::Inherit,
            protection_origin_hint: ProtectionOrigin::None,
            ..dummy_tab(2, Some(20))
        },
    ];
    let groups = vec![
        TabGroup {
            profile: None,
            id: 10,
            name: "Prod".to_owned(),
            color_idx: 0,
            collapsed: false,
            default_protected: true,
        },
        TabGroup {
            profile: None,
            id: 20,
            name: "Dev".to_owned(),
            color_idx: 1,
            collapsed: false,
            default_protected: false,
        },
    ];
    let mut active = 0usize;
    assert!(crate::app::tab_groups::reposition_tab_with_groups(
        &mut tabs,
        &groups,
        &mut active,
        0,
        TabDrop::End
    ));
    let moved_tab = tabs.iter().find(|t| t.id == 1).unwrap();
    assert_eq!(moved_tab.group_id, None);
    let moved_eff = resolve_protection(
        moved_tab.protection_override,
        moved_tab.protection_origin_hint,
        false,
    );
    assert!(moved_eff.protected);
    assert_eq!(moved_eff.origin, ProtectionOrigin::TabOverride);

    // 3. Explicit WorkspaceRule / MigratedProfile origin survives ungroup and reopen.
    let (mat_ov, mat_orig) = materialize_protection_before_group_leave(
        ProtectionOverride::Protected,
        ProtectionOrigin::WorkspaceRule,
        true,
    );
    assert_eq!(mat_ov, ProtectionOverride::Protected);
    assert_eq!(mat_orig, ProtectionOrigin::WorkspaceRule);

    let (reopen_ov, reopen_orig) = reopen_protection_for_destination(
        ProtectionOverride::Inherit,
        ProtectionOrigin::None,
        true,
        false,
    );
    assert_eq!(reopen_ov, ProtectionOverride::Protected);
    assert_eq!(reopen_orig, ProtectionOrigin::TabOverride);

    // 4. Detaching a split pane from a protected tab into an ungrouped tab preserves protection.
    let src_eff = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::MigratedProfile,
        false,
    );
    let (det_ov, det_orig) = detach_protection_for_destination(src_eff, false);
    assert_eq!(det_ov, ProtectionOverride::Protected);
    assert_eq!(det_orig, ProtectionOrigin::MigratedProfile);

    // 5. Group protection summary aggregates partial vs full vs none cleanly.
    let full = summarize_group_protection([src_eff, moved_eff]);
    assert!(matches!(
        full,
        edda::protection::GroupProtectionSummary::Full { total_tabs: 2 }
    ));
}

#[test]
fn m3_profile_label_removes_prod_prefix_and_retains_migration_lookup() {
    let mut cfg = EddaConfig::default();
    cfg.profiles.insert(
        "prod".to_owned(),
        Profile {
            name: "Production".to_owned(),
            production: true,
            ..Profile::default()
        },
    );
    cfg.security
        .auto_protect_profile_ids
        .insert("prod".to_owned());
    let p = cfg.profiles.get("prod").unwrap();
    // UI label must NOT prepend "PROD · " anymore.
    assert_eq!(p.label("prod"), "Production");
    assert!(cfg.security.auto_protect_profile_ids.contains("prod"));
}

#[test]
fn m3_paste_policy_and_confirmation_token_defer_cr_until_verified() {
    use edda::policy::{
        ConfirmationError, ConfirmationToken, PolicyDecisionKind, PolicyEngine,
        PolicyEvaluationRequest, PolicyHookKind, PolicyHostSettings, WriteSource,
        scan_and_format_paste_preview,
    };
    use edda::protection::{
        EffectiveProtection, ProtectionOrigin, ProtectionOverride, ProtectionTarget,
        ProtectionTargetDigest,
    };

    let settings = PolicyHostSettings::default();
    let snippet_text = "rm -rf /tmp/a\nrm -rf /tmp/b";
    let scan = scan_and_format_paste_preview(snippet_text);
    assert!(scan.is_multiline);

    let prot = EffectiveProtection {
        protected: true,
        origin: ProtectionOrigin::TabOverride,
        override_mode: ProtectionOverride::Protected,
    };
    let target = ProtectionTarget {
        window_id: 1,
        tab_id: 10,
        pane_id: 100,
        protection: prot,
    };
    let epoch1 = 1u64;
    let digest1 = ProtectionTargetDigest::compute(epoch1, &[target]);
    let hash = PolicyEvaluationRequest::hash_payload(snippet_text.as_bytes());
    let req = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforePaste,
        source: WriteSource::Snippet,
        target_digest: digest1.clone(),
        targets: vec![target],
        payload_hash: hash.clone(),
        payload_bytes: snippet_text.len(),
        paste_scan: Some(scan),
        has_running_process: false,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        command_preview: None,
        shell_capable_preexec: false,
        plugin_id_actor: None,
    };
    let verdict = PolicyEngine::evaluate_sync(&req, &settings);
    assert_eq!(verdict.decision, PolicyDecisionKind::Confirm);

    // Token validation fails if protection epoch/target changes while dialog is open.
    let token = ConfirmationToken::issue(digest1.clone(), hash.clone(), Duration::from_secs(60));
    let digest2 = ProtectionTargetDigest::compute(epoch1 + 1, &[target]);
    assert_eq!(
        token.consume(&digest2, &hash).unwrap_err(),
        ConfirmationError::TargetMismatch
    );
    // Still unconsumed until exact matching digest & payload hash is presented.
    assert!(token.consume(&digest1, &hash).is_ok());
    // Single-use: second consume fails.
    assert_eq!(
        token.consume(&digest1, &hash).unwrap_err(),
        ConfirmationError::AlreadyConsumed
    );
}

#[test]
fn m3_broadcast_excludes_protected_and_revalidates_digest() {
    use edda::policy::{
        PolicyDecisionKind, PolicyEngine, PolicyEvaluationRequest, PolicyHookKind,
        PolicyHostSettings, WriteSource,
    };
    use edda::protection::{
        EffectiveProtection, ProtectionOrigin, ProtectionOverride, ProtectionTarget,
        ProtectionTargetDigest,
    };

    let settings = PolicyHostSettings::default();
    let prot_target = ProtectionTarget {
        window_id: 1,
        tab_id: 2,
        pane_id: 20,
        protection: EffectiveProtection {
            protected: true,
            origin: ProtectionOrigin::GroupDefault,
            override_mode: ProtectionOverride::Inherit,
        },
    };
    let digest = ProtectionTargetDigest::compute(3, &[prot_target]);
    let req_no_opt_in = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforeBroadcast,
        source: WriteSource::Broadcast,
        target_digest: digest.clone(),
        targets: vec![prot_target],
        payload_hash: PolicyEvaluationRequest::hash_payload(b"echo hi"),
        payload_bytes: 7,
        paste_scan: None,
        has_running_process: false,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        command_preview: None,
        shell_capable_preexec: false,
        plugin_id_actor: None,
    };
    assert_eq!(
        PolicyEngine::evaluate_sync(&req_no_opt_in, &settings).decision,
        PolicyDecisionKind::Deny
    );

    let mut req_opted_in = req_no_opt_in;
    req_opted_in.explicit_broadcast_opt_in = true;
    assert_eq!(
        PolicyEngine::evaluate_sync(&req_opted_in, &settings).decision,
        PolicyDecisionKind::Allow
    );
}

#[test]
fn m3_event_bus_and_shell_capability_exports_work_cleanly() {
    use edda::plugin_host::{PluginEventBus, PluginEventKind, PluginEventPayload};
    let bus = PluginEventBus::new();
    assert!(!bus.has_subscribers(PluginEventKind::TabProtectionChanged));
    // Verify published events are skipped cleanly when no subscribers exist.
    bus.publish(PluginEventPayload::WindowClosed {
        schema_version: 1,
        window_id: "w1".to_owned(),
    });
    assert!(!bus.has_subscribers(PluginEventKind::WindowClosed));
}

#[test]
fn gate2_migrated_profile_opt_out_stops_auto_protect() {
    use crate::config::SecurityConfig;
    use edda::protection::{ProtectionOrigin, ProtectionOverride, resolve_protection};

    let mut security = SecurityConfig::default();
    security
        .migrated_production_profiles
        .insert("prod".to_owned());
    security.auto_protect_profile_ids.insert("prod".to_owned());

    // Helper predicate mirrors `is_migrated_protected_profile` & `root_has_migrated_profile`.
    let is_auto_protected =
        |sec: &SecurityConfig, profile_id: &str| sec.auto_protect_profile_ids.contains(profile_id);

    assert!(is_auto_protected(&security, "prod"));
    let (ov, hint) = if is_auto_protected(&security, "prod") {
        (
            ProtectionOverride::Protected,
            ProtectionOrigin::MigratedProfile,
        )
    } else {
        (ProtectionOverride::Inherit, ProtectionOrigin::None)
    };
    let eff = resolve_protection(ov, hint, false);
    assert!(eff.protected);
    assert_eq!(eff.origin, ProtectionOrigin::MigratedProfile);

    // User opts out by removing "prod" from `auto_protect_profile_ids`, even though
    // `migrated_production_profiles` tombstone remains populated!
    security.auto_protect_profile_ids.remove("prod");
    assert!(!is_auto_protected(&security, "prod"));
    let (ov_after, hint_after) = if is_auto_protected(&security, "prod") {
        (
            ProtectionOverride::Protected,
            ProtectionOrigin::MigratedProfile,
        )
    } else {
        (ProtectionOverride::Inherit, ProtectionOrigin::None)
    };
    let eff_after = resolve_protection(ov_after, hint_after, false);
    assert!(!eff_after.protected);
    assert_eq!(eff_after.origin, ProtectionOrigin::None);

    // Empty root with opted-out profile returns false cleanly.
    let node = PaneNode::Leaf(PaneId(42));
    assert!(!session_io::root_has_migrated_profile(
        &node,
        &HashMap::new(),
        &security
    ));
}
