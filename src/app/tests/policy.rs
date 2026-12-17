use super::*;

#[test]
fn gate2_policy_hooks_before_command_fail_closed_protection_change_and_redaction() {
    use edda::plugin_host::{PluginHost, redact_terminal_buffer_for_plugin};
    use edda::policy::{
        ExternalWritePolicy, PolicyDecisionKind, PolicyEnforcement, PolicyEngine,
        PolicyEvaluationRequest, PolicyHookKind, PolicyHostSettings, PolicyVerdictReason,
        ProtectionChangeContext, WriteSource,
    };
    use edda::protection::{
        EffectiveProtection, ProtectionOrigin, ProtectionOverride, ProtectionTarget,
        ProtectionTargetDigest,
    };

    let prot = EffectiveProtection {
        protected: true,
        origin: ProtectionOrigin::TabOverride,
        override_mode: ProtectionOverride::Protected,
    };
    let target = ProtectionTarget {
        window_id: 1,
        tab_id: 10,
        pane_id: 99,
        protection: prot,
    };
    let digest = ProtectionTargetDigest::compute(1, &[target]);

    // 1. BeforeCommand honors shell capability flag and evaluates cleanly with PluginHost.
    let host = PluginHost::new();
    let cmd_req = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforeCommand,
        source: WriteSource::Snippet,
        target_digest: digest.clone(),
        targets: vec![target],
        payload_hash: PolicyEvaluationRequest::hash_payload(b"rm -rf /tmp/x"),
        payload_bytes: 13,
        paste_scan: None,
        has_running_process: false,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        command_preview: Some("rm -rf /tmp/x".to_owned()),
        shell_capable_preexec: false,
        plugin_id_actor: None,
    };
    let settings = PolicyHostSettings::default();
    let sync_cmd = PolicyEngine::evaluate_with_plugins(&cmd_req, &settings, Some(&host));
    assert_eq!(sync_cmd.decision, PolicyDecisionKind::Allow);
    assert!(
        !crate::pty::resolve_shell_capability_matrix(crate::pty::ShellTransport::Zsh, true, None)
            .can_prevent_command_exec
    );

    // 2. BeforeExternalWrite vs BeforeAgentWrite separation & BeforeProtectionChange + BeforeClose.
    let ext_req = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforeExternalWrite,
        source: WriteSource::Plugin,
        target_digest: digest.clone(),
        targets: vec![target],
        payload_hash: PolicyEvaluationRequest::hash_payload(b"echo hi"),
        payload_bytes: 7,
        paste_scan: None,
        has_running_process: false,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        command_preview: None,
        shell_capable_preexec: false,
        plugin_id_actor: Some("sample-plugin".to_owned()),
    };
    let confirm_settings = PolicyHostSettings {
        external_write_policy: ExternalWritePolicy::Confirm,
        confirm_close_protected_running: true,
        ..PolicyHostSettings::default()
    };
    assert_eq!(
        PolicyEngine::evaluate_sync(&ext_req, &confirm_settings).decision,
        PolicyDecisionKind::Confirm
    );

    let prot_change_req = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforeProtectionChange,
        source: WriteSource::InteractiveKeyboard,
        target_digest: digest.clone(),
        targets: vec![target],
        payload_hash: PolicyEvaluationRequest::hash_payload(b""),
        payload_bytes: 0,
        paste_scan: None,
        has_running_process: false,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: Some(ProtectionChangeContext::new(true, false)),
        command_preview: None,
        shell_capable_preexec: false,
        plugin_id_actor: None,
    };
    assert_eq!(
        PolicyEngine::evaluate_sync(&prot_change_req, &confirm_settings).decision,
        PolicyDecisionKind::Allow
    );

    let close_req = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforeClose,
        source: WriteSource::InteractiveKeyboard,
        target_digest: digest.clone(),
        targets: vec![target],
        payload_hash: PolicyEvaluationRequest::hash_payload(b""),
        payload_bytes: 0,
        paste_scan: None,
        has_running_process: true,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        command_preview: None,
        shell_capable_preexec: false,
        plugin_id_actor: None,
    };
    assert_eq!(
        PolicyEngine::evaluate_sync(&close_req, &confirm_settings).decision,
        PolicyDecisionKind::Confirm
    );

    // 3. Single redaction via `redact_terminal_buffer_for_plugin` preserves accurate count.
    let redacted =
        redact_terminal_buffer_for_plugin("OPENAI_API_KEY=sk-proj-abc1234567890abcdef123456");
    assert!(redacted.redaction_count >= 1);

    // 4. PendingProtectionConfirm preserves PolicyVerdictReason source_label & localized reason.
    let reason = PolicyVerdictReason {
        source_label: "policy-guard".to_owned(),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Confirm,
        reason: "Blocked in production".to_owned(),
        reason_es: Some("Bloqueado en producción".to_owned()),
        code: Some("prod_guard".to_owned()),
        capped_from_deny: false,
    };
    assert_eq!(reason.localized_reason(true), "Bloqueado en producción");
    let now = std::time::Instant::now();
    let pending = PendingProtectionConfirm {
        kind: PendingProtectionKind::PolicyConfirm,
        title: "Confirm".to_owned(),
        summary: "Test".to_owned(),
        reasons: vec![reason.reason.clone()],
        policy_reasons: vec![reason],
        line_count: 1,
        byte_len: 4,
        has_control_chars: false,
        preview: String::new(),
        target_panes: vec![PaneId(99)],
        protected_targets: vec![(PaneId(99), ProtectionOrigin::TabOverride)],
        target_digest: digest,
        token: None,
        action: PendingProtectionAction::ApplyProtectionChange {
            change: ProtectionChangeAction::SetTabOverride {
                tab_id: 10,
                override_mode: ProtectionOverride::Inherit,
                origin_hint: ProtectionOrigin::None,
            },
        },
        session_id: None,
        actor_display: "Human User".to_owned(),
        coverage: edda::execution::ExecutionCoverage::Observed,
        expires_at: now + std::time::Duration::from_secs(120),
        opened_at: now,
        confirm_focused: false,
        human_token: None,
        daemon_confirm_key: None,
    };
    let modal = crate::ui::modals::protection_confirm::build_protection_modal_model(
        &pending,
        None,
        None,
        None,
        vec![],
        crate::i18n::Language::Es,
        now,
    );
    assert_eq!(
        modal.reasons,
        vec![(
            Some("policy-guard".into()),
            "Bloqueado en producción".into()
        )]
    );
}

#[test]
fn gate2_before_close_deny_blocks_even_when_has_running_is_true() {
    use edda::policy::{
        PolicyDecisionKind, PolicyEnforcement, PolicyEngine, PolicyEvaluationRequest,
        PolicyHookKind, PolicyHostSettings, PolicyPluginEvaluator, PolicyPluginVerdict,
        WriteSource,
    };
    use edda::protection::{
        EffectiveProtection, ProtectionOrigin, ProtectionOverride, ProtectionTarget,
        ProtectionTargetDigest,
    };

    struct BeforeCloseEvaluator {
        decision: PolicyDecisionKind,
    }

    impl PolicyPluginEvaluator for BeforeCloseEvaluator {
        fn evaluate_hook(&self, req: &PolicyEvaluationRequest) -> Vec<PolicyPluginVerdict> {
            assert_eq!(req.hook, PolicyHookKind::BeforeClose);
            vec![PolicyPluginVerdict {
                plugin_id: "close-guard".to_owned(),
                plugin_name: "Close Guard".to_owned(),
                enforcement: PolicyEnforcement::Mandatory,
                decision: self.decision,
                reason: Some("Critical production job running".to_owned()),
                code: Some("close_denied".to_owned()),
                timed_out: false,
                failed: false,
            }]
        }
    }

    let prot = EffectiveProtection {
        protected: true,
        origin: ProtectionOrigin::TabOverride,
        override_mode: ProtectionOverride::Protected,
    };
    let target = ProtectionTarget {
        window_id: 1,
        tab_id: 5,
        pane_id: 11,
        protection: prot,
    };
    let close_req = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforeClose,
        source: WriteSource::InteractiveKeyboard,
        target_digest: ProtectionTargetDigest::compute(1, &[target]),
        targets: vec![target],
        payload_hash: PolicyEvaluationRequest::hash_payload(b""),
        payload_bytes: 0,
        paste_scan: None,
        has_running_process: true,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        command_preview: None,
        shell_capable_preexec: false,
        plugin_id_actor: None,
    };
    let settings = PolicyHostSettings {
        confirm_close_protected_running: true,
        ..PolicyHostSettings::default()
    };

    // Host alone asks to confirm closing a protected running terminal.
    assert_eq!(
        PolicyEngine::evaluate_sync(&close_req, &settings).decision,
        PolicyDecisionKind::Confirm
    );

    // When a consented BeforeClose plugin exists, evaluate_with_plugins runs BEFORE
    // opening set_pending_close: Mandatory Deny overrides Confirm and rejects the close.
    let deny_eval = BeforeCloseEvaluator {
        decision: PolicyDecisionKind::Deny,
    };
    let verdict = PolicyEngine::evaluate_with_plugins(&close_req, &settings, Some(&deny_eval));
    assert_eq!(verdict.decision, PolicyDecisionKind::Deny);
    assert_eq!(
        verdict.reasons.last().map(|r| r.reason.as_str()),
        Some("Critical production job running")
    );

    // Also verify protected broadcast opt-in passes explicit_broadcast_opt_in: true so host
    // rule returns Allow (allowing BeforeBroadcast plugins to evaluate instead of host Deny).
    let broadcast_opt_in_req = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforeBroadcast,
        source: WriteSource::Broadcast,
        explicit_broadcast_opt_in: true,
        ..close_req
    };
    assert_eq!(
        PolicyEngine::evaluate_sync(&broadcast_opt_in_req, &settings).decision,
        PolicyDecisionKind::Allow
    );
}

#[test]
fn plugin_write_revalidation_detects_changed_destination_policy_and_expired_grant() {
    let (wake, _rx) = async_channel::bounded(1);
    let mut win = crate::app::PluginBridgeWindow::new(1, wake.clone());
    let session = crate::pty::PtySession::spawn_virtual(
        "mock".into(),
        crate::pty::TerminalSize {
            cols: 80,
            rows: 10,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        Box::new(std::io::sink()),
        wake,
    )
    .unwrap();
    let mut entry = crate::app::BridgePaneEntry {
        scope: Default::default(),
        pane_id: crate::app::PaneId(1),
        tab_id: 1,
        protection: edda::protection::resolve_protection(
            Default::default(),
            Default::default(),
            true,
        ),
        protected_grant: Some(tieline::Grant::permanent(
            tieline::CapabilityScope::ReadWrite,
        )),
        io: session.io_handle(),
    };
    let approved = win.write_stamp(&entry, 1);
    assert!(approved.grant);
    assert_eq!(approved, win.write_stamp(&entry, 1));
    assert_ne!(approved, win.write_stamp(&entry, 2));
    win.protection_epoch += 1;
    assert_ne!(approved, win.write_stamp(&entry, 1));
    win.protection_epoch -= 1;
    entry.tab_id = 2;
    assert_ne!(approved, win.write_stamp(&entry, 1));
    entry.tab_id = 1;
    entry.protected_grant.as_mut().unwrap().expires_at_unix = Some(0);
    assert_ne!(approved, win.write_stamp(&entry, 1));
    assert!(!win.write_stamp(&entry, 1).grant);
}

#[test]
fn m6_protection_confirm_defaults_cancel_and_enforces_cooldown_and_held_guard() {
    use crate::app::shortcuts::{ProtectionConfirmKeyAction, evaluate_protection_confirm_key};

    // 1. Default confirm_focused is false (Cancel): bare Enter MUST NOT confirm.
    assert_eq!(
        evaluate_protection_confirm_key("enter", false, false, std::time::Duration::from_secs(5)),
        ProtectionConfirmKeyAction::Ignore
    );

    // 2. Held Enter MUST be rejected even when Confirm is focused and past cooldown.
    assert_eq!(
        evaluate_protection_confirm_key("enter", true, true, std::time::Duration::from_secs(5)),
        ProtectionConfirmKeyAction::Ignore
    );

    // 3. Rapid <300ms Enter MUST be rejected even when Confirm is focused.
    assert_eq!(
        evaluate_protection_confirm_key(
            "enter",
            false,
            true,
            std::time::Duration::from_millis(299)
        ),
        ProtectionConfirmKeyAction::Ignore
    );

    // 4. Explicit focus movement via Tab / Left / Right and >=300ms Enter confirms.
    assert_eq!(
        evaluate_protection_confirm_key("tab", false, false, std::time::Duration::from_millis(10)),
        ProtectionConfirmKeyAction::FocusConfirm
    );
    assert_eq!(
        evaluate_protection_confirm_key("tab", false, true, std::time::Duration::from_millis(10)),
        ProtectionConfirmKeyAction::FocusCancel
    );
    assert_eq!(
        evaluate_protection_confirm_key(
            "right",
            false,
            false,
            std::time::Duration::from_millis(10)
        ),
        ProtectionConfirmKeyAction::FocusConfirm
    );
    assert_eq!(
        evaluate_protection_confirm_key("left", false, true, std::time::Duration::from_millis(10)),
        ProtectionConfirmKeyAction::FocusCancel
    );
    assert_eq!(
        evaluate_protection_confirm_key(
            "enter",
            false,
            true,
            std::time::Duration::from_millis(300)
        ),
        ProtectionConfirmKeyAction::Confirm
    );

    // 5. Escape ALWAYS cancels immediately regardless of focus or cooldown.
    assert_eq!(
        evaluate_protection_confirm_key("escape", false, true, std::time::Duration::from_millis(0)),
        ProtectionConfirmKeyAction::Cancel
    );
}

#[test]
fn adapter_confirmation_routes_only_to_authenticated_window() {
    use edda::execution::{ExecutionSessionId, ExecutionTarget};
    let (req, verdict) = confirmation_fixture();
    let (tx1, rx1) = async_channel::bounded(1);
    let (tx2, rx2) = async_channel::bounded(1);
    let first = edda::protection::next_global_window_id();
    let second = edda::protection::next_global_window_id();
    crate::app::register_adapter_confirm_sink(first, tx1);
    crate::app::register_adapter_confirm_sink(second, tx2);
    let send = |owner: u64, target: Option<u64>| {
        let mut request = req.clone();
        request.session_id = ExecutionSessionId::new(format!("edda:win:{owner}:pane:1"));
        if let Some(window_id) = target {
            request.targets.push(ExecutionTarget::Pane {
                window_id,
                tab_id: 2,
                pane_id: 1,
                protection: edda::protection::resolve_protection(
                    Default::default(),
                    Default::default(),
                    true,
                ),
            });
        }
        crate::app::dispatch_adapter_confirm_to_ui(crate::app::PendingAdapterConfirmEnvelope {
            request,
            verdict: verdict.clone(),
            pending_id: "fixture".into(),
            eval_policy_rev: 1,
            preview: None,
        })
    };
    send(first, None).unwrap();
    assert!(rx1.try_recv().is_ok());
    assert!(rx2.is_empty());
    assert!(send(first, Some(second)).is_err());
    drop(rx1);
    assert!(send(first, None).is_err());
    assert!(rx2.is_empty());
    send(second, Some(second)).unwrap();
    assert!(rx2.try_recv().is_ok());
}

#[test]
fn target_rules_are_deduplicated_and_include_ungrouped_profiles() {
    use crate::app::PanePolicyScope;
    use edda::execution::ExecutionHookKind::BeforeToolCall;
    let config: EddaConfig = toml::from_str(
        r#"
[[security.policy.rules]]
rule_id = "global"
[[profiles.dev.policy.rules]]
rule_id = "profile"
hooks = ["before_tool_call"]
[[groups.prod.policy.rules]]
rule_id = "group"
decision = "deny"
[[groups.other.policy.rules]]
rule_id = "wrong-group"
"#,
    )
    .unwrap();
    let profile = PanePolicyScope {
        profile: Some("dev".into()),
        group: None,
    };
    let group = PanePolicyScope {
        profile: None,
        group: Some("prod".into()),
    };
    let rules = EddaApp::rules_for_scopes(
        &config,
        BeforeToolCall,
        [profile.clone(), group.clone(), profile.clone(), group],
    );
    assert_eq!(
        rules.iter().map(|r| r.rule_id.as_str()).collect::<Vec<_>>(),
        ["global", "group", "profile"]
    );
    assert_eq!(
        EddaApp::rules_for_scopes(
            &config,
            edda::execution::ExecutionHookKind::BeforeClose,
            [profile]
        )
        .len(),
        1
    );
}

#[test]
fn merging_write_verdicts_keeps_the_stricter_decision_for_each_source() {
    use edda::policy::{PolicyDecisionKind::*, PolicyVerdict};
    let verdict = |decision, host_decision| PolicyVerdict {
        decision,
        host_decision,
        reasons: Vec::new(),
        target_digest: edda::protection::ProtectionTargetDigest::compute(0, &[]),
        payload_hash: String::new(),
        blocked_by_host: false,
    };
    let cases = [Allow, Confirm, Deny];
    let expected = [
        [Allow, Confirm, Deny],
        [Confirm, Confirm, Deny],
        [Deny, Deny, Deny],
    ];
    for (i, a) in cases.into_iter().enumerate() {
        for (j, b) in cases.into_iter().enumerate() {
            let merged = merge_write_verdicts(verdict(a, cases[2 - i]), verdict(b, cases[2 - j]));
            assert_eq!(merged.decision, expected[i][j]);
            assert_eq!(merged.host_decision, expected[2 - i][2 - j]);
        }
    }
}
