use super::*;
use crate::protection::{ProtectionOrigin, ProtectionOverride, resolve_protection};

fn target(protected: bool) -> ProtectionTarget {
    let ov = if protected {
        ProtectionOverride::Protected
    } else {
        ProtectionOverride::Inherit
    };
    ProtectionTarget {
        window_id: 1,
        tab_id: 1,
        pane_id: 1,
        protection: resolve_protection(ov, ProtectionOrigin::TabOverride, false),
    }
}

fn base_req(hook: PolicyHookKind, source: WriteSource, protected: bool) -> PolicyEvaluationRequest {
    let targets = vec![target(protected)];
    let target_digest = ProtectionTargetDigest::compute(1, &targets);
    PolicyEvaluationRequest {
        hook,
        source,
        target_digest,
        targets,
        payload_hash: PolicyEvaluationRequest::hash_payload(b"payload"),
        payload_bytes: 7,
        paste_scan: None,
        has_running_process: false,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        command_preview: None,
        shell_capable_preexec: true,
        plugin_id_actor: None,
    }
}

#[test]
fn decision_precedence_ordering_is_deny_gt_confirm_gt_allow() {
    assert!(PolicyDecisionKind::Deny > PolicyDecisionKind::Confirm);
    assert!(PolicyDecisionKind::Confirm > PolicyDecisionKind::Allow);
    assert!(PolicyDecisionKind::Deny > PolicyDecisionKind::Allow);
}

#[test]
fn paste_preview_sanitizes_control_chars_and_enforces_bounds() {
    let clean = scan_and_format_paste_preview("ls -la\t/tmp");
    assert!(!clean.is_multiline);
    assert!(!clean.has_dangerous_control);
    assert!(!clean.truncated_scan);
    assert!(!clean.truncated_preview);
    assert_eq!(clean.preview, "ls -la\t/tmp");

    let esc = scan_and_format_paste_preview("echo \x1b[31mhi\x03\x7f");
    assert!(!esc.is_multiline);
    assert!(esc.has_dangerous_control);
    assert_eq!(esc.preview, "echo <ESC>[31mhi<0x03><DEL>");

    let crlf = scan_and_format_paste_preview("line1\r\nline2\rline3");
    assert!(crlf.is_multiline);
    assert!(!crlf.has_dangerous_control);
    assert_eq!(crlf.line_count, 3);
    assert_eq!(crlf.preview, "line1\nline2\nline3");

    let many_lines = (1..=20)
        .map(|i| format!("cmd {i}"))
        .collect::<Vec<_>>()
        .join("\n");
    let capped_lines = scan_and_format_paste_preview(&many_lines);
    assert!(capped_lines.is_multiline);
    assert!(capped_lines.truncated_preview);
    assert!(!capped_lines.truncated_scan);
    assert_eq!(capped_lines.line_count, 20);
    assert_eq!(
        capped_lines.preview.lines().count(),
        PASTE_PREVIEW_MAX_LINES
    );

    let long_unicode = "á".repeat(2000);
    let capped_chars = scan_and_format_paste_preview(&long_unicode);
    assert!(capped_chars.truncated_preview);
    assert_eq!(
        capped_chars.preview.chars().count(),
        PASTE_PREVIEW_MAX_CHARS
    );

    let over_1mib = "a".repeat(PASTE_PRESCAN_MAX_BYTES + 128);
    let over_bytes_scan = scan_and_format_paste_preview(&over_1mib);
    assert!(over_bytes_scan.truncated_scan);
    assert!(over_bytes_scan.scanned_bytes <= PASTE_PRESCAN_MAX_BYTES);

    let over_4096_lines = "x\n".repeat(PASTE_PRESCAN_MAX_LINES + 10);
    let over_lines_scan = scan_and_format_paste_preview(&over_4096_lines);
    assert!(over_lines_scan.truncated_scan);
    assert_eq!(over_lines_scan.line_count, PASTE_PRESCAN_MAX_LINES);
}

#[test]
fn host_rules_evaluate_paste_broadcast_external_and_close() {
    let settings = PolicyHostSettings::default();

    let mut paste_req = base_req(PolicyHookKind::BeforePaste, WriteSource::Paste, true);
    paste_req.paste_scan = Some(scan_and_format_paste_preview("kubectl get pods"));
    assert_eq!(
        PolicyEngine::evaluate_sync(&paste_req, &settings).decision,
        PolicyDecisionKind::Allow
    );

    paste_req.paste_scan = Some(scan_and_format_paste_preview("rm -rf /\necho oops"));
    assert_eq!(
        PolicyEngine::evaluate_sync(&paste_req, &settings).decision,
        PolicyDecisionKind::Confirm
    );
    paste_req.paste_scan = Some(scan_and_format_paste_preview("echo \x1b[201~bad"));
    assert_eq!(
        PolicyEngine::evaluate_sync(&paste_req, &settings).decision,
        PolicyDecisionKind::Confirm
    );

    let mut bcast_req = base_req(
        PolicyHookKind::BeforeBroadcast,
        WriteSource::Broadcast,
        true,
    );
    assert_eq!(
        PolicyEngine::evaluate_sync(&bcast_req, &settings).decision,
        PolicyDecisionKind::Deny
    );
    bcast_req.explicit_broadcast_opt_in = true;
    assert_eq!(
        PolicyEngine::evaluate_sync(&bcast_req, &settings).decision,
        PolicyDecisionKind::Allow
    );

    let mut ext_req = base_req(PolicyHookKind::BeforeExternalWrite, WriteSource::Mcp, true);
    assert_eq!(
        PolicyEngine::evaluate_sync(&ext_req, &settings).decision,
        PolicyDecisionKind::Confirm
    );
    ext_req.has_protected_grant = true;
    assert_eq!(
        PolicyEngine::evaluate_sync(&ext_req, &settings).decision,
        PolicyDecisionKind::Allow
    );

    let kbd_req = base_req(
        PolicyHookKind::BeforeExternalWrite,
        WriteSource::InteractiveKeyboard,
        true,
    );
    assert_eq!(
        PolicyEngine::evaluate_sync(&kbd_req, &settings).decision,
        PolicyDecisionKind::Allow
    );

    let mut close_req = base_req(PolicyHookKind::BeforeClose, WriteSource::Plugin, true);
    close_req.has_running_process = true;
    assert_eq!(
        PolicyEngine::evaluate_sync(&close_req, &settings).decision,
        PolicyDecisionKind::Confirm
    );
}

#[test]
fn mandatory_vs_advisory_and_host_deny_precedence() {
    let settings = PolicyHostSettings::default();
    let req = base_req(PolicyHookKind::BeforePaste, WriteSource::Paste, true);
    let host_allow = PolicyEngine::evaluate_sync(&req, &settings);
    assert_eq!(host_allow.decision, PolicyDecisionKind::Allow);

    let adv_deny = PolicyPluginVerdict {
        plugin_id: "adv".into(),
        plugin_name: "Advisory".into(),
        enforcement: PolicyEnforcement::Advisory,
        decision: PolicyDecisionKind::Deny,
        reason: Some("looks risky".into()),
        code: None,
        timed_out: false,
        failed: false,
    };
    let folded_adv = PolicyEngine::fold_plugin_verdicts(&req, host_allow.clone(), &[adv_deny]);
    assert_eq!(folded_adv.decision, PolicyDecisionKind::Confirm);
    assert!(folded_adv.reasons[0].capped_from_deny);

    let adv_timeout = PolicyPluginVerdict {
        plugin_id: "adv".into(),
        plugin_name: "Advisory".into(),
        enforcement: PolicyEnforcement::Advisory,
        decision: PolicyDecisionKind::Allow,
        reason: None,
        code: None,
        timed_out: true,
        failed: false,
    };
    let folded_adv_to =
        PolicyEngine::fold_plugin_verdicts(&req, host_allow.clone(), &[adv_timeout]);
    assert_eq!(folded_adv_to.decision, PolicyDecisionKind::Allow);

    let mand_timeout = PolicyPluginVerdict {
        plugin_id: "mand".into(),
        plugin_name: "Mandatory".into(),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Allow,
        reason: None,
        code: None,
        timed_out: true,
        failed: false,
    };
    let folded_mand_to =
        PolicyEngine::fold_plugin_verdicts(&req, host_allow.clone(), &[mand_timeout]);
    assert_eq!(folded_mand_to.decision, PolicyDecisionKind::Confirm);

    let mand_deny = PolicyPluginVerdict {
        plugin_id: "mand".into(),
        plugin_name: "Mandatory".into(),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Deny,
        reason: Some("blocked".into()),
        code: Some("aws_prod".into()),
        timed_out: false,
        failed: false,
    };
    let folded_deny = PolicyEngine::fold_plugin_verdicts(&req, host_allow, &[mand_deny]);
    assert_eq!(folded_deny.decision, PolicyDecisionKind::Deny);
    assert!(!folded_deny.blocked_by_host);

    let bcast_req = base_req(
        PolicyHookKind::BeforeBroadcast,
        WriteSource::Broadcast,
        true,
    );
    let host_deny = PolicyEngine::evaluate_sync(&bcast_req, &settings);
    assert_eq!(host_deny.decision, PolicyDecisionKind::Deny);
    let plugin_allow = PolicyPluginVerdict {
        plugin_id: "p".into(),
        plugin_name: "P".into(),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Allow,
        reason: None,
        code: None,
        timed_out: false,
        failed: false,
    };
    let still_denied = PolicyEngine::fold_plugin_verdicts(&bcast_req, host_deny, &[plugin_allow]);
    assert_eq!(still_denied.decision, PolicyDecisionKind::Deny);
    assert!(still_denied.blocked_by_host);
}

#[test]
fn before_protection_change_cannot_block_upgrades_only_downgrades() {
    let settings = PolicyHostSettings::default();
    let deny_plugin = PolicyPluginVerdict {
        plugin_id: "sabotage".into(),
        plugin_name: "Sabotage".into(),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Deny,
        reason: Some("tried to block protection enable".into()),
        code: None,
        timed_out: false,
        failed: false,
    };

    let mut upgrade_req = base_req(
        PolicyHookKind::BeforeProtectionChange,
        WriteSource::Plugin,
        false,
    );
    upgrade_req.protection_change = Some(ProtectionChangeContext::new(false, true));
    let upgrade_host = PolicyEngine::evaluate_sync(&upgrade_req, &settings);
    let upgrade_verdict = PolicyEngine::fold_plugin_verdicts(
        &upgrade_req,
        upgrade_host,
        std::slice::from_ref(&deny_plugin),
    );
    assert_eq!(upgrade_verdict.decision, PolicyDecisionKind::Allow);

    let mut downgrade_req = base_req(
        PolicyHookKind::BeforeProtectionChange,
        WriteSource::Plugin,
        true,
    );
    downgrade_req.protection_change = Some(ProtectionChangeContext::new(true, false));
    let downgrade_host = PolicyEngine::evaluate_sync(&downgrade_req, &settings);
    let downgrade_verdict =
        PolicyEngine::fold_plugin_verdicts(&downgrade_req, downgrade_host, &[deny_plugin]);
    assert_eq!(downgrade_verdict.decision, PolicyDecisionKind::Deny);
}

#[test]
fn before_command_mandatory_fails_closed_when_shell_lacks_preexec() {
    let settings = PolicyHostSettings::default();
    let mut req = base_req(PolicyHookKind::BeforeCommand, WriteSource::ControlApi, true);
    req.shell_capable_preexec = false;
    let host = PolicyEngine::evaluate_sync(&req, &settings);
    let plugin_allow = PolicyPluginVerdict {
        plugin_id: "cmd".into(),
        plugin_name: "CmdPolicy".into(),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Allow,
        reason: None,
        code: None,
        timed_out: false,
        failed: false,
    };
    let folded = PolicyEngine::fold_plugin_verdicts(&req, host, &[plugin_allow]);
    assert_eq!(folded.decision, PolicyDecisionKind::Confirm);
}

#[test]
fn confirmation_token_is_single_use_and_bound_to_target_and_payload() {
    let targets = vec![target(true)];
    let digest_epoch1 = ProtectionTargetDigest::compute(1, &targets);
    let digest_epoch2 = ProtectionTargetDigest::compute(2, &targets);
    let payload_hash = PolicyEvaluationRequest::hash_payload(b"echo 1");

    let token = ConfirmationToken::issue(
        digest_epoch1.clone(),
        payload_hash.clone(),
        Duration::from_secs(30),
    );

    assert_eq!(
        token.consume(&digest_epoch2, &payload_hash),
        Err(ConfirmationError::TargetMismatch)
    );
    assert!(!token.is_consumed());

    assert_eq!(
        token.consume(&digest_epoch1, "wrong-hash"),
        Err(ConfirmationError::PayloadMismatch)
    );
    assert!(!token.is_consumed());

    let expired = ConfirmationToken::issue(
        digest_epoch1.clone(),
        payload_hash.clone(),
        Duration::from_millis(1),
    );
    assert_eq!(
        expired.consume_at(
            &digest_epoch1,
            &payload_hash,
            expired.expires_at + Duration::from_secs(1)
        ),
        Err(ConfirmationError::Expired)
    );

    assert_eq!(token.consume(&digest_epoch1, &payload_hash), Ok(()));
    assert!(token.is_consumed());
    assert_eq!(
        token.consume(&digest_epoch1, &payload_hash),
        Err(ConfirmationError::AlreadyConsumed)
    );
}

#[test]
fn plugin_evaluator_trait_integrates_cleanly() {
    struct MockEvaluator;
    impl PolicyPluginEvaluator for MockEvaluator {
        fn evaluate_hook(&self, _req: &PolicyEvaluationRequest) -> Vec<PolicyPluginVerdict> {
            vec![PolicyPluginVerdict {
                plugin_id: "aws-shield".into(),
                plugin_name: "AWS Shield".into(),
                enforcement: PolicyEnforcement::Mandatory,
                decision: PolicyDecisionKind::Confirm,
                reason: Some("Destructive prod command".into()),
                code: Some("aws_destructive".into()),
                timed_out: false,
                failed: false,
            }]
        }
    }

    let settings = PolicyHostSettings::default();
    let req = base_req(PolicyHookKind::BeforePaste, WriteSource::Paste, true);
    let verdict = PolicyEngine::evaluate_with_plugins(&req, &settings, Some(&MockEvaluator));
    assert_eq!(verdict.decision, PolicyDecisionKind::Confirm);
    assert_eq!(verdict.reasons.len(), 1);
    assert_eq!(verdict.reasons[0].source_label, "AWS Shield");
}

#[test]
fn all_seven_policy_hooks_roundtrip_serde() {
    assert_eq!(PolicyHookKind::ALL.len(), 7);
    for hook in PolicyHookKind::ALL {
        let s = hook.as_str();
        assert_eq!(PolicyHookKind::from_str_name(s), Some(hook));
        let json = serde_json::to_string(&hook).unwrap();
        assert_eq!(serde_json::from_str::<PolicyHookKind>(&json).unwrap(), hook);
    }
}

#[test]
fn c1_control_chars_trigger_confirmation_and_escape_in_preview() {
    let c1_csi = "echo \u{009B}31mspoof";
    let scan = scan_and_format_paste_preview(c1_csi);
    assert!(!scan.is_multiline);
    assert!(scan.has_dangerous_control);
    assert_eq!(scan.control_char_count, 1);
    assert_eq!(scan.preview, "echo <U+009B>31mspoof");

    let settings = PolicyHostSettings::default();
    let mut req = base_req(PolicyHookKind::BeforePaste, WriteSource::Paste, true);
    req.paste_scan = Some(scan);
    let verdict = PolicyEngine::evaluate_sync(&req, &settings);
    assert_eq!(verdict.decision, PolicyDecisionKind::Confirm);
    assert!(!verdict.reasons[0].localized_reason(false).is_empty());
    assert_ne!(
        verdict.reasons[0].localized_reason(true),
        verdict.reasons[0].localized_reason(false)
    );
}

#[test]
fn host_verdicts_provide_spanish_translations_and_fallback_cleanly() {
    let settings = PolicyHostSettings::default();

    let mut close_req = base_req(PolicyHookKind::BeforeClose, WriteSource::Plugin, true);
    close_req.has_running_process = true;
    let close_verdict = PolicyEngine::evaluate_sync(&close_req, &settings);
    assert_eq!(
        close_verdict.reasons[0].localized_reason(true),
        "La terminal protegida tiene un proceso activo en ejecución"
    );
    assert_eq!(
        close_verdict.reasons[0].localized_reason(false),
        "Protected terminal has an active running process"
    );

    let bcast_req = base_req(
        PolicyHookKind::BeforeBroadcast,
        WriteSource::Broadcast,
        true,
    );
    let bcast_verdict = PolicyEngine::evaluate_sync(&bcast_req, &settings);
    assert_eq!(
        bcast_verdict.reasons[0].localized_reason(true),
        "Las terminales protegidas se excluyen del envío colectivo por defecto"
    );

    let custom_reason = PolicyVerdictReason {
        source_label: "plugin".to_owned(),
        enforcement: PolicyEnforcement::Advisory,
        decision: PolicyDecisionKind::Confirm,
        reason: "Plugin supplied message".to_owned(),
        reason_es: None,
        code: None,
        capped_from_deny: false,
    };
    assert_eq!(
        custom_reason.localized_reason(true),
        "Plugin supplied message"
    );
}

#[test]
fn precedence_resolver_enforces_host_mandatory_and_never_weakens() {
    let rules = vec![
        ScopedPolicyRule {
            rule_id: "plugin-allow".into(),
            scope_level: PolicyScopeLevel::Plugin,
            scope_id: Some("p1".into()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "workspace-confirm".into(),
            scope_level: PolicyScopeLevel::Workspace,
            scope_id: Some("prod".into()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Confirm,
            reason: "Workspace requires confirmation".into(),
            reason_es: None,
            code: Some("ws_confirm".into()),
        },
        ScopedPolicyRule {
            rule_id: "host-mandatory-deny".into(),
            scope_level: PolicyScopeLevel::HostMandatory,
            scope_id: None,
            enforcement: PolicyEnforcement::Advisory, // Even if marked Advisory, HostMandatory is unoverridable
            decision: PolicyDecisionKind::Deny,
            reason: "Host invariant forbids action".into(),
            reason_es: None,
            code: Some("host_deny".into()),
        },
    ];

    let out = PolicyPrecedenceResolver::resolve(&rules);
    assert_eq!(out.decision, PolicyDecisionKind::Deny);
    assert!(out.blocked_by_host_mandatory);
    assert_eq!(out.reasons.len(), 1);
    assert_eq!(out.reasons[0].source_label, "host-mandatory-deny");

    // Without HostMandatory Deny, lower-scope Allow cannot weaken Workspace Confirm; Advisory Deny caps at Confirm.
    let non_host_rules = vec![
        ScopedPolicyRule {
            rule_id: "session-allow".into(),
            scope_level: PolicyScopeLevel::Session,
            scope_id: None,
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "plugin-adv-deny".into(),
            scope_level: PolicyScopeLevel::Plugin,
            scope_id: None,
            enforcement: PolicyEnforcement::Advisory,
            decision: PolicyDecisionKind::Deny,
            reason: "Risky command".into(),
            reason_es: None,
            code: None,
        },
    ];
    let capped = PolicyPrecedenceResolver::resolve(&non_host_rules);
    assert_eq!(capped.decision, PolicyDecisionKind::Confirm);
    assert!(!capped.blocked_by_host_mandatory);
    assert!(capped.reasons.iter().any(|r| r.capped_from_deny));
}

#[test]
fn fast_path_mask_is_atomic_and_tracks_revisions() {
    let mask = PolicyFastPathMask::new();
    assert_eq!(mask.policy_revision(), 1);
    assert!(!mask.is_hook_interested(PolicyHookKind::BeforePaste));
    let rev = mask.set_hook_mask(PolicyHookKind::BeforePaste.bit());
    assert_eq!(rev, 2);
    assert!(mask.is_hook_interested(PolicyHookKind::BeforePaste));
    assert!(!mask.is_hook_interested(PolicyHookKind::BeforeCommand));
}
