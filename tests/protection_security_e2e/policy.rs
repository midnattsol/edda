use super::*;

#[test]
fn policy_engine_all_hooks_precedence_fail_closed_and_confirmation_tokens() {
    let prot_target = make_target(1, 1, 1, true);
    let unprot_target = make_target(1, 2, 2, false);
    let default_settings = PolicyHostSettings::default();

    // Verify all 7 hooks are covered in PolicyHookKind::ALL and roundtrip string names.
    assert_eq!(PolicyHookKind::ALL.len(), 7);
    for hook in PolicyHookKind::ALL {
        assert_eq!(PolicyHookKind::from_str_name(hook.as_str()), Some(hook));
    }

    // 1. BeforePaste: multiline or control chars on protected target -> Confirm.
    let mut paste_req = make_policy_request(PolicyHookKind::BeforePaste, vec![prot_target]);
    paste_req.source = WriteSource::Paste;
    paste_req.paste_scan = Some(scan_and_format_paste_preview("line1\nline2"));
    assert_eq!(
        PolicyEngine::evaluate_sync(&paste_req, &default_settings).decision,
        PolicyDecisionKind::Confirm
    );

    // 2. BeforeBroadcast: protected target excluded by default -> Host Deny (unoverridable).
    let broadcast_req = make_policy_request(PolicyHookKind::BeforeBroadcast, vec![prot_target]);
    let allow_eval = StubEvaluator::new(vec![plugin_verdict(
        "allow_all",
        PolicyEnforcement::Mandatory,
        PolicyDecisionKind::Allow,
        false,
        false,
    )]);
    let broadcast_verdict =
        PolicyEngine::evaluate_with_plugins(&broadcast_req, &default_settings, Some(&allow_eval));
    assert_eq!(broadcast_verdict.decision, PolicyDecisionKind::Deny);
    assert!(broadcast_verdict.blocked_by_host);
    assert!(!allow_eval.was_called());
    let broadcast_reason = &broadcast_verdict.reasons[0];
    let en_reason = broadcast_reason.localized_reason(false);
    let es_reason = broadcast_reason.localized_reason(true);
    assert!(!en_reason.is_empty() && !es_reason.is_empty());
    assert_ne!(en_reason, es_reason);

    // 3. BeforeAgentWrite & 4. BeforeExternalWrite: Confirm by default, Deny under Deny policy,
    //    exempt for InteractiveKeyboard.
    for hook in [
        PolicyHookKind::BeforeAgentWrite,
        PolicyHookKind::BeforeExternalWrite,
    ] {
        let mut req = make_policy_request(hook, vec![prot_target]);
        req.source = WriteSource::Mcp;
        assert_eq!(
            PolicyEngine::evaluate_sync(&req, &default_settings).decision,
            PolicyDecisionKind::Confirm
        );
        let deny_settings = PolicyHostSettings {
            external_write_policy: ExternalWritePolicy::Deny,
            ..default_settings
        };
        let denied = PolicyEngine::evaluate_sync(&req, &deny_settings);
        assert_eq!(denied.decision, PolicyDecisionKind::Deny);
        assert!(denied.blocked_by_host);

        req.source = WriteSource::InteractiveKeyboard;
        assert_eq!(
            PolicyEngine::evaluate_sync(&req, &deny_settings).decision,
            PolicyDecisionKind::Allow
        );
    }

    // 5. BeforeClose: running process on protected target -> Confirm; idle -> Allow.
    let mut close_req = make_policy_request(PolicyHookKind::BeforeClose, vec![prot_target]);
    assert_eq!(
        PolicyEngine::evaluate_sync(&close_req, &default_settings).decision,
        PolicyDecisionKind::Allow
    );
    close_req.has_running_process = true;
    assert_eq!(
        PolicyEngine::evaluate_sync(&close_req, &default_settings).decision,
        PolicyDecisionKind::Confirm
    );

    // 6. BeforeProtectionChange: upgrade cannot be blocked by plugins; downgrade IS evaluated.
    let deny_eval = StubEvaluator::new(vec![plugin_verdict(
        "blocker",
        PolicyEnforcement::Mandatory,
        PolicyDecisionKind::Deny,
        false,
        false,
    )]);
    let mut upgrade_req =
        make_policy_request(PolicyHookKind::BeforeProtectionChange, vec![unprot_target]);
    upgrade_req.protection_change = Some(ProtectionChangeContext::new(false, true));
    let upgrade_verdict =
        PolicyEngine::evaluate_with_plugins(&upgrade_req, &default_settings, Some(&deny_eval));
    assert_eq!(upgrade_verdict.decision, PolicyDecisionKind::Allow);
    assert!(!deny_eval.was_called());

    let mut downgrade_req =
        make_policy_request(PolicyHookKind::BeforeProtectionChange, vec![prot_target]);
    downgrade_req.protection_change = Some(ProtectionChangeContext::new(true, false));
    let downgrade_verdict =
        PolicyEngine::evaluate_with_plugins(&downgrade_req, &default_settings, Some(&deny_eval));
    assert_eq!(downgrade_verdict.decision, PolicyDecisionKind::Deny);
    assert!(deny_eval.was_called());

    // 7. BeforeCommand: Mandatory Allow with shell_capable_preexec == false fails closed to Confirm.
    let mut cmd_req = make_policy_request(PolicyHookKind::BeforeCommand, vec![prot_target]);
    cmd_req.shell_capable_preexec = false;
    let cmd_verdict =
        PolicyEngine::evaluate_with_plugins(&cmd_req, &default_settings, Some(&allow_eval));
    assert_eq!(cmd_verdict.decision, PolicyDecisionKind::Confirm);
    assert!(
        cmd_verdict
            .reasons
            .iter()
            .any(|r| r.code.as_deref() == Some("shell_preexec_unsupported"))
    );

    // Precedence & Enforcement folding:
    // - Advisory Deny is capped at Confirm (`capped_from_deny == true`).
    // - Advisory failure degrades cleanly to Allow.
    // - Mandatory failure / timeout fails closed to Confirm.
    // - Mandatory Deny beats everything (DENY > CONFIRM > ALLOW).
    let base_req = make_policy_request(PolicyHookKind::BeforeCommand, vec![unprot_target]);
    let adv_deny_eval = StubEvaluator::new(vec![
        plugin_verdict(
            "adv_deny",
            PolicyEnforcement::Advisory,
            PolicyDecisionKind::Deny,
            false,
            false,
        ),
        plugin_verdict(
            "adv_fail",
            PolicyEnforcement::Advisory,
            PolicyDecisionKind::Allow,
            false,
            true,
        ),
    ]);
    let adv_verdict =
        PolicyEngine::evaluate_with_plugins(&base_req, &default_settings, Some(&adv_deny_eval));
    assert_eq!(adv_verdict.decision, PolicyDecisionKind::Confirm);
    assert!(adv_verdict.reasons.iter().any(|r| r.capped_from_deny));
    assert!(
        adv_verdict
            .reasons
            .iter()
            .any(|r| r.code.as_deref() == Some("advisory_policy_degraded"))
    );

    let mand_fail_eval = StubEvaluator::new(vec![plugin_verdict(
        "mand_timeout",
        PolicyEnforcement::Mandatory,
        PolicyDecisionKind::Allow,
        true,
        false,
    )]);
    let mand_fail_verdict =
        PolicyEngine::evaluate_with_plugins(&base_req, &default_settings, Some(&mand_fail_eval));
    assert_eq!(mand_fail_verdict.decision, PolicyDecisionKind::Confirm);

    let mixed_eval = StubEvaluator::new(vec![
        plugin_verdict(
            "allow",
            PolicyEnforcement::Mandatory,
            PolicyDecisionKind::Allow,
            false,
            false,
        ),
        plugin_verdict(
            "confirm",
            PolicyEnforcement::Mandatory,
            PolicyDecisionKind::Confirm,
            false,
            false,
        ),
        plugin_verdict(
            "deny",
            PolicyEnforcement::Mandatory,
            PolicyDecisionKind::Deny,
            false,
            false,
        ),
    ]);
    let mixed_verdict =
        PolicyEngine::evaluate_with_plugins(&base_req, &default_settings, Some(&mixed_eval));
    assert_eq!(mixed_verdict.decision, PolicyDecisionKind::Deny);
    let plugin_only_reason = mixed_verdict
        .reasons
        .iter()
        .find(|r| r.source_label == "deny")
        .expect("plugin deny reason");
    assert_eq!(
        plugin_only_reason.localized_reason(true),
        plugin_only_reason.localized_reason(false)
    );

    // ConfirmationToken: single-use, target_digest/epoch + payload_hash binding, expiry, concurrent replay.
    let digest_e1 = ProtectionTargetDigest::compute(1, &[prot_target]);
    let digest_e2 = ProtectionTargetDigest::compute(2, &[prot_target]);
    let payload_a = PolicyEvaluationRequest::hash_payload(b"payload-a");
    let payload_b = PolicyEvaluationRequest::hash_payload(b"payload-b");

    let tok = ConfirmationToken::issue(
        digest_e1.clone(),
        payload_a.clone(),
        Duration::from_secs(30),
    );
    assert_eq!(
        tok.consume(&digest_e2, &payload_a),
        Err(ConfirmationError::TargetMismatch)
    );
    assert_eq!(
        tok.consume(&digest_e1, &payload_b),
        Err(ConfirmationError::PayloadMismatch)
    );
    assert!(!tok.is_consumed());

    // Multi-thread race: exactly one consumer succeeds, all others see AlreadyConsumed.
    let shared_tok = Arc::new(tok);
    let barrier = Arc::new(Barrier::new(8));
    let outcomes: Vec<_> = thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let t = Arc::clone(&shared_tok);
                let b = Arc::clone(&barrier);
                let d = digest_e1.clone();
                let p = payload_a.clone();
                scope.spawn(move || {
                    b.wait();
                    t.consume(&d, &p)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("join token consumer"))
            .collect()
    });
    assert_eq!(outcomes.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        outcomes
            .iter()
            .filter(|r| **r == Err(ConfirmationError::AlreadyConsumed))
            .count(),
        7
    );
    assert!(shared_tok.is_consumed());

    let expired_tok =
        ConfirmationToken::issue(digest_e1.clone(), payload_a.clone(), Duration::ZERO);
    thread::sleep(Duration::from_millis(2));
    assert_eq!(
        expired_tok.consume(&digest_e1, &payload_a),
        Err(ConfirmationError::Expired)
    );
}

#[test]
fn paste_scan_handles_newlines_escape_spoofing_controls_and_bounds() {
    let settings = PolicyHostSettings::default();

    // Newline variants: \n, \r, \r\n (CRLF counted as 1 line break).
    for (sample, expected_lines) in [("a\nb", 2), ("a\rb", 2), ("a\r\nb\r\nc", 3)] {
        let scan = scan_and_format_paste_preview(sample);
        assert!(scan.is_multiline);
        assert_eq!(scan.line_count, expected_lines);
        assert!(!scan.has_dangerous_control);
        assert!(scan.requires_host_confirmation(true, &settings));
    }

    // Single-line dangerous controls (\x1b, \x7f, C0 like \x07) are escaped to prevent spoofing.
    let single_esc = scan_and_format_paste_preview("echo \x1b[31mred\x07\x7f");
    assert!(!single_esc.is_multiline);
    assert!(single_esc.has_dangerous_control);
    assert!(single_esc.requires_host_confirmation(true, &settings));
    assert!(!single_esc.preview.contains('\x1b'));
    assert!(!single_esc.preview.contains('\x07'));
    assert!(!single_esc.preview.contains('\x7f'));
    assert!(single_esc.preview.contains("<ESC>[31mred<0x07><DEL>"));

    // C1 CSI (\u{009B}) is detected as dangerous control and escaped to <U+009B>.
    let c1_csi = scan_and_format_paste_preview("echo \u{009B}31mcsi");
    assert!(!c1_csi.is_multiline);
    assert!(c1_csi.has_dangerous_control);
    assert_eq!(c1_csi.control_char_count, 1);
    assert!(c1_csi.requires_host_confirmation(true, &settings));
    assert!(!c1_csi.preview.contains('\u{009B}'));
    assert!(c1_csi.preview.contains("<U+009B>"));

    // Plain single-line with tab is safe and does not prompt on protected terminal.
    let safe_tab = scan_and_format_paste_preview("echo\tok");
    assert!(!safe_tab.is_multiline);
    assert!(!safe_tab.has_dangerous_control);
    assert!(!safe_tab.requires_host_confirmation(true, &settings));
    assert_eq!(safe_tab.preview, "echo\tok");

    // 1 MiB byte bound (with multibyte UTF-8 boundary) sets truncated_scan.
    let mut big_bytes = "a".repeat(PASTE_PRESCAN_MAX_BYTES - 1);
    big_bytes.push('é'); // 2 bytes, crosses 1 MiB boundary cleanly
    big_bytes.push_str("tail");
    let big_scan = scan_and_format_paste_preview(&big_bytes);
    assert!(big_scan.truncated_scan);
    assert!(big_scan.scanned_bytes <= PASTE_PRESCAN_MAX_BYTES);
    assert!(big_scan.truncated_preview);
    assert!(big_scan.preview.chars().count() <= PASTE_PREVIEW_MAX_CHARS);

    // 4096-line bound sets truncated_scan, preview capped at 12 lines.
    let many_lines = "x\n".repeat(PASTE_PRESCAN_MAX_LINES + 25);
    let lines_scan = scan_and_format_paste_preview(&many_lines);
    assert!(lines_scan.truncated_scan);
    assert_eq!(lines_scan.line_count, PASTE_PRESCAN_MAX_LINES);
    assert!(lines_scan.truncated_preview);
    assert_eq!(lines_scan.preview.lines().count(), PASTE_PREVIEW_MAX_LINES);
}

#[test]
fn secret_shield_redacts_bare_sts_asia_and_hyphenated_json_keys() {
    let (asia_redacted, asia_count) = redact_secrets("ASIAIOSFODNN7EXAMPLE");
    assert_eq!(asia_count, 1);
    assert_eq!(asia_redacted, "[REDACTED_AWS_KEY]");

    let json_sample = r#"{"aws-secret-key":"supersecretvalue","public-id":"ok"}"#;
    let (json_redacted, json_count) = redact_secrets(json_sample);
    assert!(json_count >= 1);
    assert!(!json_redacted.contains("supersecretvalue"));
    assert!(json_redacted.contains(r#""aws-secret-key":"[REDACTED]""#));
    assert!(json_redacted.contains(r#""public-id":"ok""#));
}
