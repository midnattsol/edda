use std::time::Duration;

use edda::execution::{CoverageDomain, ExecutionSessionId, SessionCoverageSnapshot};
use edda::policy::{PolicyDecisionKind, PolicyEnforcement, PolicyVerdictReason};
use edda::protection::{ProtectionOrigin, ProtectionTargetDigest};

use super::*;

fn sample_pending(now: Instant) -> PendingProtectionConfirm {
    PendingProtectionConfirm {
        kind: PendingProtectionKind::PasteConfirm,
        title: "Confirm write".into(),
        summary: "Target pane is protected".into(),
        actor_display: "agent-alpha".into(),
        session_id: Some(ExecutionSessionId::new("edda:win:1:pane:7")),
        coverage: ExecutionCoverage::Observed,
        target_digest: ProtectionTargetDigest {
            epoch: 3,
            target_count: 1,
            sha256_hex: "abcdef1234567890".into(),
        },
        token: None,
        opened_at: now - Duration::from_millis(500),
        expires_at: now + Duration::from_secs(60),
        confirm_focused: false,
        human_token: None,
        has_control_chars: false,
        reasons: Vec::new(),
        policy_reasons: vec![PolicyVerdictReason {
            source_label: "aws-shield".into(),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Confirm,
            reason: "Production AWS command requires confirmation".into(),
            reason_es: Some("Comando AWS en producción requiere confirmación".into()),
            code: Some("aws.prod".into()),
            capped_from_deny: false,
        }],
        preview: "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
        line_count: 1,
        byte_len: 62,
        target_panes: vec![PaneId(7)],
        protected_targets: vec![(PaneId(7), ProtectionOrigin::WorkspaceRule)],
        action: PendingProtectionAction::MissionControlStop {
            panes: vec![PaneId(7)],
            include_protected: true,
        },
        daemon_confirm_key: None,
    }
}

fn sample_display(decision: ExecutionDecision) -> ConfirmationDisplayMetadata {
    let mut snap = SessionCoverageSnapshot::default();
    let _ = snap.update(
        CoverageDomain::CommandExec,
        ExecutionCoverage::Cooperative,
        "adapter",
    );
    let _ = snap.update(
        CoverageDomain::ToolCall,
        ExecutionCoverage::Cooperative,
        "adapter",
    );
    let _ = snap.update(
        CoverageDomain::FileSystem,
        ExecutionCoverage::Unavailable,
        "no landlock",
    );
    let breakdown = edda::execution::aggregate_coverage_headline(&snap);
    ConfirmationDisplayMetadata {
        actor_display: "claude-agent".into(),
        host_app_id: "edda".into(),
        adapter_id: Some("claude-code".into()),
        profile_id: Some("prod-aws".into()),
        session_id: "edda:win:1:pane:7".into(),
        hook: ExecutionHookKind::BeforeCommand,
        action: ExecutionAction::ShellCommand,
        target_summaries: vec!["win:1:tab:2:pane:7 (protected=true)".into()],
        triggering_plugins: vec!["aws-shield".into()],
        reasons: vec![PolicyVerdictReason {
            source_label: "aws-shield".into(),
            enforcement: PolicyEnforcement::Mandatory,
            decision: if decision == ExecutionDecision::Deny {
                PolicyDecisionKind::Deny
            } else {
                PolicyDecisionKind::Confirm
            },
            reason: "Production deploy blocked or gated".into(),
            reason_es: Some("Despliegue a producción bloqueado o restringido".into()),
            code: Some("aws.prod".into()),
            capped_from_deny: false,
        }],
        decision,
        can_authorize: decision == ExecutionDecision::Confirm,
        coverage: breakdown.headline,
        coverage_breakdown: Some(breakdown),
        redacted_preview: Some("AWS_SECRET_ACCESS_KEY=[REDACTED:aws_secret]".into()),
        policy_epoch: 9,
        target_digest_hex: "1122334455667788".into(),
    }
}

#[test]
fn paste_explanation_matches_the_actual_input() {
    let mut pending = sample_pending(Instant::now());
    assert_eq!(paste_explanation(&pending, Language::Es), None);
    pending.line_count = 2;
    for lang in [Language::Es, Language::En] {
        let s = strings(lang);
        assert_eq!(
            paste_explanation(&pending, lang),
            Some(s.prot_paste_multiline)
        );
        pending.has_control_chars = true;
        assert_eq!(
            paste_explanation(&pending, lang),
            Some(s.prot_paste_control)
        );
        pending.has_control_chars = false;
    }
    pending.byte_len = edda::policy::PASTE_PRESCAN_MAX_BYTES + 1;
    assert_eq!(
        paste_explanation(&pending, Language::Es),
        Some(strings(Language::Es).prot_paste_limit)
    );
}

#[test]
fn cancel_is_primary_and_focused_by_default() {
    assert!(is_cancel_focused(false));
    assert!(!is_cancel_focused(true));
}

#[test]
fn weak_coverage_warns_honestly_while_enforced_and_cooperative_do_not() {
    assert!(!should_warn_weak_coverage(ExecutionCoverage::Enforced));
    assert!(!should_warn_weak_coverage(ExecutionCoverage::Cooperative));
    for weak in [
        ExecutionCoverage::Observed,
        ExecutionCoverage::Degraded,
        ExecutionCoverage::Unavailable,
        ExecutionCoverage::Unsupported,
        ExecutionCoverage::Unknown,
    ] {
        assert!(
            should_warn_weak_coverage(weak),
            "expected weak coverage warning for {weak:?}"
        );
    }
}

#[test]
fn r6_model_exposes_all_required_metadata_and_redacts_secrets() {
    let now = Instant::now();
    let pending = sample_pending(now);
    let display = sample_display(ExecutionDecision::Confirm);
    let model_es = build_protection_modal_model(
        &pending,
        Some(&display),
        None,
        None,
        vec!["prod-shell (#7)".into()],
        Language::Es,
        now,
    );
    assert_eq!(model_es.actor, "claude-agent");
    assert_eq!(model_es.app_adapter, "edda · claude-code");
    assert_eq!(model_es.profile, "prod-aws");
    assert_eq!(model_es.session, "edda:win:1:pane:7");
    assert!(model_es.action.contains("shell_command"));
    assert_eq!(model_es.plugins, vec!["aws-shield".to_owned()]);
    assert!(!model_es.targets.is_empty());
    assert_eq!(
        model_es.reasons[0].1,
        "Despliegue a producción bloqueado o restringido"
    );
    assert_eq!(model_es.severity, ModalSeverity::High);
    assert!(model_es.masking_risk);
    assert!(model_es.can_authorize);
    assert!(model_es.arming_ready);
    assert!(model_es.breakdown_line.is_some());
    let preview = model_es.redacted_preview.as_deref().unwrap_or("");
    assert!(!preview.contains("wJalrXUtnFEMI"));

    // Verify fallback redaction even if display metadata is absent.
    let model_fallback =
        build_protection_modal_model(&pending, None, None, None, vec![], Language::En, now);
    let fb_preview = model_fallback.redacted_preview.as_deref().unwrap_or("");
    assert!(!fb_preview.contains("wJalrXUtnFEMI"));
}

#[test]
fn deny_verdict_has_zero_authorization_and_critical_severity() {
    let now = Instant::now();
    let mut pending = sample_pending(now);
    pending.opened_at = now - Duration::from_millis(50);
    let display = sample_display(ExecutionDecision::Deny);
    let model = build_protection_modal_model(
        &pending,
        Some(&display),
        None,
        None,
        vec![],
        Language::En,
        now,
    );
    assert!(!model.can_authorize);
    assert_eq!(model.severity, ModalSeverity::Critical);
    assert!(!model.arming_ready);
}

#[test]
fn all_eight_themes_and_es_en_strings_support_r6_modal() {
    for &theme in crate::theme::THEMES {
        let _ = theme.danger_hsla();
        let _ = theme.warning_hsla();
        let _ = theme.info_hsla();
        let _ = theme.accent_hsla();
        let _ = theme.bg_hsla();
        let _ = theme.fg_hsla();
    }
    for lang in [Language::En, Language::Es] {
        let s = strings(lang);
        assert!(!s.prot_deny_banner.is_empty());
        assert!(!s.prot_sev_critical.is_empty());
        assert!(!s.prot_sev_high.is_empty());
        assert!(!s.prot_sev_medium.is_empty());
        assert!(!s.prot_sev_low.is_empty());
        assert!(!s.prot_close_btn.is_empty());
        assert!(!s.prot_keyboard_hint.is_empty());
    }
}

#[test]
fn reduced_motion_disables_modal_animation() {
    use edda::protection::MotionPreference;
    assert!(!should_animate_for_preference(MotionPreference::Reduced));
    assert!(should_animate_for_preference(MotionPreference::Full));
}

#[test]
fn protection_dialog_bounds_fit_800x520_and_480x320_viewports() {
    let w_800 = protection_dialog_max_width(800.0);
    let h_520 = protection_dialog_max_height(520.0);
    assert!(w_800 <= 540.0);
    assert!((480.0..520.0).contains(&h_520));

    let w_480 = protection_dialog_max_width(480.0);
    let h_320 = protection_dialog_max_height(320.0);
    assert!((400.0..480.0).contains(&w_480));
    assert!((280.0..320.0).contains(&h_320));
}

#[test]
fn expiration_countdown_formats_remaining_and_expired_states() {
    let now = Instant::now();
    let future = now + Duration::from_secs(45);
    assert_eq!(
        format_expiration_countdown(future, now, Language::En),
        "45s"
    );
    assert_eq!(
        format_expiration_countdown(future, now, Language::Es),
        "45s"
    );
    assert_eq!(
        format_expiration_countdown(now, now + Duration::from_secs(1), Language::En),
        "Expired"
    );
    assert_eq!(
        format_expiration_countdown(now, now + Duration::from_secs(1), Language::Es),
        "Expirado"
    );
}
