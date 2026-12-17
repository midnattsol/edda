use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, SystemTime};

use edda::llm::redact_secrets;
use edda::policy::{
    ConfirmationError, ConfirmationToken, ExternalWritePolicy, PASTE_PRESCAN_MAX_BYTES,
    PASTE_PRESCAN_MAX_LINES, PASTE_PREVIEW_MAX_CHARS, PASTE_PREVIEW_MAX_LINES, PolicyDecisionKind,
    PolicyEnforcement, PolicyEngine, PolicyEvaluationRequest, PolicyHookKind, PolicyHostSettings,
    PolicyPluginEvaluator, PolicyPluginVerdict, ProtectionChangeContext, WriteSource,
    scan_and_format_paste_preview,
};
use edda::protection::{
    EffectiveProtection, ExternalEntityId, ExternalEntityKind, GroupProtectionSummary,
    ProtectionOrigin, ProtectionOverride, ProtectionTarget, ProtectionTargetDigest,
    detach_protection_for_destination, format_external_id,
    materialize_protection_before_group_leave, materialize_protection_on_group_disable,
    next_global_window_id, normalize_protection_on_group_enter, parse_external_id,
    reopen_protection_for_destination, resolve_protection, summarize_group_protection,
    toggle_tab_protection_off, toggle_tab_protection_on,
};

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "edda-prot-e2e-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create isolated temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct IsolatedCliEnv {
    root: TempTestDir,
    home: PathBuf,
    config_home: PathBuf,
    data_home: PathBuf,
    cache_home: PathBuf,
    runtime_dir: PathBuf,
}

impl IsolatedCliEnv {
    fn new(label: &str) -> Self {
        let root = TempTestDir::new(label);
        let home = root.path().join("home");
        let config_home = root.path().join("config");
        let data_home = root.path().join("data");
        let cache_home = root.path().join("cache");
        let runtime_dir = root.path().join("runtime");
        for dir in [&home, &config_home, &data_home, &cache_home, &runtime_dir] {
            std::fs::create_dir_all(dir).expect("create isolated XDG dir");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o700));
        }
        Self {
            root,
            home,
            config_home,
            data_home,
            cache_home,
            runtime_dir,
        }
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_edda"));
        cmd.env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.config_home)
            .env("XDG_DATA_HOME", &self.data_home)
            .env("XDG_CACHE_HOME", &self.cache_home)
            .env("XDG_RUNTIME_DIR", &self.runtime_dir)
            .env("APPDATA", &self.config_home)
            .env("LOCALAPPDATA", &self.data_home)
            .env("EDDA_NO_UPDATE_CHECK", "1")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("WAYLAND_SOCKET")
            .env_remove("DISPLAY")
            .env_remove("ZED_HEADLESS");
        cmd
    }
}

fn make_target(window_id: u64, tab_id: u64, pane_id: u64, protected: bool) -> ProtectionTarget {
    let protection = if protected {
        resolve_protection(
            ProtectionOverride::Protected,
            ProtectionOrigin::TabOverride,
            false,
        )
    } else {
        resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false)
    };
    ProtectionTarget {
        window_id,
        tab_id,
        pane_id,
        protection,
    }
}

fn make_policy_request(
    hook: PolicyHookKind,
    targets: Vec<ProtectionTarget>,
) -> PolicyEvaluationRequest {
    let digest = ProtectionTargetDigest::compute(1, &targets);
    PolicyEvaluationRequest {
        hook,
        source: WriteSource::ControlApi,
        target_digest: digest,
        targets,
        payload_hash: PolicyEvaluationRequest::hash_payload(b"sample-payload"),
        payload_bytes: 14,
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

struct StubEvaluator {
    verdicts: Vec<PolicyPluginVerdict>,
    called: std::sync::atomic::AtomicBool,
}

impl StubEvaluator {
    fn new(verdicts: Vec<PolicyPluginVerdict>) -> Self {
        Self {
            verdicts,
            called: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn was_called(&self) -> bool {
        self.called.load(Ordering::Acquire)
    }
}

impl PolicyPluginEvaluator for StubEvaluator {
    fn evaluate_hook(&self, _req: &PolicyEvaluationRequest) -> Vec<PolicyPluginVerdict> {
        self.called.store(true, Ordering::Release);
        self.verdicts.clone()
    }
}

fn plugin_verdict(
    id: &str,
    enforcement: PolicyEnforcement,
    decision: PolicyDecisionKind,
    timed_out: bool,
    failed: bool,
) -> PolicyPluginVerdict {
    PolicyPluginVerdict {
        plugin_id: id.to_owned(),
        plugin_name: id.to_owned(),
        enforcement,
        decision,
        reason: Some(format!("{id}-{decision:?}")),
        code: (!(timed_out || failed)).then(|| format!("code_{id}")),
        timed_out,
        failed,
    }
}

#[test]
fn protection_resolution_group_summaries_zero_downgrade_and_ids() {
    // Full matrix of ProtectionOverride x ProtectionOrigin x group_default_protected.
    let matrix = [
        (
            ProtectionOverride::Inherit,
            ProtectionOrigin::None,
            false,
            false,
            ProtectionOrigin::None,
        ),
        (
            ProtectionOverride::Inherit,
            ProtectionOrigin::None,
            true,
            true,
            ProtectionOrigin::GroupDefault,
        ),
        (
            ProtectionOverride::Unprotected,
            ProtectionOrigin::WorkspaceRule,
            true,
            false,
            ProtectionOrigin::None,
        ),
        (
            ProtectionOverride::Protected,
            ProtectionOrigin::GroupDefault,
            false,
            true,
            ProtectionOrigin::TabOverride,
        ),
        (
            ProtectionOverride::Protected,
            ProtectionOrigin::WorkspaceRule,
            false,
            true,
            ProtectionOrigin::WorkspaceRule,
        ),
        (
            ProtectionOverride::Protected,
            ProtectionOrigin::MigratedProfile,
            true,
            true,
            ProtectionOrigin::MigratedProfile,
        ),
    ];
    for (ov, hint, group_def, expected_prot, expected_origin) in matrix {
        let eff = resolve_protection(ov, hint, group_def);
        assert_eq!(
            eff,
            EffectiveProtection {
                protected: expected_prot,
                origin: expected_origin,
                override_mode: ov,
            }
        );
    }

    let prot = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::TabOverride,
        false,
    );
    let unprot = resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false);
    assert_eq!(summarize_group_protection([]), GroupProtectionSummary::None);
    assert_eq!(
        summarize_group_protection([unprot, unprot]),
        GroupProtectionSummary::None
    );
    assert_eq!(
        summarize_group_protection([prot, unprot, prot]),
        GroupProtectionSummary::Partial {
            protected_tabs: 2,
            total_tabs: 3
        }
    );
    assert_eq!(
        summarize_group_protection([prot, prot]),
        GroupProtectionSummary::Full { total_tabs: 2 }
    );

    // Zero-downgrade invariants across all state transitions.
    for (ov, origin, src_group) in [
        (ProtectionOverride::Inherit, ProtectionOrigin::None, true),
        (
            ProtectionOverride::Protected,
            ProtectionOrigin::WorkspaceRule,
            true,
        ),
        (
            ProtectionOverride::Protected,
            ProtectionOrigin::MigratedProfile,
            false,
        ),
    ] {
        let src_eff = resolve_protection(ov, origin, src_group);
        assert!(src_eff.protected);

        let (leave_ov, leave_orig) =
            materialize_protection_before_group_leave(ov, origin, src_group);
        assert!(resolve_protection(leave_ov, leave_orig, false).protected);

        for dest_group in [false, true] {
            let (enter_ov, enter_orig) =
                normalize_protection_on_group_enter(leave_ov, leave_orig, dest_group);
            assert!(resolve_protection(enter_ov, enter_orig, dest_group).protected);

            let (reopen_ov, reopen_orig) =
                reopen_protection_for_destination(ov, origin, true, dest_group);
            assert!(resolve_protection(reopen_ov, reopen_orig, dest_group).protected);

            let (detach_ov, detach_orig) = detach_protection_for_destination(src_eff, dest_group);
            assert!(resolve_protection(detach_ov, detach_orig, dest_group).protected);
        }

        if src_group {
            let (dis_ov, dis_orig) = materialize_protection_on_group_disable(ov, origin, true);
            assert!(resolve_protection(dis_ov, dis_orig, false).protected);
        }
    }

    // Explicit Unprotected exception inside protected group remains unprotected on leave,
    // and reverts to Inherit when entering an unguarded group or disabling group protection.
    let (exc_leave_ov, exc_leave_orig) = materialize_protection_before_group_leave(
        ProtectionOverride::Unprotected,
        ProtectionOrigin::None,
        true,
    );
    assert_eq!(exc_leave_ov, ProtectionOverride::Unprotected);
    assert!(!resolve_protection(exc_leave_ov, exc_leave_orig, false).protected);
    assert_eq!(
        normalize_protection_on_group_enter(exc_leave_ov, exc_leave_orig, false),
        (ProtectionOverride::Inherit, ProtectionOrigin::None)
    );
    assert_eq!(
        materialize_protection_on_group_disable(
            ProtectionOverride::Unprotected,
            ProtectionOrigin::None,
            true
        ),
        (ProtectionOverride::Inherit, ProtectionOrigin::None)
    );

    // Toggle ON/OFF preserves WorkspaceRule when turning on outside protected group.
    assert_eq!(
        toggle_tab_protection_on(false, ProtectionOrigin::WorkspaceRule),
        (
            ProtectionOverride::Protected,
            ProtectionOrigin::WorkspaceRule
        )
    );
    assert_eq!(
        toggle_tab_protection_off(true),
        (ProtectionOverride::Unprotected, ProtectionOrigin::None)
    );
    assert_eq!(
        toggle_tab_protection_off(false),
        (ProtectionOverride::Inherit, ProtectionOrigin::None)
    );

    // ProtectionTargetDigest: order-independent, deduplicating, epoch- and state-sensitive.
    let t1 = make_target(1, 10, 100, true);
    let t2 = make_target(1, 11, 101, false);
    let d1 = ProtectionTargetDigest::compute(7, &[t1, t2]);
    let d2 = ProtectionTargetDigest::compute(7, &[t2, t1, t1]);
    assert_eq!(d1, d2);
    assert_eq!(d1.target_count, 2);
    assert_eq!(d1.sha256_hex.len(), 64);

    let d_epoch = ProtectionTargetDigest::compute(8, &[t1, t2]);
    assert_ne!(d1.sha256_hex, d_epoch.sha256_hex);
    let t2_prot = make_target(1, 11, 101, true);
    let d_state = ProtectionTargetDigest::compute(7, &[t1, t2_prot]);
    assert_ne!(d1.sha256_hex, d_state.sha256_hex);

    // Global window IDs are unique & monotonic across threads; ExternalEntityId roundtrips.
    let win_ids: BTreeSet<u64> = thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|_| scope.spawn(|| (0..16).map(|_| next_global_window_id()).collect::<Vec<_>>()))
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("join id thread"))
            .collect()
    });
    assert_eq!(win_ids.len(), 64);
    assert!(*win_ids.iter().next().expect("min window id") >= 1);

    let wid = *win_ids.iter().next_back().expect("max window id");
    for (entity, expected_kind) in [
        (ExternalEntityId::window(wid), ExternalEntityKind::Window),
        (ExternalEntityId::tab(wid, 12), ExternalEntityKind::Tab),
        (ExternalEntityId::pane(wid, 34), ExternalEntityKind::Pane),
        (ExternalEntityId::group(wid, 56), ExternalEntityKind::Group),
    ] {
        assert_eq!(entity.kind, expected_kind);
        let s = format_external_id(entity);
        assert_eq!(parse_external_id(&s), Some(entity));
    }
    for invalid in ["", "tab:1", "win:abc", "win:1:unknown:2", "win:1:tab:2:3"] {
        assert_eq!(parse_external_id(invalid), None);
    }
}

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

#[test]
fn edda_cli_binary_e2e_isolated_without_touching_real_user_config() {
    let env = IsolatedCliEnv::new("cli");

    // Snapshot real user config mtime (read-only) if it exists to guarantee zero mutation.
    let real_user_config = std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config/edda"));
    let before_meta: Option<(bool, Option<SystemTime>)> = real_user_config.as_ref().map(|p| {
        let exists = p.exists();
        let mtime = std::fs::metadata(p).and_then(|m| m.modified()).ok();
        (exists, mtime)
    });

    // 1. --help & --version
    let help = env.cmd().arg("--help").output().expect("run edda --help");
    assert!(help.status.success());
    let help_stdout = String::from_utf8_lossy(&help.stdout);
    assert!(help_stdout.contains("edda plugins"));
    assert!(help_stdout.contains("edda bench"));

    let version = env
        .cmd()
        .arg("--version")
        .output()
        .expect("run edda --version");
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        format!("edda {}", env!("CARGO_PKG_VERSION"))
    );

    // 2. plugins list on clean isolated config
    let list = env
        .cmd()
        .args(["plugins", "list"])
        .output()
        .expect("run edda plugins list");
    assert!(list.status.success());
    let list_stdout = String::from_utf8_lossy(&list.stdout);
    assert!(list_stdout.contains("Manifest Plugins (schema_version = 1):"));
    assert!(list_stdout.contains("Legacy Executable Plugins"));

    // 3. plugins validate on valid vs invalid staged manifests
    let valid_dir = env.root.path().join("valid-plugin");
    std::fs::create_dir_all(valid_dir.join("bin")).expect("create valid plugin dir");
    let valid_bin = valid_dir.join(if cfg!(windows) {
        "bin/plugin.exe"
    } else {
        "bin/plugin"
    });
    std::fs::write(&valid_bin, b"#!/bin/sh\nexit 0\n").expect("write dummy bin");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&valid_bin, std::fs::Permissions::from_mode(0o755))
            .expect("chmod valid bin");
    }
    let valid_rel = if cfg!(windows) {
        "bin/plugin.exe"
    } else {
        "bin/plugin"
    };
    let valid_toml = format!(
        r#"
schema_version = 1
id = "com.example.cli-valid"
name = "CLI Valid"
version = "1.0.0"
author = "Tester"
description = "Valid manifest fixture"
min_edda_protocol = "1.0"
max_edda_protocol = "1.0"

[entrypoints]
entrypoint = "{valid_rel}"
"#
    );
    std::fs::write(valid_dir.join("plugin.toml"), valid_toml).expect("write valid plugin.toml");

    let val_ok = env
        .cmd()
        .args(["plugins", "validate"])
        .arg(&valid_dir)
        .output()
        .expect("run edda plugins validate (valid)");
    assert!(
        val_ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&val_ok.stderr)
    );
    assert!(String::from_utf8_lossy(&val_ok.stdout).contains("VALID: com.example.cli-valid"));

    let invalid_dir = env.root.path().join("invalid-plugin");
    std::fs::create_dir_all(&invalid_dir).expect("create invalid plugin dir");
    std::fs::write(
        invalid_dir.join("plugin.toml"),
        r#"
schema_version = 99
id = "com.example.bad"
name = "Bad"
version = "1.0.0"
author = "Tester"
description = "Unsupported schema"
min_edda_protocol = "1.0"
max_edda_protocol = "1.0"

[entrypoints]
entrypoint = "../escape"
"#,
    )
    .expect("write invalid plugin.toml");

    let val_err = env
        .cmd()
        .args(["plugins", "validate"])
        .arg(&invalid_dir)
        .output()
        .expect("run edda plugins validate (invalid)");
    assert!(!val_err.status.success());
    assert!(String::from_utf8_lossy(&val_err.stderr).contains("INVALID"));

    // 4. Display gate & ZED_HEADLESS=1 short launch check (Linux checks Wayland/ZED_HEADLESS).
    #[cfg(target_os = "linux")]
    {
        use std::process::Stdio;

        let no_disp = env.cmd().output().expect("run edda without display");
        assert!(!no_disp.status.success());
        let err_text = String::from_utf8_lossy(&no_disp.stderr);
        assert!(err_text.contains("WAYLAND_DISPLAY") && err_text.contains("ZED_HEADLESS=1"));

        let mut child = env
            .cmd()
            .env("ZED_HEADLESS", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn edda headless");
        thread::sleep(Duration::from_millis(250));
        let exited = child.try_wait().expect("poll headless child");
        assert!(
            exited.is_none(),
            "headless edda exited unexpectedly early: {exited:?}"
        );
        let _ = child.kill();
        let _ = child.wait();
    }

    // Verify real ~/.config/edda was never created or modified.
    if let (Some(path), Some((existed_before, mtime_before))) = (real_user_config, before_meta) {
        assert_eq!(path.exists(), existed_before);
        let mtime_after = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
        assert_eq!(mtime_after, mtime_before);
    }
}

#[test]
fn secret_shield_p0_redacts_env_secrets_and_quoted_passwords() {
    let sample = concat!(
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
        "SECRET_KEY=top_secret_app_key_12345\n",
        "JWT_SECRET_KEY=jwt_signing_secret_abcdef\n",
        "DB_PASSWORD=\"my secret phrase\"\n",
        "PUBLIC_LABEL=staging-us-east-1\n",
    );
    let (redacted, count) = redact_secrets(sample);
    assert!(count >= 4, "expected at least 4 redactions, got {count}");
    for raw in [
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "top_secret_app_key_12345",
        "jwt_signing_secret_abcdef",
        "my secret phrase",
    ] {
        assert!(
            !redacted.contains(raw),
            "Secret Shield failed to redact '{raw}' in:\n{redacted}"
        );
    }
    assert!(redacted.contains("PUBLIC_LABEL=staging-us-east-1"));
}
