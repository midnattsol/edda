#[path = "support/temp.rs"]
mod temp;
use temp::temp_dir;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::Ordering;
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

struct IsolatedCliEnv {
    root: tempfile::TempDir,
    home: PathBuf,
    config_home: PathBuf,
    data_home: PathBuf,
    cache_home: PathBuf,
    runtime_dir: PathBuf,
}

impl IsolatedCliEnv {
    fn new(label: &str) -> Self {
        let root = temp_dir(label);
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

#[path = "protection_security_e2e/cli.rs"]
mod cli;
#[path = "protection_security_e2e/policy.rs"]
mod policy;
