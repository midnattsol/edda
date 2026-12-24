use super::*;

#[test]
fn resolves_all_protection_combinations() {
    assert_eq!(
        resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false),
        EffectiveProtection {
            protected: false,
            origin: ProtectionOrigin::None,
            override_mode: ProtectionOverride::Inherit,
        }
    );
    assert_eq!(
        resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, true),
        EffectiveProtection {
            protected: true,
            origin: ProtectionOrigin::GroupDefault,
            override_mode: ProtectionOverride::Inherit,
        }
    );
    assert_eq!(
        resolve_protection(
            ProtectionOverride::Unprotected,
            ProtectionOrigin::WorkspaceRule,
            true
        ),
        EffectiveProtection {
            protected: false,
            origin: ProtectionOrigin::None,
            override_mode: ProtectionOverride::Unprotected,
        }
    );
    assert_eq!(
        resolve_protection(
            ProtectionOverride::Protected,
            ProtectionOrigin::WorkspaceRule,
            false
        ),
        EffectiveProtection {
            protected: true,
            origin: ProtectionOrigin::WorkspaceRule,
            override_mode: ProtectionOverride::Protected,
        }
    );
    assert_eq!(
        resolve_protection(
            ProtectionOverride::Protected,
            ProtectionOrigin::MigratedProfile,
            true
        ),
        EffectiveProtection {
            protected: true,
            origin: ProtectionOrigin::MigratedProfile,
            override_mode: ProtectionOverride::Protected,
        }
    );
    assert_eq!(
        resolve_protection(ProtectionOverride::Protected, ProtectionOrigin::None, false),
        EffectiveProtection {
            protected: true,
            origin: ProtectionOrigin::TabOverride,
            override_mode: ProtectionOverride::Protected,
        }
    );
}

#[test]
fn zero_downgrade_transitions_preserve_protection() {
    let (ov, orig) = materialize_protection_before_group_leave(
        ProtectionOverride::Inherit,
        ProtectionOrigin::None,
        true,
    );
    assert_eq!(ov, ProtectionOverride::Protected);
    assert_eq!(orig, ProtectionOrigin::TabOverride);
    assert!(resolve_protection(ov, orig, false).protected);

    assert_eq!(
        normalize_protection_on_group_enter(
            ProtectionOverride::Protected,
            ProtectionOrigin::TabOverride,
            true
        ),
        (ProtectionOverride::Inherit, ProtectionOrigin::None)
    );
    assert_eq!(
        normalize_protection_on_group_enter(
            ProtectionOverride::Protected,
            ProtectionOrigin::WorkspaceRule,
            true
        ),
        (
            ProtectionOverride::Protected,
            ProtectionOrigin::WorkspaceRule
        )
    );

    let (ov_dis, orig_dis) = materialize_protection_on_group_disable(
        ProtectionOverride::Inherit,
        ProtectionOrigin::None,
        true,
    );
    assert_eq!(ov_dis, ProtectionOverride::Protected);
    assert!(resolve_protection(ov_dis, orig_dis, false).protected);

    let (ov_exc, orig_exc) = materialize_protection_on_group_disable(
        ProtectionOverride::Unprotected,
        ProtectionOrigin::None,
        true,
    );
    assert_eq!(
        (ov_exc, orig_exc),
        (ProtectionOverride::Inherit, ProtectionOrigin::None)
    );
    assert!(!resolve_protection(ov_exc, orig_exc, false).protected);

    let (reopen_ov, reopen_orig) = reopen_protection_for_destination(
        ProtectionOverride::Inherit,
        ProtectionOrigin::GroupDefault,
        true,
        false,
    );
    assert_eq!(reopen_ov, ProtectionOverride::Protected);
    assert!(resolve_protection(reopen_ov, reopen_orig, false).protected);

    let eff = resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, true);
    let (det_ov, det_orig) = detach_protection_for_destination(eff, false);
    assert_eq!(det_ov, ProtectionOverride::Protected);
    assert!(resolve_protection(det_ov, det_orig, false).protected);

    assert_eq!(
        toggle_tab_protection_off(true),
        (ProtectionOverride::Unprotected, ProtectionOrigin::None)
    );
    assert_eq!(
        toggle_tab_protection_on(true, ProtectionOrigin::None),
        (ProtectionOverride::Inherit, ProtectionOrigin::None)
    );
    assert_eq!(
        toggle_tab_protection_off(false),
        (ProtectionOverride::Inherit, ProtectionOrigin::None)
    );
}

#[test]
fn summarizes_group_protection_none_partial_full() {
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
}

#[test]
fn target_digest_and_scope_digest_are_order_independent_and_epoch_sensitive() {
    let p_true = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::TabOverride,
        false,
    );
    let p_false = resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false);
    let t1 = ProtectionTarget {
        window_id: 1,
        tab_id: 10,
        pane_id: 100,
        protection: p_true,
    };
    let t2 = ProtectionTarget {
        window_id: 1,
        tab_id: 11,
        pane_id: 101,
        protection: p_false,
    };

    let d_a = ProtectionTargetDigest::compute(5, &[t1, t2]);
    let d_b = ProtectionTargetDigest::compute(5, &[t2, t1]);
    assert_eq!(d_a, d_b);
    assert_eq!(d_a.target_count, 2);

    let d_epoch = ProtectionTargetDigest::compute(6, &[t1, t2]);
    assert_ne!(d_a.sha256_hex, d_epoch.sha256_hex);

    let s_a = d_a.to_scope_digest(&[t1, t2]);
    let s_b = d_b.to_scope_digest(&[t2, t1]);
    assert_eq!(s_a, s_b);
    assert_eq!(s_a.scope_count, 2);
    assert_ne!(
        s_a.sha256_hex,
        ScopeTargetDigest::from_protection_targets(6, &[t1, t2]).sha256_hex
    );
}

#[test]
fn sha256_matches_nist_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn global_window_ids_and_external_ids_are_unique_and_roundtrip() {
    let w1 = next_global_window_id();
    let w2 = next_global_window_id();
    assert!(w2 > w1);

    for entity in [
        ExternalEntityId::window(w1),
        ExternalEntityId::tab(w1, 42),
        ExternalEntityId::pane(w1, 99),
        ExternalEntityId::group(w1, 7),
    ] {
        let formatted = format_external_id(entity);
        assert_eq!(parse_external_id(&formatted), Some(entity));
    }
    assert_eq!(parse_external_id("bad"), None);
    assert_eq!(parse_external_id("win:1:tab:2:extra"), None);
}

#[test]
fn motion_preference_parses_env_values() {
    assert!(!MotionPreference::Full.is_reduced());
    assert!(MotionPreference::Reduced.is_reduced());
    assert!(parse_reduced_motion_str(Some("1")));
    assert!(parse_reduced_motion_str(Some("TRUE")));
    assert!(parse_reduced_motion_str(Some("yes")));
    assert!(!parse_reduced_motion_str(Some("0")));
    assert!(!parse_reduced_motion_str(None));
}
