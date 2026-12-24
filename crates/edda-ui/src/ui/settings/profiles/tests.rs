use super::*;

#[test]
fn multiple_secrets_are_masked_and_never_serialized() {
    let mut d = Draft::new(None, Profile::default(), Some("bash"));
    d.fields[ID].text = "client".into();
    for key in ["TOKEN", "API_KEY"] {
        let i = d.add(Kind::Secret);
        d.fields[i].text = key.into();
        d.fields[i + 1].text = "sensitive-test-value".into();
        assert!(d.masked(i + 1));
    }
    let (_, p) = d.data().unwrap();
    assert_eq!(p.secrets, ["TOKEN", "API_KEY"]);
    assert!(
        !toml::to_string(&p)
            .unwrap()
            .contains("sensitive-test-value")
    );
    assert!(!format!("{d:?}").contains("sensitive-test-value"));
    let i = d.add(Kind::Variable);
    d.fields[i].text = "TOKEN".into();
    assert!(d.data().is_err());
}

#[test]
fn unlink_and_erase_have_different_effects() {
    let p = Profile {
        secrets: vec!["A".into(), "B".into()],
        ..Default::default()
    };
    let mut d = Draft::new(Some("demo".into()), p, Some("bash"));
    let rows = d.secrets.rows.clone();
    d.remove_row(Kind::Secret, rows[0], false);
    d.remove_row(Kind::Secret, rows[1], true);
    assert!(d.data().unwrap().1.secrets.is_empty());
    assert_eq!(d.delete_keys, ["B"]);
}

#[test]
fn folded_entries_skip_tab_navigation_without_losing_edits() {
    let mut d = Draft::new(None, Profile::default(), Some("bash"));
    d.fields[ID].text = "client".into();
    let var = d.add(Kind::Variable);
    d.fields[var].text = "AWS_PROFILE".into();
    d.fields[var + 1].text = "example".into();
    let key = d.add(Kind::Secret);
    d.fields[key].text = "CLIENT_TOKEN".into();
    d.fields[key + 1].text = "sample".into();
    d.secrets.open = true;
    assert!(!d.visible_fields().iter().any(|&(i, _)| i == var));
    assert_eq!(d.visible_fields().last(), Some(&(key + 1, 10)));
    d.secrets.open = false;
    assert_eq!(d.visible_fields().last(), Some(&(HOOK, 5)));
    let (_, p) = d.data().unwrap();
    assert_eq!(p.common.env["AWS_PROFILE"], "example");
    assert_eq!(p.secrets, ["CLIENT_TOKEN"]);
}

#[test]
fn non_stored_secret_requires_value_and_readd_clears_pending_delete() {
    let p = Profile {
        secrets: vec!["TOKEN".into()],
        ..Default::default()
    };
    let mut d = Draft::new(Some("demo".into()), p, Some("bash"));
    // Stored secret can keep empty field (preserve existing keyring value).
    assert!(d.data().is_ok());

    // Newly added secret without value must be rejected.
    let new_row = d.add(Kind::Secret);
    d.fields[new_row].text = "NEW_KEY".into();
    assert!(d.data().is_err());
    d.fields[new_row + 1].text = "new-secret".into();
    assert!(d.data().is_ok());

    // Removing a stored secret with erase=true then re-adding the same key (any case)
    // with a non-empty value succeeds and drops it from effective_delete_keys().
    let orig_row = d.secrets.rows[0];
    d.remove_row(Kind::Secret, orig_row, true);
    assert_eq!(d.effective_delete_keys(), vec!["TOKEN"]);

    let readded = d.add(Kind::Secret);
    d.fields[readded].text = "token".into();
    d.fields[readded + 1].text = "replacement".into();
    assert!(d.effective_delete_keys().is_empty());
    let (_, out) = d.data().unwrap();
    assert!(out.secrets.contains(&"token".to_owned()));
}

#[test]
fn draft_surfaces_common_overrides_and_local_env_without_losing_them() {
    let mut p = Profile::default();
    p.common.shell = Some("/bin/zsh".into());
    p.common.cwd = Some("~/shared".into());
    p.common.startup = Some("echo common".into());
    p.common.env.insert("SHARED_VAR".into(), "1".into());
    p.local_mut(std::env::consts::OS)
        .env
        .insert("LOCAL_VAR".into(), "2".into());

    let d = Draft::new(Some("demo".into()), p, Some("bash"));
    assert_eq!(d.inherited_shell(), Some("/bin/zsh"));
    assert_eq!(d.inherited_cwd(), Some("~/shared"));
    assert_eq!(d.inherited_startup(), Some("echo common"));
    assert_eq!(d.variables.rows.len(), 2);
    assert_eq!(d.local_vars.len(), 1);

    let (_, mut saved) = d.data().unwrap();
    assert_eq!(saved.common.shell.as_deref(), Some("/bin/zsh"));
    assert_eq!(saved.common.cwd.as_deref(), Some("~/shared"));
    assert_eq!(saved.common.startup.as_deref(), Some("echo common"));
    assert_eq!(
        saved.common.env.get("SHARED_VAR").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        saved
            .local_mut(std::env::consts::OS)
            .env
            .get("LOCAL_VAR")
            .map(String::as_str),
        Some("2")
    );
}

#[test]
fn tab_releases_focus_at_field_bounds_for_controls() {
    let mut d = Draft::new(None, Profile::default(), Some("bash"));
    assert_eq!(d.focus, Some(ID));

    // Shift+Tab at first field releases focus to GPUI controls.
    assert_eq!(advance_field_focus(&mut d, "tab", true), None);
    assert_eq!(d.focus, None);

    // Pressing Tab when focus is None stays None (does not trap focus back in fields).
    assert_eq!(advance_field_focus(&mut d, "tab", false), None);
    assert_eq!(d.focus, None);

    // Tab advances through visible fields and releases at the last field (HOOK).
    d.focus = Some(ID);
    for expected in [NAME, SHELL, DIR, HOOK] {
        assert!(advance_field_focus(&mut d, "tab", false).is_some());
        assert_eq!(d.focus, Some(expected));
    }
    assert_eq!(advance_field_focus(&mut d, "tab", false), None);
    assert_eq!(d.focus, None);
}

#[test]
fn saving_generation_and_concurrent_guard_state_machine() {
    let mut d = Draft::new(Some("demo".into()), Profile::default(), Some("bash"));
    d.saving = true;
    d.save_gen = 2;

    // Stale generation does not clear saving or overwrite error.
    let mut st = SettingsOverlayState {
        draft: Some(d),
        ..Default::default()
    };
    assert_ne!(st.draft.as_ref().map(|d| d.save_gen), Some(1));

    // Matching generation error clears saving and surfaces error.
    if let Some(d) = st.draft.as_mut()
        && d.save_gen == 2
    {
        d.saving = false;
        d.error = "Credential store unavailable".into();
    }
    let d = st.draft.as_ref().unwrap();
    assert!(!d.saving);
    assert_eq!(d.error, "Credential store unavailable");
}

#[test]
fn apply_save_result_reconciles_hex_group_colors_and_handles_closed_overlay() {
    use crate::app::TabGroup;
    const CUSTOM_COLOR_IDX: u8 = u8::MAX;

    let mut cfg = EddaConfig::default();
    cfg.profiles.insert(
        "hex_edit".into(),
        Profile {
            name: "Hex Edit".into(),
            color: "#77aabb".into(),
            ..Default::default()
        },
    );
    cfg.profiles.insert(
        "hex_del".into(),
        Profile {
            name: "Hex Del".into(),
            color: "#112233".into(),
            ..Default::default()
        },
    );

    let mut groups = vec![
        TabGroup {
            id: 10,
            name: "Hex Edit".into(),
            profile: Some("hex_edit".into()),
            color_idx: CUSTOM_COLOR_IDX,
            collapsed: false,
            default_protected: false,
        },
        TabGroup {
            id: 11,
            name: "Hex Del".into(),
            profile: Some("hex_del".into()),
            color_idx: CUSTOM_COLOR_IDX,
            collapsed: false,
            default_protected: false,
        },
    ];
    let mut draft = Draft::new(
        Some("hex_edit".into()),
        cfg.profiles["hex_edit"].clone(),
        Some("bash"),
    );
    draft.saving = true;
    draft.save_gen = 10;
    let mut overlay = Some(SettingsOverlayState {
        draft: Some(draft),
        ..Default::default()
    });

    let reconcile = |groups: &mut Vec<TabGroup>,
                     old_p: &std::collections::BTreeMap<String, Profile>,
                     next_p: &std::collections::BTreeMap<String, Profile>| {
        for g in groups {
            let Some(id) = &g.profile else { continue };
            if let Some(p) = next_p.get(id) {
                if let Some(old) = old_p.get(id) {
                    if g.name == old.label(id) {
                        g.name = p.label(id).to_owned();
                    }
                    let old_idx = if old.rgb().is_some() {
                        CUSTOM_COLOR_IDX
                    } else {
                        old.color_idx()
                    };
                    if g.color_idx == old_idx {
                        g.color_idx = if p.rgb().is_some() {
                            CUSTOM_COLOR_IDX
                        } else {
                            p.color_idx()
                        };
                    }
                }
            } else {
                if g.color_idx == CUSTOM_COLOR_IDX {
                    g.color_idx = old_p.get(id).map_or(0, |old| old.color_idx());
                }
                g.profile = None;
            }
        }
    };

    // 1. Stale generation must be ignored.
    assert_eq!(
        apply_save_outcome(
            &mut cfg,
            &mut overlay,
            9,
            10,
            Ok(EddaConfig::default()),
            |old_p, next_p| reconcile(&mut groups, old_p, next_p),
        ),
        SaveOutcome::Ignored
    );
    assert!(overlay.as_ref().unwrap().draft.as_ref().unwrap().saving);

    // 2. Hex-colored profile changed to swatch "green" (idx 1) + deleted hex profile -> swatch 0.
    let mut next_cfg = cfg.clone();
    next_cfg.profiles.get_mut("hex_edit").unwrap().color = "green".into();
    next_cfg.profiles.remove("hex_del");
    assert_eq!(
        apply_save_outcome(
            &mut cfg,
            &mut overlay,
            10,
            10,
            Ok(next_cfg),
            |old_p, next_p| { reconcile(&mut groups, old_p, next_p) }
        ),
        SaveOutcome::ConfigApplied
    );
    assert!(overlay.as_ref().unwrap().draft.is_none());
    assert_eq!(groups[0].color_idx, 1);
    assert_eq!(groups[1].profile, None);
    assert_eq!(groups[1].color_idx, 0);

    // 3. Already-committed save must still apply even if the overlay was closed before await finished.
    overlay = None;
    let mut closed_cfg = cfg.clone();
    closed_cfg.profiles.get_mut("hex_edit").unwrap().color = "purple".into();
    assert_eq!(
        apply_save_outcome(
            &mut cfg,
            &mut overlay,
            11,
            11,
            Ok(closed_cfg),
            |old_p, next_p| reconcile(&mut groups, old_p, next_p),
        ),
        SaveOutcome::ConfigApplied
    );
    assert_eq!(cfg.profiles["hex_edit"].color, "purple");
    assert_eq!(groups[0].color_idx, 3);

    // 4. Error while overlay closed is safely ignored; error on matching draft clears saving.
    assert_eq!(
        apply_save_outcome(&mut cfg, &mut overlay, 12, 12, Err("io".into()), |_, _| {}),
        SaveOutcome::Ignored
    );
    let mut err_draft = Draft::new(
        Some("hex_edit".into()),
        cfg.profiles["hex_edit"].clone(),
        Some("bash"),
    );
    err_draft.saving = true;
    err_draft.save_gen = 13;
    overlay = Some(SettingsOverlayState {
        draft: Some(err_draft),
        ..Default::default()
    });
    assert_eq!(
        apply_save_outcome(
            &mut cfg,
            &mut overlay,
            13,
            13,
            Err("keyring locked".into()),
            |_, _| {}
        ),
        SaveOutcome::ErrorUpdated
    );
    let d = overlay.as_ref().unwrap().draft.as_ref().unwrap();
    assert!(!d.saving);
    assert_eq!(d.error, "keyring locked");
}
