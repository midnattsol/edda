use super::*;

#[test]
fn cursor_blink_single_task_reset_updates_deadline_without_recreating_task() {
    let t0 = Instant::now();
    let interval = Duration::from_millis(530);
    let mut on = false;
    let mut deadline = t0 + Duration::from_millis(100);
    let mut task_gen = 1u64;

    // Repeated resets while task is active never bump task_gen.
    for step in 1..=20u64 {
        let now = t0 + Duration::from_millis(step * 10);
        let was_off = reset_blink_state(&mut on, &mut deadline, &mut task_gen, true, now, interval);
        assert_eq!(was_off, step == 1);
        assert!(on);
        assert_eq!(task_gen, 1);
        assert_eq!(deadline, now + interval);
    }

    // Before updated deadline, tick waits rather than toggling off prematurely.
    let before = t0 + Duration::from_millis(300);
    match eval_blink_tick(before, deadline, on, interval) {
        BlinkTickAction::Wait(rem) => {
            assert_eq!(rem, Duration::from_millis(430));
        }
        BlinkTickAction::Toggle { .. } => panic!("must not toggle before updated deadline"),
    }

    // Past deadline, tick toggles and advances deadline.
    let after = deadline + Duration::from_millis(5);
    match eval_blink_tick(after, deadline, on, interval) {
        BlinkTickAction::Toggle {
            next_on,
            next_deadline,
        } => {
            assert!(!next_on);
            assert_eq!(next_deadline, after + interval);
        }
        BlinkTickAction::Wait(_) => panic!("expected toggle past deadline"),
    }
}

#[test]
fn wsl_hook_args_pass_bash_syntax_check_and_precedence() {
    let hook_args = build_wsl_hook_args();
    assert_eq!(hook_args[0], "--exec");
    assert_eq!(hook_args[1], "bash");
    assert_eq!(hook_args[2], "-c");
    assert!(!hook_args[3].contains("\") -i"), "stray quote in WSL hook");

    #[cfg(unix)]
    if std::process::Command::new("bash")
        .arg("--version")
        .output()
        .is_ok()
    {
        let status = std::process::Command::new("bash")
            .args(["-n", "-c", &hook_args[3]])
            .status()
            .expect("bash -n -c");
        assert!(status.success(), "WSL hook failed bash -n -c syntax check");
    }

    // Profile dir (~) with `-- zsh` boundary puts `--cd ~` before `--`.
    let (prog, mut args) = crate::wsl::parse_shell_spec("wsl.exe -d Ubuntu -- zsh");
    configure_wsl_profile_args(
        &prog,
        &mut args,
        Some("~"),
        Path::new("/tmp/ws"),
        None,
        true,
        false,
    );
    assert_eq!(args, vec!["-d", "Ubuntu", "--cd", "~", "--", "zsh"]);

    // Workspace launch (use_profile_dir == false) honors workspace cwd over profile cwd.
    let (prog, mut args) = crate::wsl::parse_shell_spec("wsl:Ubuntu");
    configure_wsl_profile_args(
        &prog,
        &mut args,
        Some("/home/me/profile-dir"),
        Path::new("/home/me/workspace-dir"),
        None,
        false,
        true,
    );
    assert_eq!(
        args[..4],
        ["-d", "Ubuntu", "--cd", "/home/me/workspace-dir"]
    );
    assert_eq!(args[4], "--exec");

    // Windows workspace path when use_profile_dir == false does NOT inject profile's Linux cwd.
    let (prog, mut args) = crate::wsl::parse_shell_spec("wsl:Ubuntu");
    configure_wsl_profile_args(
        &prog,
        &mut args,
        Some("/home/me/profile-dir"),
        Path::new(r"C:\work\api"),
        None,
        false,
        false,
    );
    assert_eq!(args, vec!["-d", "Ubuntu"]);

    // UNC workspace path translates to Linux `--cd`.
    let (prog, mut args) = crate::wsl::parse_shell_spec("wsl:Ubuntu");
    configure_wsl_profile_args(
        &prog,
        &mut args,
        Some("/home/me/profile-dir"),
        Path::new(r"\\wsl.localhost\Ubuntu\home\me\unc-ws"),
        None,
        false,
        false,
    );
    assert_eq!(args, vec!["-d", "Ubuntu", "--cd", "/home/me/unc-ws"]);
}

#[test]
fn reopen_closed_tab_skips_deleted_profiles_and_preserves_wsl_cwd() {
    let mut profiles = BTreeMap::new();
    profiles.insert("valid".to_owned(), Profile::default());

    let mut closed = vec![
        ClosedTabRecord {
            group_id: None,
            profile: None,
            cwd: PathBuf::from("/tmp/a"),
            wsl_cwd: Some("/home/alice/proj".to_owned()),
            custom_title: Some("A".to_owned()),
            protection_override: Default::default(),
            protection_origin_hint: Default::default(),
            was_effectively_protected: false,
        },
        ClosedTabRecord {
            group_id: Some(7),
            profile: Some("deleted".to_owned()),
            cwd: PathBuf::from("/tmp/b"),
            wsl_cwd: None,
            custom_title: Some("B".to_owned()),
            protection_override: Default::default(),
            protection_origin_hint: Default::default(),
            was_effectively_protected: false,
        },
    ];

    let (rec, skipped) = pop_reopenable_tab(&mut closed, &profiles);
    assert_eq!(skipped.as_deref(), Some("deleted"));
    let rec = rec.expect("tab A should still be reopenable");
    assert_eq!(rec.custom_title.as_deref(), Some("A"));
    assert_eq!(rec.wsl_cwd.as_deref(), Some("/home/alice/proj"));
    assert!(closed.is_empty());

    // When only deleted-profile entries remain, stack empties cleanly and reports profile ID.
    closed.push(ClosedTabRecord {
        group_id: None,
        profile: Some("gone".to_owned()),
        cwd: PathBuf::from("/tmp"),
        wsl_cwd: None,
        custom_title: None,
        protection_override: Default::default(),
        protection_origin_hint: Default::default(),
        was_effectively_protected: false,
    });
    let (none_rec, skipped_gone) = pop_reopenable_tab(&mut closed, &profiles);
    assert!(none_rec.is_none());
    assert_eq!(skipped_gone.as_deref(), Some("gone"));
    assert!(closed.is_empty());
}

#[test]
fn profile_reconciliation_and_split_degrade_deleted_profiles_and_keep_hex_sentinel() {
    let mut old_profiles = BTreeMap::new();
    old_profiles.insert(
        "hex".to_owned(),
        Profile {
            name: "Hex".to_owned(),
            color: "#77aabb".to_owned(),
            ..Profile::default()
        },
    );
    old_profiles.insert(
        "gone".to_owned(),
        Profile {
            name: "Gone".to_owned(),
            color: "green".to_owned(),
            ..Profile::default()
        },
    );

    let mut groups = vec![
        TabGroup {
            profile: None,
            id: 1,
            name: String::new(),
            color_idx: 0,
            collapsed: false,
            default_protected: false,
        },
        TabGroup {
            profile: Some("gone".to_owned()),
            id: 2,
            name: "Gone".to_owned(),
            color_idx: 1,
            collapsed: false,
            default_protected: false,
        },
    ];

    // AUD-065: set_group_profile uses u8::MAX sentinel for #RRGGBB so swatch 0 differs.
    assert!(set_group_profile_in(
        &mut groups,
        &old_profiles,
        1,
        Some("hex".to_owned())
    ));
    assert_eq!(groups[0].name, "Hex");
    assert_eq!(groups[0].color_idx, CUSTOM_PROFILE_COLOR_IDX);
    assert_eq!(profile_group_color_idx(&old_profiles["hex"]), u8::MAX);
    // Selecting swatch 0 manually clears the sentinel without colliding with #77aabb.
    groups[0].color_idx = 0;
    assert_ne!(groups[0].color_idx, CUSTOM_PROFILE_COLOR_IDX);

    // AUD-026: reload_config reconciliation clears deleted profile IDs and preserves manual swatch 0.
    let mut next_profiles = BTreeMap::new();
    next_profiles.insert(
        "hex".to_owned(),
        Profile {
            name: "Hex Renamed".to_owned(),
            color: "#112233".to_owned(),
            ..Profile::default()
        },
    );
    reconcile_group_profiles_in(&mut groups, &old_profiles, &next_profiles);
    assert_eq!(groups[0].name, "Hex Renamed");
    assert_eq!(groups[0].color_idx, 0);
    assert_eq!(groups[1].profile, None);

    // AUD-026: split degrades deleted profile to None + warning, keeps existing profile.
    assert_eq!(
        resolve_split_profile(Some("gone"), false, &next_profiles),
        (None, Some("gone".to_owned()))
    );
    assert_eq!(
        resolve_split_profile(Some("hex"), false, &next_profiles),
        (Some("hex".to_owned()), None)
    );
    assert_eq!(
        resolve_split_profile(Some("hex"), true, &next_profiles),
        (None, None)
    );

    // AUD-067: workspace group color with hex profile uses u8::MAX sentinel.
    assert_eq!(
        resolve_workspace_group_color(None, Some("hex"), &next_profiles, 0),
        CUSTOM_PROFILE_COLOR_IDX
    );
    let ws_cfg: EddaConfig = toml::from_str(
        r#"
[workspaces.w]
[[workspaces.w.tabs]]
profile = "hex"
group = "Hex Group"
"#,
    )
    .unwrap();
    let cfg = EddaConfig {
        profiles: next_profiles,
        workspaces: ws_cfg.workspaces,
        ..Default::default()
    };
    let plan = crate::workspaces::resolve_workspace_plan(&cfg, "w", Path::new("/tmp")).unwrap();
    assert_eq!(plan.tabs[0].profile.as_deref(), Some("hex"));
    assert_eq!(
        resolve_workspace_group_color(
            plan.tabs[0].color_idx,
            plan.tabs[0].profile.as_deref(),
            &cfg.profiles,
            0
        ),
        CUSTOM_PROFILE_COLOR_IDX
    );
}

#[test]
fn choose_settings_option_ignores_out_of_range_indices_without_panic() {
    let mut cfg = EddaConfig::default();
    for kind in [
        SettingsDropdown::Theme,
        SettingsDropdown::Language,
        SettingsDropdown::FontFamily,
        SettingsDropdown::Opacity,
        SettingsDropdown::Shell,
        SettingsDropdown::Persistence,
        SettingsDropdown::CursorBlink,
        SettingsDropdown::RightClick,
        SettingsDropdown::Scrollback,
        SettingsDropdown::NotifyLongCommand,
        SettingsDropdown::AllowRead,
        SettingsDropdown::AllowSend,
    ] {
        assert!(!apply_dropdown_config_choice(&mut cfg, kind, 999));
    }
    assert!(apply_dropdown_config_choice(
        &mut cfg,
        SettingsDropdown::Language,
        1
    ));
    assert_eq!(cfg.language, crate::i18n::Language::En);
    assert_eq!(cfg.terminal.right_click, crate::config::RightClick::Auto);
    assert!(apply_dropdown_config_choice(
        &mut cfg,
        SettingsDropdown::RightClick,
        2
    ));
    assert_eq!(
        cfg.terminal.right_click,
        crate::config::RightClick::Application
    );
}

#[test]
fn altgr_and_option_composed_chars_pass_to_text_input_without_triggering_overlay_toggles() {
    let ev_cedilla = gpui::KeyDownEvent {
        keystroke: gpui::Keystroke {
            modifiers: gpui::Modifiers {
                alt: true,
                ..Default::default()
            },
            key: "c".into(),
            key_char: Some("ç".into()),
        },
        is_held: false,
        prefer_character_input: true,
    };
    assert!(!crate::config::matches_shortcut(&ev_cedilla, "alt+c"));

    let mut input = crate::ui::text_input::TextInput::new("", false);
    assert!(!crate::config::matches_shortcut(&ev_cedilla, "alt+c"));
    if !crate::config::matches_shortcut(&ev_cedilla, "alt+c")
        && let Some(ch) = ev_cedilla.keystroke.key_char.as_deref()
    {
        input.insert_str(ch);
    }
    assert_eq!(input.text, "ç");

    let ev_reg = gpui::KeyDownEvent {
        keystroke: gpui::Keystroke {
            modifiers: gpui::Modifiers {
                alt: true,
                ..Default::default()
            },
            key: "r".into(),
            key_char: Some("®".into()),
        },
        is_held: false,
        prefer_character_input: true,
    };
    assert!(!crate::config::matches_shortcut(&ev_reg, "alt+r"));
    if !crate::config::matches_shortcut(&ev_reg, "alt+r")
        && let Some(ch) = ev_reg.keystroke.key_char.as_deref()
    {
        input.insert_str(ch);
    }
    assert_eq!(input.text, "ç®");

    let ev_plain_alt_t = gpui::KeyDownEvent {
        keystroke: gpui::Keystroke {
            modifiers: gpui::Modifiers {
                alt: true,
                ..Default::default()
            },
            key: "t".into(),
            key_char: Some("t".into()),
        },
        is_held: false,
        prefer_character_input: false,
    };
    assert!(crate::config::matches_shortcut(&ev_plain_alt_t, "alt+t"));
}

#[test]
fn tab_context_menu_target_survives_reindexing_and_dismisses_when_closed() {
    let mk_tab = |id: u64, pane_id: u64| Tab {
        keep_alive: false,
        id,
        root: PaneNode::Leaf(PaneId(pane_id)),
        focused_pane: PaneId(pane_id),
        zoomed: false,
        is_working: false,
        title_activity: crate::pty::TitleActivity::default(),
        needs_attention: false,
        progress: None,
        custom_title: None,
        active_process: None,
        group_id: None,
        protection_override: Default::default(),
        protection_origin_hint: Default::default(),
    };
    let mut tabs = vec![mk_tab(10, 1), mk_tab(20, 2), mk_tab(30, 3)];
    let target = crate::ui::context_menu::ContextMenuTarget::Tab(20);

    // Removing an earlier tab shifts index from 1 -> 0, but id 20 still resolves cleanly.
    tabs.remove(0);
    assert_eq!(Tab::index_by_id(&tabs, 20), Some(0));
    assert!(matches!(
        target,
        crate::ui::context_menu::ContextMenuTarget::Tab(id)
            if Tab::index_by_id(&tabs, id).is_some()
    ));

    // Removing the target tab itself invalidates the context menu target.
    tabs.remove(0);
    assert_eq!(Tab::index_by_id(&tabs, 20), None);
}

#[test]
fn workspace_wsl_cwd_derives_from_target_dir_without_leaking_unrelated_wsl_pane() {
    use crate::app::workspace_launch::workspace_wsl_cwd_for_dir;

    assert_eq!(
        workspace_wsl_cwd_for_dir(Path::new("/home/dev/project")).as_deref(),
        Some("/home/dev/project")
    );
    assert_eq!(
        workspace_wsl_cwd_for_dir(Path::new(r"\\wsl.localhost\Ubuntu\home\dev\app")).as_deref(),
        Some("/home/dev/app")
    );
    assert_eq!(
        workspace_wsl_cwd_for_dir(Path::new(r"C:\Users\dev\app")),
        None
    );
}
