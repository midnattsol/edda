use super::*;

fn make_gateway_state(
    group_id: TabGroupId,
    windows: &[(u64, u64)],
    panes: &[(u64, PaneId)],
) -> TmuxGatewayState {
    TmuxGatewayState {
        group_id,
        window_to_tab_id: windows.iter().copied().collect(),
        tmux_pane_to_edda: panes.iter().copied().collect(),
        pending_cmds: VecDeque::new(),
        saw_initial_guard: true,
    }
}

#[test]
fn can_detach_pane_to_tab_blocks_tmux_managed_panes() {
    let mut tmux_pane_map = HashMap::new();
    tmux_pane_map.insert(PaneId(42), (PaneId(1), 7));

    assert!(!can_detach_pane_to_tab(&tmux_pane_map, PaneId(42)));
    assert!(can_detach_pane_to_tab(&tmux_pane_map, PaneId(1)));
    assert!(can_detach_pane_to_tab(&tmux_pane_map, PaneId(99)));
}

#[test]
fn teardown_tmux_gateway_state_cleans_tabs_panes_group_and_active_tab() {
    let gw_id = PaneId(10);
    let tmux_group_id = 100;
    let mut tabs = vec![
        dummy_tab(1, None),       // normal tab 0
        dummy_tab(10, None),      // gateway host tab 1
        dummy_tab(20, Some(100)), // tmux window 1
        dummy_tab(21, Some(100)), // tmux window 2
        dummy_tab(2, None),       // normal tab 4
    ];
    let mut tab_groups = vec![TabGroup {
        profile: None,
        id: tmux_group_id,
        name: "tmux".to_owned(),
        color_idx: 2,
        collapsed: false,
        default_protected: false,
    }];
    let mut active_tab = 4; // tab id=2

    let mut tmux_gateways = HashMap::new();
    tmux_gateways.insert(
        gw_id,
        make_gateway_state(
            tmux_group_id,
            &[(1, 20), (2, 21)],
            &[(101, PaneId(20)), (102, PaneId(21))],
        ),
    );
    let mut tmux_pane_map = HashMap::new();
    tmux_pane_map.insert(PaneId(20), (gw_id, 101));
    tmux_pane_map.insert(PaneId(21), (gw_id, 102));
    tmux_pane_map.insert(PaneId(999), (PaneId(888), 1)); // unrelated gateway

    let (removed_gid, mut cleaned_panes) = teardown_tmux_gateway_state(
        gw_id,
        &mut tabs,
        &mut tab_groups,
        &mut active_tab,
        &mut tmux_gateways,
        &mut tmux_pane_map,
    )
    .expect("gateway should tear down");
    cleaned_panes.sort_by_key(|p| p.0);

    assert_eq!(removed_gid, tmux_group_id);
    assert_eq!(cleaned_panes, vec![PaneId(20), PaneId(21)]);
    assert!(!tmux_gateways.contains_key(&gw_id));
    assert!(!tmux_pane_map.contains_key(&PaneId(20)));
    assert!(!tmux_pane_map.contains_key(&PaneId(21)));
    assert!(tmux_pane_map.contains_key(&PaneId(999)));
    assert!(tab_groups.is_empty());
    assert_eq!(
        tabs.iter().map(|t| t.id).collect::<Vec<_>>(),
        vec![1, 10, 2]
    );
    assert_eq!(active_tab, 2); // still pointing to tab id=2
}

#[test]
fn force_close_tab_gateway_invariants_clamp_and_track_removed_active() {
    // Case 1: Closing the last tab (which hosts a gateway) clamps active_tab before teardown
    // and detects that the active tmux window tab was removed during teardown.
    let gw_id = PaneId(10);
    let mut tabs = vec![
        dummy_tab(1, None),
        dummy_tab(20, Some(100)), // active tmux tab (idx 1)
        dummy_tab(10, None),      // gateway tab at end (idx 2)
    ];
    let mut tab_groups = vec![TabGroup {
        profile: None,
        id: 100,
        name: "tmux".to_owned(),
        color_idx: 2,
        collapsed: false,
        default_protected: false,
    }];
    let mut active_tab = 1; // tab id=20 (tmux window)
    let mut tmux_gateways = HashMap::new();
    tmux_gateways.insert(
        gw_id,
        make_gateway_state(100, &[(1, 20)], &[(101, PaneId(20))]),
    );
    let mut tmux_pane_map = HashMap::new();
    tmux_pane_map.insert(PaneId(20), (gw_id, 101));

    // Step 1: remove gateway tab at idx 2.
    let (_removed, active_id, removed_active) =
        remove_tab_for_close(&mut tabs, &mut active_tab, 2).unwrap();
    assert!(!removed_active);
    assert_eq!(active_tab, 1);

    // Step 2: simulate cleanup_pane tearing down the gateway.
    teardown_tmux_gateway_state(
        gw_id,
        &mut tabs,
        &mut tab_groups,
        &mut active_tab,
        &mut tmux_gateways,
        &mut tmux_pane_map,
    );

    // Step 3: reconcile active_tab and removed_active.
    let final_removed_active =
        reconcile_active_tab_after_close(&tabs, &mut active_tab, active_id, removed_active);
    assert!(final_removed_active);
    assert_eq!(tabs.len(), 1);
    assert_eq!(active_tab, 0);

    // Case 2: Closing active tab when active_tab is at the end clamps active_tab before cleanup.
    let mut tabs2 = vec![dummy_tab(1, None), dummy_tab(2, None)];
    let mut active2 = 1;
    let (_rem2, aid2, ra2) = remove_tab_for_close(&mut tabs2, &mut active2, 1).unwrap();
    assert!(ra2);
    assert_eq!(active2, 0);
    assert!(reconcile_active_tab_after_close(
        &tabs2,
        &mut active2,
        aid2,
        ra2
    ));
    assert_eq!(active2, 0);
}

#[test]
fn close_tab_group_state_tears_down_gateway_without_panicking_and_preserves_outside_active() {
    let gw_id = PaneId(10);
    let gid = 100;
    let mut tabs = vec![
        dummy_tab(10, Some(gid)), // gateway host inside group
        dummy_tab(20, Some(gid)), // tmux window 1
        dummy_tab(21, Some(gid)), // tmux window 2
        dummy_tab(50, None),      // outside tab (active)
    ];
    let mut tab_groups = vec![TabGroup {
        profile: None,
        id: gid,
        name: "tmux".to_owned(),
        color_idx: 2,
        collapsed: false,
        default_protected: false,
    }];
    let mut active_tab = 3; // tab id=50
    let mut tmux_gateways = HashMap::new();
    tmux_gateways.insert(
        gw_id,
        make_gateway_state(
            gid,
            &[(1, 20), (2, 21)],
            &[(101, PaneId(20)), (102, PaneId(21))],
        ),
    );
    let mut tmux_pane_map = HashMap::new();
    tmux_pane_map.insert(PaneId(20), (gw_id, 101));
    tmux_pane_map.insert(PaneId(21), (gw_id, 102));

    let (removed_active, mut cleaned) = close_tab_group_state(
        gid,
        &mut tabs,
        &mut tab_groups,
        &mut active_tab,
        &mut tmux_gateways,
        &mut tmux_pane_map,
    );
    cleaned.sort_by_key(|p| p.0);

    assert!(!removed_active);
    assert_eq!(active_tab, 0);
    assert_eq!(tabs.iter().map(|t| t.id).collect::<Vec<_>>(), vec![50]);
    assert!(tab_groups.is_empty());
    assert!(tmux_gateways.is_empty());
    assert!(tmux_pane_map.is_empty());
    assert_eq!(cleaned, vec![PaneId(10), PaneId(20), PaneId(21)]);
}

#[test]
fn close_tab_group_state_marks_removed_active_when_active_tab_was_in_group() {
    let gw_id = PaneId(10);
    let gid = 100;
    let mut tabs = vec![
        dummy_tab(1, None),       // normal tab outside group
        dummy_tab(20, Some(gid)), // active tmux window in group
        dummy_tab(10, None),      // gateway host outside group
    ];
    let mut tab_groups = vec![TabGroup {
        profile: None,
        id: gid,
        name: "tmux".to_owned(),
        color_idx: 2,
        collapsed: false,
        default_protected: false,
    }];
    let mut active_tab = 1; // tab id=20
    let mut tmux_gateways = HashMap::new();
    tmux_gateways.insert(
        gw_id,
        make_gateway_state(gid, &[(1, 20)], &[(101, PaneId(20))]),
    );
    let mut tmux_pane_map = HashMap::new();
    tmux_pane_map.insert(PaneId(20), (gw_id, 101));

    let (removed_active, cleaned) = close_tab_group_state(
        gid,
        &mut tabs,
        &mut tab_groups,
        &mut active_tab,
        &mut tmux_gateways,
        &mut tmux_pane_map,
    );

    assert!(removed_active);
    assert_eq!(cleaned, vec![PaneId(20)]);
    assert!(tmux_gateways.is_empty());
    assert!(tab_groups.is_empty());
    assert_eq!(tabs.iter().map(|t| t.id).collect::<Vec<_>>(), vec![1, 10]);
    assert!(active_tab < tabs.len());
}

#[test]
fn should_sync_cursor_blink_task_matches_state_transitions() {
    assert!(!should_sync_cursor_blink_task(false, false));
    assert!(!should_sync_cursor_blink_task(true, true));
    assert!(should_sync_cursor_blink_task(false, true));
    assert!(should_sync_cursor_blink_task(true, false));
}

#[test]
fn tui_drag_button_and_dedup_handle_release_recovery_and_cell_changes() {
    assert_eq!(tui_drag_button(0), MouseButton::Left);
    assert_eq!(tui_drag_button(1), MouseButton::Middle);
    assert_eq!(tui_drag_button(2), MouseButton::Right);
    assert_eq!(tui_drag_mod_bits(true, false, true), 0b101);

    let mut last = None;
    let p1 = PaneId(1);
    let p2 = PaneId(2);

    // First move in cell (3, 4) sends.
    assert_eq!(
        tui_drag_dedup(&mut last, Some(MouseButton::Left), p1, 3, 4, 0, 0),
        Ok(true)
    );
    // Same cell, button, pane, and modifiers deduplicates.
    assert_eq!(
        tui_drag_dedup(&mut last, Some(MouseButton::Left), p1, 3, 4, 0, 0),
        Ok(false)
    );
    // Modifier change sends.
    assert_eq!(
        tui_drag_dedup(&mut last, Some(MouseButton::Left), p1, 3, 4, 0, 1),
        Ok(true)
    );
    // Cell change sends.
    assert_eq!(
        tui_drag_dedup(&mut last, Some(MouseButton::Left), p1, 3, 5, 0, 1),
        Ok(true)
    );
    // Pane change sends.
    assert_eq!(
        tui_drag_dedup(&mut last, Some(MouseButton::Left), p2, 3, 5, 0, 1),
        Ok(true)
    );
    // Button mismatch or None recovers by returning Err(()) and clearing `last`.
    assert_eq!(
        tui_drag_dedup(&mut last, Some(MouseButton::Right), p2, 3, 5, 0, 1),
        Err(())
    );
    assert_eq!(last, None);
    assert_eq!(tui_drag_dedup(&mut last, None, p2, 3, 5, 1, 0), Err(()));
    assert_eq!(last, None);
}

#[test]
fn cli_profile_launch_failure_triggers_fallback_and_reports_error() {
    let (ok, err) = resolve_cli_profile_launch("audit_sec", |_| {
        Err("audit_sec: missing or locked secret KEY".to_owned())
    });
    assert!(!ok);
    assert_eq!(
        err.as_deref(),
        Some("audit_sec: missing or locked secret KEY")
    );

    let (ok2, err2) = resolve_cli_profile_launch("demo", |_| Ok(()));
    assert!(ok2);
    assert!(err2.is_none());
}

#[test]
fn headless_pane_close_updates_tabs_splits_and_focus_requirements() {
    let mut tabs = vec![
        dummy_tab(1, None),
        Tab {
            keep_alive: false,
            id: 2,
            root: PaneNode::Split {
                id: SplitId(100),
                axis: SplitAxis::Horizontal,
                ratio: 0.5,
                first: Box::new(PaneNode::Leaf(PaneId(20))),
                second: Box::new(PaneNode::Leaf(PaneId(21))),
            },
            focused_pane: PaneId(20),
            zoomed: false,
            is_working: false,
            title_activity: Default::default(),
            needs_attention: false,
            progress: None,
            custom_title: None,
            active_process: None,
            group_id: None,
            protection_override: Default::default(),
            protection_origin_hint: Default::default(),
        },
    ];
    let mut active_tab = 1;
    let mut gws = HashMap::new();

    // Exited background tab (idx 0) shifts active_tab cleanly without marking removed_active.
    assert_eq!(
        detach_pane_from_tabs(PaneId(1), &mut tabs, &mut active_tab, &mut gws),
        Some(PaneCloseOutcome::TabRemoved {
            removed_active: false
        })
    );
    assert_eq!(tabs.len(), 1);
    assert_eq!(active_tab, 0);

    // Exited focused leaf inside split retargets focus to remaining leaf.
    assert_eq!(
        detach_pane_from_tabs(PaneId(20), &mut tabs, &mut active_tab, &mut gws),
        Some(PaneCloseOutcome::SplitUpdated {
            tab_idx: 0,
            focused_changed: true,
        })
    );
    assert_eq!(tabs[0].focused_pane, PaneId(21));

    // Closing final leaf empties tabs and marks removed_active.
    assert_eq!(
        detach_pane_from_tabs(PaneId(21), &mut tabs, &mut active_tab, &mut gws),
        Some(PaneCloseOutcome::TabRemoved {
            removed_active: true
        })
    );
    assert!(tabs.is_empty());
}
