//! Unit tests for core application helpers.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use gpui::MouseButton;

use super::diff::compute_line_diff;
use super::hover::{
    BlinkTickAction, eval_blink_tick, reset_blink_state, resolve_link_path, should_blink_cursor,
};
use super::layout::merge_progress;
use super::panes::{
    PaneCloseOutcome, build_wsl_hook_args, can_detach_pane_to_tab, configure_wsl_profile_args,
    detach_pane_from_tabs, pop_reopenable_tab, reconcile_active_tab_after_close,
    remove_tab_for_close, resolve_split_profile,
};
use super::profiles::{
    CUSTOM_PROFILE_COLOR_IDX, profile_group_color_idx, reconcile_group_profiles_in,
    set_group_profile_in,
};
use super::render::{
    shell_escape_path, should_sync_cursor_blink_task, tui_drag_button, tui_drag_dedup,
    tui_drag_mod_bits,
};
use super::settings::{apply_dropdown_config_choice, clamp_window_opacity};
use super::tab_groups::{
    close_tab_group_state, move_tab_with_groups, next_tab_index, reposition_tab,
};
use super::tmux_gateway::teardown_tmux_gateway_state;
use super::workspace_launch::resolve_workspace_group_color;
use super::*;
use crate::config::{CursorBlinkConfig, EddaConfig};
use crate::pane::{PaneNode, SplitAxis, SplitId};
use crate::profiles::Profile;
use crate::pty::{ProgressStatus, TermCursorShape, TermSnapshot};
use crate::ui::settings::SettingsDropdown;

fn dummy_tab(id: u64, group_id: Option<TabGroupId>) -> Tab {
    Tab {
        keep_alive: false,
        id,
        root: PaneNode::Leaf(PaneId(id)),
        focused_pane: PaneId(id),
        zoomed: false,
        is_working: false,
        title_activity: Default::default(),
        needs_attention: false,
        progress: None,
        custom_title: None,
        active_process: None,
        group_id,
    }
}

#[test]
fn pending_close_tracks_the_original_tab_or_becomes_a_noop() {
    let mut tabs = vec![dummy_tab(10, None), dummy_tab(20, None)];
    let id = tabs[1].id;
    tabs.swap(0, 1);
    assert_eq!(Tab::index_by_id(&tabs, id), Some(0));
    tabs.remove(0);
    tabs.push(dummy_tab(30, None));
    assert_eq!(Tab::index_by_id(&tabs, id), None);
}

#[test]
fn compute_line_diff_detects_added_removed_and_same_lines() {
    let before = vec!["Mem:  100  50".to_owned(), "Swap:   8   0".to_owned()];
    let after = vec![
        "Mem:  100  60".to_owned(),
        "Swap:   8   0".to_owned(),
        "Extra:  1".to_owned(),
    ];
    let rows = compute_line_diff(&before, &after);
    assert_eq!(
        rows,
        vec![
            DiffRow::Removed("Mem:  100  50".to_owned()),
            DiffRow::Added("Mem:  100  60".to_owned()),
            DiffRow::Same("Swap:   8   0".to_owned()),
            DiffRow::Added("Extra:  1".to_owned()),
        ]
    );
}

#[test]
fn dropping_on_either_side_of_a_gap_changes_membership_without_moving() {
    let mut tabs = vec![
        dummy_tab(1, Some(10)),
        dummy_tab(2, None),
        dummy_tab(3, None),
    ];
    let mut active = 1;
    assert!(reposition_tab(&mut tabs, &mut active, 1, TabDrop::After(0)));
    assert_eq!(tabs[1].group_id, Some(10));
    assert!(reposition_tab(
        &mut tabs,
        &mut active,
        1,
        TabDrop::Before(2)
    ));
    assert_eq!(tabs[1].group_id, None);
    assert_eq!(tabs[active].id, 2);
}

#[test]
fn dropping_in_gutters_respects_group_boundaries() {
    let mut tabs = vec![
        dummy_tab(1, Some(10)),
        dummy_tab(2, Some(10)),
        dummy_tab(3, Some(20)),
    ];
    let mut active = 1;
    assert!(reposition_tab(&mut tabs, &mut active, 1, TabDrop::Gap(2)));
    assert_eq!(tabs[1].group_id, None);
    assert!(reposition_tab(&mut tabs, &mut active, 1, TabDrop::After(0)));
    assert!(reposition_tab(&mut tabs, &mut active, 2, TabDrop::Gap(1)));
    assert!(tabs.iter().all(|tab| tab.group_id == Some(10)));
    assert!(reposition_tab(&mut tabs, &mut active, 2, TabDrop::Gap(0)));
    assert_eq!(tabs[0].group_id, None);
    assert_eq!(tabs[active].id, 2);
}

#[test]
fn dropping_at_end_leaves_the_group_even_for_the_last_tab() {
    let mut tabs = vec![
        dummy_tab(1, None),
        dummy_tab(2, Some(10)),
        dummy_tab(3, Some(10)),
    ];
    let mut active = 1;
    assert!(reposition_tab(&mut tabs, &mut active, 0, TabDrop::After(2)));
    assert_eq!(tabs[active].id, 2);
    assert_eq!(tabs[2].id, 1);
    assert_eq!(tabs[2].group_id, Some(10));
    assert!(reposition_tab(&mut tabs, &mut active, 2, TabDrop::End));
    assert_eq!(tabs[2].group_id, None);
    assert!(!reposition_tab(&mut tabs, &mut active, 2, TabDrop::End));
}

#[test]
fn move_tab_with_groups_jumps_cleanly_left_and_right() {
    let mut tabs = vec![
        dummy_tab(1, Some(10)),
        dummy_tab(2, Some(10)),
        dummy_tab(3, None),
    ];
    let mut active = 2;

    // Ungrouped tab moving left past a 2-tab group should jump to index 0 (not get stuck).
    assert!(move_tab_with_groups(&mut tabs, &mut active, -1));
    assert_eq!(active, 0);
    assert_eq!(tabs.iter().map(|t| t.id).collect::<Vec<_>>(), vec![3, 1, 2]);

    // Moving right jumps back past the 2-tab group to index 2.
    assert!(move_tab_with_groups(&mut tabs, &mut active, 1));
    assert_eq!(active, 2);
    assert_eq!(tabs.iter().map(|t| t.id).collect::<Vec<_>>(), vec![1, 2, 3]);

    // Reordering within a group swaps members.
    active = 0;
    assert!(move_tab_with_groups(&mut tabs, &mut active, 1));
    assert_eq!(active, 1);
    assert_eq!(tabs.iter().map(|t| t.id).collect::<Vec<_>>(), vec![2, 1, 3]);

    // Moving the group right past ungrouped tab 3 moves the whole group block contiguously.
    assert!(move_tab_with_groups(&mut tabs, &mut active, 1));
    assert_eq!(active, 2);
    assert_eq!(tabs.iter().map(|t| t.id).collect::<Vec<_>>(), vec![3, 2, 1]);
}

#[test]
fn next_tab_index_skips_collapsed_groups() {
    let tabs = vec![
        dummy_tab(1, None),
        dummy_tab(2, Some(10)),
        dummy_tab(3, Some(10)),
        dummy_tab(4, None),
    ];
    let groups = vec![TabGroup {
        profile: None,
        id: 10,
        name: "work".to_owned(),
        color_idx: 0,
        collapsed: true,
    }];
    assert_eq!(next_tab_index(&tabs, &groups, 0, 1), Some(3));
    assert_eq!(next_tab_index(&tabs, &groups, 3, -1), Some(0));
}

#[test]
fn shell_escape_path_quotes_spaces_and_single_quotes() {
    assert_eq!(
        shell_escape_path("/tmp/simple_file-1.txt"),
        "/tmp/simple_file-1.txt"
    );
    assert_eq!(shell_escape_path("/tmp/my file.txt"), "'/tmp/my file.txt'");
    assert_eq!(shell_escape_path("/tmp/it's.txt"), "'/tmp/it'\\''s.txt'");
}

#[test]
fn painted_layout_row_at_y_handles_fractional_hidpi_rows() {
    // Simulate 40 rows painted at 18.45px pitch (e.g. fractional HiDPI rounding vs 19px nominal).
    let layout = PanePaintedLayout {
        origin_x: 12.0,
        origin_y: 44.0,
        cell_w: Some(9.5),
        line_h: 18.45,
        row_count: 40,
    };
    assert_eq!(layout.row_at_y(0.0), Some(0));
    assert_eq!(layout.row_at_y(44.5), Some(0));
    // Clicking the center of row 34 must land on row 34 (not drift to row 33).
    let row34_mid = 44.0 + 34.5 * 18.45;
    assert_eq!(layout.row_at_y(row34_mid), Some(34));
    assert_eq!(layout.row_at_y(5000.0), Some(39));
}

fn dummy_snapshot(
    cursor_visible: bool,
    cursor_shape: TermCursorShape,
    cursor_blinking: bool,
) -> TermSnapshot {
    TermSnapshot {
        generation: 0,
        title: String::new(),
        cursor_col: 0,
        cursor_row: 0,
        cursor_visible,
        cursor_shape,
        cursor_blinking,
        display_offset: 0,
        history_size: 0,
        viewport_top_abs: 0,
        exited: false,
        progress: None,
        last_exit_code: None,
        osc7: None,
        lines: Vec::new(),
        images: Vec::new(),
    }
}

#[test]
fn merge_progress_enforces_error_set_pause_indeterminate_priority() {
    let mut acc = None;
    acc = merge_progress(acc, Some(ProgressStatus::Indeterminate));
    assert_eq!(acc, Some(ProgressStatus::Indeterminate));

    acc = merge_progress(acc, Some(ProgressStatus::Pause(40)));
    assert_eq!(acc, Some(ProgressStatus::Pause(40)));

    // Lower priority must not overwrite Pause.
    assert_eq!(
        merge_progress(acc, Some(ProgressStatus::Indeterminate)),
        Some(ProgressStatus::Pause(40))
    );

    acc = merge_progress(acc, Some(ProgressStatus::Set(75)));
    assert_eq!(acc, Some(ProgressStatus::Set(75)));
    assert_eq!(
        merge_progress(acc, Some(ProgressStatus::Pause(90))),
        Some(ProgressStatus::Set(75))
    );

    acc = merge_progress(acc, Some(ProgressStatus::Error(12)));
    assert_eq!(acc, Some(ProgressStatus::Error(12)));
    assert_eq!(
        merge_progress(acc, Some(ProgressStatus::Set(100))),
        Some(ProgressStatus::Error(12))
    );
    assert_eq!(merge_progress(acc, None), Some(ProgressStatus::Error(12)));
}

#[test]
fn cursor_blink_respects_config_shape_and_visibility() {
    let steady_block = dummy_snapshot(true, TermCursorShape::Block, false);
    let blink_beam = dummy_snapshot(true, TermCursorShape::Beam, true);
    let hidden_shape = dummy_snapshot(true, TermCursorShape::Hidden, true);
    let invisible = dummy_snapshot(false, TermCursorShape::Block, true);

    assert!(!should_blink_cursor(None, CursorBlinkConfig::On));
    assert!(!should_blink_cursor(
        Some(&hidden_shape),
        CursorBlinkConfig::On
    ));
    assert!(!should_blink_cursor(
        Some(&invisible),
        CursorBlinkConfig::On
    ));

    assert!(!should_blink_cursor(
        Some(&steady_block),
        CursorBlinkConfig::Auto
    ));
    assert!(should_blink_cursor(
        Some(&blink_beam),
        CursorBlinkConfig::Auto
    ));
    assert!(should_blink_cursor(
        Some(&steady_block),
        CursorBlinkConfig::On
    ));
    assert!(!should_blink_cursor(
        Some(&blink_beam),
        CursorBlinkConfig::Off
    ));
}

#[test]
fn window_opacity_clamps_and_rejects_non_finite() {
    assert_eq!(clamp_window_opacity(1.0), 1.0);
    assert!((clamp_window_opacity(0.75) - 0.75).abs() < 1e-6);
    assert_eq!(clamp_window_opacity(0.05), 0.2);
    assert_eq!(clamp_window_opacity(2.5), 1.0);
    assert_eq!(clamp_window_opacity(f32::NAN), 1.0);
    assert_eq!(clamp_window_opacity(f32::INFINITY), 1.0);
}

#[test]
fn workspace_launch_plan_resolves_nested_layout_and_link_paths() {
    let cfg: EddaConfig = toml::from_str(
        r#"
[workspaces.dev]
root = "/tmp"
[[workspaces.dev.tabs]]
title = "Code"
group = "Dev"
color = 3
  [workspaces.dev.tabs.layout]
  type = "split"
  axis = "vertical"
  ratio = 0.7
  [workspaces.dev.tabs.layout.first]
  type = "leaf"
  command = "nvim"
  focus = true
  [workspaces.dev.tabs.layout.second]
  type = "leaf"
  cwd = "sub"
  command = "cargo watch"
"#,
    )
    .expect("valid workspace config");
    let plan = crate::workspaces::resolve_workspace_plan(&cfg, "dev", Path::new("/"))
        .expect("workspace plan should resolve");
    assert_eq!(plan.tabs.len(), 1);
    assert_eq!(plan.tabs[0].group.as_deref(), Some("Dev"));
    assert_eq!(plan.tabs[0].color_idx, Some(3));
    assert_eq!(
        resolve_link_path("src/main.rs", Path::new("/repo")),
        PathBuf::from("/repo/src/main.rs")
    );
    assert_eq!(
        resolve_link_path("/etc/hosts", Path::new("/repo")),
        PathBuf::from("/etc/hosts")
    );
}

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
        },
        ClosedTabRecord {
            group_id: Some(7),
            profile: Some("deleted".to_owned()),
            cwd: PathBuf::from("/tmp/b"),
            wsl_cwd: None,
            custom_title: Some("B".to_owned()),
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
        },
        TabGroup {
            profile: Some("gone".to_owned()),
            id: 2,
            name: "Gone".to_owned(),
            color_idx: 1,
            collapsed: false,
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
    use super::workspace_launch::workspace_wsl_cwd_for_dir;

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
