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
        protection_override: Default::default(),
        protection_origin_hint: Default::default(),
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
        default_protected: false,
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

#[test]
fn m3_zero_downgrade_transitions_preserve_protection_and_origin() {
    use edda::protection::{
        ProtectionOrigin, ProtectionOverride, detach_protection_for_destination,
        materialize_protection_before_group_leave, materialize_protection_on_group_disable,
        reopen_protection_for_destination, resolve_protection, summarize_group_protection,
    };

    // 1. Group default_protected protects inherited tabs; disabling group default materializes them.
    let (ov_disable, orig_disable) = materialize_protection_on_group_disable(
        ProtectionOverride::Inherit,
        ProtectionOrigin::None,
        true,
    );
    assert_eq!(ov_disable, ProtectionOverride::Protected);
    assert_eq!(orig_disable, ProtectionOrigin::TabOverride);
    assert!(resolve_protection(ov_disable, orig_disable, false).protected);

    // 2. Dragging / moving a protected tab out of a default_protected group never silently downgrades.
    let mut tabs = vec![
        Tab {
            group_id: Some(10),
            protection_override: ProtectionOverride::Inherit,
            protection_origin_hint: ProtectionOrigin::None,
            ..dummy_tab(1, Some(10))
        },
        Tab {
            group_id: Some(20),
            protection_override: ProtectionOverride::Inherit,
            protection_origin_hint: ProtectionOrigin::None,
            ..dummy_tab(2, Some(20))
        },
    ];
    let groups = vec![
        TabGroup {
            profile: None,
            id: 10,
            name: "Prod".to_owned(),
            color_idx: 0,
            collapsed: false,
            default_protected: true,
        },
        TabGroup {
            profile: None,
            id: 20,
            name: "Dev".to_owned(),
            color_idx: 1,
            collapsed: false,
            default_protected: false,
        },
    ];
    let mut active = 0usize;
    assert!(super::tab_groups::reposition_tab_with_groups(
        &mut tabs,
        &groups,
        &mut active,
        0,
        TabDrop::End
    ));
    let moved_tab = tabs.iter().find(|t| t.id == 1).unwrap();
    assert_eq!(moved_tab.group_id, None);
    let moved_eff = resolve_protection(
        moved_tab.protection_override,
        moved_tab.protection_origin_hint,
        false,
    );
    assert!(moved_eff.protected);
    assert_eq!(moved_eff.origin, ProtectionOrigin::TabOverride);

    // 3. Explicit WorkspaceRule / MigratedProfile origin survives ungroup and reopen.
    let (mat_ov, mat_orig) = materialize_protection_before_group_leave(
        ProtectionOverride::Protected,
        ProtectionOrigin::WorkspaceRule,
        true,
    );
    assert_eq!(mat_ov, ProtectionOverride::Protected);
    assert_eq!(mat_orig, ProtectionOrigin::WorkspaceRule);

    let (reopen_ov, reopen_orig) = reopen_protection_for_destination(
        ProtectionOverride::Inherit,
        ProtectionOrigin::None,
        true,
        false,
    );
    assert_eq!(reopen_ov, ProtectionOverride::Protected);
    assert_eq!(reopen_orig, ProtectionOrigin::TabOverride);

    // 4. Detaching a split pane from a protected tab into an ungrouped tab preserves protection.
    let src_eff = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::MigratedProfile,
        false,
    );
    let (det_ov, det_orig) = detach_protection_for_destination(src_eff, false);
    assert_eq!(det_ov, ProtectionOverride::Protected);
    assert_eq!(det_orig, ProtectionOrigin::MigratedProfile);

    // 5. Group protection summary aggregates partial vs full vs none cleanly.
    let full = summarize_group_protection([src_eff, moved_eff]);
    assert!(matches!(
        full,
        edda::protection::GroupProtectionSummary::Full { total_tabs: 2 }
    ));
}

#[test]
fn m3_profile_label_removes_prod_prefix_and_retains_migration_lookup() {
    let mut cfg = EddaConfig::default();
    cfg.profiles.insert(
        "prod".to_owned(),
        Profile {
            name: "Production".to_owned(),
            production: true,
            ..Profile::default()
        },
    );
    cfg.security
        .auto_protect_profile_ids
        .insert("prod".to_owned());
    let p = cfg.profiles.get("prod").unwrap();
    // UI label must NOT prepend "PROD · " anymore.
    assert_eq!(p.label("prod"), "Production");
    assert!(cfg.security.auto_protect_profile_ids.contains("prod"));
}

#[test]
fn m3_paste_policy_and_confirmation_token_defer_cr_until_verified() {
    use edda::policy::{
        ConfirmationError, ConfirmationToken, PolicyDecisionKind, PolicyEngine,
        PolicyEvaluationRequest, PolicyHookKind, PolicyHostSettings, WriteSource,
        scan_and_format_paste_preview,
    };
    use edda::protection::{
        EffectiveProtection, ProtectionOrigin, ProtectionOverride, ProtectionTarget,
        ProtectionTargetDigest,
    };

    let settings = PolicyHostSettings::default();
    let snippet_text = "rm -rf /tmp/a\nrm -rf /tmp/b";
    let scan = scan_and_format_paste_preview(snippet_text);
    assert!(scan.is_multiline);

    let prot = EffectiveProtection {
        protected: true,
        origin: ProtectionOrigin::TabOverride,
        override_mode: ProtectionOverride::Protected,
    };
    let target = ProtectionTarget {
        window_id: 1,
        tab_id: 10,
        pane_id: 100,
        protection: prot,
    };
    let epoch1 = 1u64;
    let digest1 = ProtectionTargetDigest::compute(epoch1, &[target]);
    let hash = PolicyEvaluationRequest::hash_payload(snippet_text.as_bytes());
    let req = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforePaste,
        source: WriteSource::Snippet,
        target_digest: digest1.clone(),
        targets: vec![target],
        payload_hash: hash.clone(),
        payload_bytes: snippet_text.len(),
        paste_scan: Some(scan),
        has_running_process: false,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        command_preview: None,
        shell_capable_preexec: false,
        plugin_id_actor: None,
    };
    let verdict = PolicyEngine::evaluate_sync(&req, &settings);
    assert_eq!(verdict.decision, PolicyDecisionKind::Confirm);

    // Token validation fails if protection epoch/target changes while dialog is open.
    let token = ConfirmationToken::issue(digest1.clone(), hash.clone(), Duration::from_secs(60));
    let digest2 = ProtectionTargetDigest::compute(epoch1 + 1, &[target]);
    assert_eq!(
        token.consume(&digest2, &hash).unwrap_err(),
        ConfirmationError::TargetMismatch
    );
    // Still unconsumed until exact matching digest & payload hash is presented.
    assert!(token.consume(&digest1, &hash).is_ok());
    // Single-use: second consume fails.
    assert_eq!(
        token.consume(&digest1, &hash).unwrap_err(),
        ConfirmationError::AlreadyConsumed
    );
}

#[test]
fn m3_broadcast_excludes_protected_and_revalidates_digest() {
    use edda::policy::{
        PolicyDecisionKind, PolicyEngine, PolicyEvaluationRequest, PolicyHookKind,
        PolicyHostSettings, WriteSource,
    };
    use edda::protection::{
        EffectiveProtection, ProtectionOrigin, ProtectionOverride, ProtectionTarget,
        ProtectionTargetDigest,
    };

    let settings = PolicyHostSettings::default();
    let prot_target = ProtectionTarget {
        window_id: 1,
        tab_id: 2,
        pane_id: 20,
        protection: EffectiveProtection {
            protected: true,
            origin: ProtectionOrigin::GroupDefault,
            override_mode: ProtectionOverride::Inherit,
        },
    };
    let digest = ProtectionTargetDigest::compute(3, &[prot_target]);
    let req_no_opt_in = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforeBroadcast,
        source: WriteSource::Broadcast,
        target_digest: digest.clone(),
        targets: vec![prot_target],
        payload_hash: PolicyEvaluationRequest::hash_payload(b"echo hi"),
        payload_bytes: 7,
        paste_scan: None,
        has_running_process: false,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        command_preview: None,
        shell_capable_preexec: false,
        plugin_id_actor: None,
    };
    assert_eq!(
        PolicyEngine::evaluate_sync(&req_no_opt_in, &settings).decision,
        PolicyDecisionKind::Deny
    );

    let mut req_opted_in = req_no_opt_in;
    req_opted_in.explicit_broadcast_opt_in = true;
    assert_eq!(
        PolicyEngine::evaluate_sync(&req_opted_in, &settings).decision,
        PolicyDecisionKind::Allow
    );
}

#[test]
fn m3_event_bus_and_shell_capability_exports_work_cleanly() {
    use edda::plugin_host::{PluginEventBus, PluginEventKind, PluginEventPayload};
    let bus = PluginEventBus::new();
    assert!(!bus.has_subscribers(PluginEventKind::TabProtectionChanged));
    // Verify published events are skipped cleanly when no subscribers exist.
    bus.publish(PluginEventPayload::WindowClosed {
        schema_version: 1,
        window_id: "w1".to_owned(),
    });
    assert!(!bus.has_subscribers(PluginEventKind::WindowClosed));
}

#[test]
fn gate2_migrated_profile_opt_out_stops_auto_protect() {
    use crate::config::SecurityConfig;
    use edda::protection::{ProtectionOrigin, ProtectionOverride, resolve_protection};

    let mut security = SecurityConfig::default();
    security
        .migrated_production_profiles
        .insert("prod".to_owned());
    security.auto_protect_profile_ids.insert("prod".to_owned());

    // Helper predicate mirrors `is_migrated_protected_profile` & `root_has_migrated_profile`.
    let is_auto_protected =
        |sec: &SecurityConfig, profile_id: &str| sec.auto_protect_profile_ids.contains(profile_id);

    assert!(is_auto_protected(&security, "prod"));
    let (ov, hint) = if is_auto_protected(&security, "prod") {
        (
            ProtectionOverride::Protected,
            ProtectionOrigin::MigratedProfile,
        )
    } else {
        (ProtectionOverride::Inherit, ProtectionOrigin::None)
    };
    let eff = resolve_protection(ov, hint, false);
    assert!(eff.protected);
    assert_eq!(eff.origin, ProtectionOrigin::MigratedProfile);

    // User opts out by removing "prod" from `auto_protect_profile_ids`, even though
    // `migrated_production_profiles` tombstone remains populated!
    security.auto_protect_profile_ids.remove("prod");
    assert!(!is_auto_protected(&security, "prod"));
    let (ov_after, hint_after) = if is_auto_protected(&security, "prod") {
        (
            ProtectionOverride::Protected,
            ProtectionOrigin::MigratedProfile,
        )
    } else {
        (ProtectionOverride::Inherit, ProtectionOrigin::None)
    };
    let eff_after = resolve_protection(ov_after, hint_after, false);
    assert!(!eff_after.protected);
    assert_eq!(eff_after.origin, ProtectionOrigin::None);

    // Empty root with opted-out profile returns false cleanly.
    let node = PaneNode::Leaf(PaneId(42));
    assert!(!session_io::root_has_migrated_profile(
        &node,
        &HashMap::new(),
        &security
    ));
}

#[test]
fn gate2_policy_hooks_before_command_fail_closed_protection_change_and_redaction() {
    use edda::plugin_host::{PluginHost, redact_terminal_buffer_for_plugin};
    use edda::policy::{
        ExternalWritePolicy, PolicyDecisionKind, PolicyEnforcement, PolicyEngine,
        PolicyEvaluationRequest, PolicyHookKind, PolicyHostSettings, PolicyVerdictReason,
        ProtectionChangeContext, WriteSource,
    };
    use edda::protection::{
        EffectiveProtection, ProtectionOrigin, ProtectionOverride, ProtectionTarget,
        ProtectionTargetDigest,
    };

    let prot = EffectiveProtection {
        protected: true,
        origin: ProtectionOrigin::TabOverride,
        override_mode: ProtectionOverride::Protected,
    };
    let target = ProtectionTarget {
        window_id: 1,
        tab_id: 10,
        pane_id: 99,
        protection: prot,
    };
    let digest = ProtectionTargetDigest::compute(1, &[target]);

    // 1. BeforeCommand honors shell capability flag and evaluates cleanly with PluginHost.
    let host = PluginHost::new();
    let cmd_req = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforeCommand,
        source: WriteSource::Snippet,
        target_digest: digest.clone(),
        targets: vec![target],
        payload_hash: PolicyEvaluationRequest::hash_payload(b"rm -rf /tmp/x"),
        payload_bytes: 13,
        paste_scan: None,
        has_running_process: false,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        command_preview: Some("rm -rf /tmp/x".to_owned()),
        shell_capable_preexec: false,
        plugin_id_actor: None,
    };
    let settings = PolicyHostSettings::default();
    let sync_cmd = PolicyEngine::evaluate_with_plugins(&cmd_req, &settings, Some(&host));
    assert_eq!(sync_cmd.decision, PolicyDecisionKind::Allow);
    assert!(
        !crate::pty::resolve_shell_capability_matrix(crate::pty::ShellTransport::Zsh, true, None)
            .can_prevent_command_exec
    );

    // 2. BeforeExternalWrite vs BeforeAgentWrite separation & BeforeProtectionChange + BeforeClose.
    let ext_req = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforeExternalWrite,
        source: WriteSource::Plugin,
        target_digest: digest.clone(),
        targets: vec![target],
        payload_hash: PolicyEvaluationRequest::hash_payload(b"echo hi"),
        payload_bytes: 7,
        paste_scan: None,
        has_running_process: false,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        command_preview: None,
        shell_capable_preexec: false,
        plugin_id_actor: Some("sample-plugin".to_owned()),
    };
    let confirm_settings = PolicyHostSettings {
        external_write_policy: ExternalWritePolicy::Confirm,
        confirm_close_protected_running: true,
        ..PolicyHostSettings::default()
    };
    assert_eq!(
        PolicyEngine::evaluate_sync(&ext_req, &confirm_settings).decision,
        PolicyDecisionKind::Confirm
    );

    let prot_change_req = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforeProtectionChange,
        source: WriteSource::InteractiveKeyboard,
        target_digest: digest.clone(),
        targets: vec![target],
        payload_hash: PolicyEvaluationRequest::hash_payload(b""),
        payload_bytes: 0,
        paste_scan: None,
        has_running_process: false,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: Some(ProtectionChangeContext::new(true, false)),
        command_preview: None,
        shell_capable_preexec: false,
        plugin_id_actor: None,
    };
    assert_eq!(
        PolicyEngine::evaluate_sync(&prot_change_req, &confirm_settings).decision,
        PolicyDecisionKind::Allow
    );

    let close_req = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforeClose,
        source: WriteSource::InteractiveKeyboard,
        target_digest: digest.clone(),
        targets: vec![target],
        payload_hash: PolicyEvaluationRequest::hash_payload(b""),
        payload_bytes: 0,
        paste_scan: None,
        has_running_process: true,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        command_preview: None,
        shell_capable_preexec: false,
        plugin_id_actor: None,
    };
    assert_eq!(
        PolicyEngine::evaluate_sync(&close_req, &confirm_settings).decision,
        PolicyDecisionKind::Confirm
    );

    // 3. Single redaction via `redact_terminal_buffer_for_plugin` preserves accurate count.
    let redacted =
        redact_terminal_buffer_for_plugin("OPENAI_API_KEY=sk-proj-abc1234567890abcdef123456");
    assert!(redacted.redaction_count >= 1);

    // 4. PendingProtectionConfirm preserves PolicyVerdictReason source_label & localized reason.
    let reason = PolicyVerdictReason {
        source_label: "policy-guard".to_owned(),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Confirm,
        reason: "Blocked in production".to_owned(),
        reason_es: Some("Bloqueado en producción".to_owned()),
        code: Some("prod_guard".to_owned()),
        capped_from_deny: false,
    };
    assert_eq!(reason.localized_reason(true), "Bloqueado en producción");
    let now = std::time::Instant::now();
    let pending = PendingProtectionConfirm {
        kind: PendingProtectionKind::PolicyConfirm,
        title: "Confirm".to_owned(),
        summary: "Test".to_owned(),
        reasons: vec![reason.reason.clone()],
        policy_reasons: vec![reason],
        line_count: 1,
        byte_len: 4,
        has_control_chars: false,
        preview: String::new(),
        target_panes: vec![PaneId(99)],
        protected_targets: vec![(PaneId(99), ProtectionOrigin::TabOverride)],
        target_digest: digest,
        token: None,
        action: PendingProtectionAction::ApplyProtectionChange {
            change: ProtectionChangeAction::SetTabOverride {
                tab_id: 10,
                override_mode: ProtectionOverride::Inherit,
                origin_hint: ProtectionOrigin::None,
            },
        },
        session_id: None,
        actor_display: "Human User".to_owned(),
        coverage: edda::execution::ExecutionCoverage::Observed,
        expires_at: now + std::time::Duration::from_secs(120),
        opened_at: now,
        confirm_focused: false,
        human_token: None,
        daemon_confirm_key: None,
    };
    let modal = crate::ui::modals::protection_confirm::build_protection_modal_model(
        &pending,
        None,
        None,
        None,
        vec![],
        crate::i18n::Language::Es,
        now,
    );
    assert_eq!(
        modal.reasons,
        vec![(
            Some("policy-guard".into()),
            "Bloqueado en producción".into()
        )]
    );
}

#[test]
fn gate2_before_close_deny_blocks_even_when_has_running_is_true() {
    use edda::policy::{
        PolicyDecisionKind, PolicyEnforcement, PolicyEngine, PolicyEvaluationRequest,
        PolicyHookKind, PolicyHostSettings, PolicyPluginEvaluator, PolicyPluginVerdict,
        WriteSource,
    };
    use edda::protection::{
        EffectiveProtection, ProtectionOrigin, ProtectionOverride, ProtectionTarget,
        ProtectionTargetDigest,
    };

    struct BeforeCloseEvaluator {
        decision: PolicyDecisionKind,
    }

    impl PolicyPluginEvaluator for BeforeCloseEvaluator {
        fn evaluate_hook(&self, req: &PolicyEvaluationRequest) -> Vec<PolicyPluginVerdict> {
            assert_eq!(req.hook, PolicyHookKind::BeforeClose);
            vec![PolicyPluginVerdict {
                plugin_id: "close-guard".to_owned(),
                plugin_name: "Close Guard".to_owned(),
                enforcement: PolicyEnforcement::Mandatory,
                decision: self.decision,
                reason: Some("Critical production job running".to_owned()),
                code: Some("close_denied".to_owned()),
                timed_out: false,
                failed: false,
            }]
        }
    }

    let prot = EffectiveProtection {
        protected: true,
        origin: ProtectionOrigin::TabOverride,
        override_mode: ProtectionOverride::Protected,
    };
    let target = ProtectionTarget {
        window_id: 1,
        tab_id: 5,
        pane_id: 11,
        protection: prot,
    };
    let close_req = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforeClose,
        source: WriteSource::InteractiveKeyboard,
        target_digest: ProtectionTargetDigest::compute(1, &[target]),
        targets: vec![target],
        payload_hash: PolicyEvaluationRequest::hash_payload(b""),
        payload_bytes: 0,
        paste_scan: None,
        has_running_process: true,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        command_preview: None,
        shell_capable_preexec: false,
        plugin_id_actor: None,
    };
    let settings = PolicyHostSettings {
        confirm_close_protected_running: true,
        ..PolicyHostSettings::default()
    };

    // Host alone asks to confirm closing a protected running terminal.
    assert_eq!(
        PolicyEngine::evaluate_sync(&close_req, &settings).decision,
        PolicyDecisionKind::Confirm
    );

    // When a consented BeforeClose plugin exists, evaluate_with_plugins runs BEFORE
    // opening set_pending_close: Mandatory Deny overrides Confirm and rejects the close.
    let deny_eval = BeforeCloseEvaluator {
        decision: PolicyDecisionKind::Deny,
    };
    let verdict = PolicyEngine::evaluate_with_plugins(&close_req, &settings, Some(&deny_eval));
    assert_eq!(verdict.decision, PolicyDecisionKind::Deny);
    assert_eq!(
        verdict.reasons.last().map(|r| r.reason.as_str()),
        Some("Critical production job running")
    );

    // Also verify protected broadcast opt-in passes explicit_broadcast_opt_in: true so host
    // rule returns Allow (allowing BeforeBroadcast plugins to evaluate instead of host Deny).
    let broadcast_opt_in_req = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforeBroadcast,
        source: WriteSource::Broadcast,
        explicit_broadcast_opt_in: true,
        ..close_req
    };
    assert_eq!(
        PolicyEngine::evaluate_sync(&broadcast_opt_in_req, &settings).decision,
        PolicyDecisionKind::Allow
    );
}

#[test]
fn plugin_write_revalidation_detects_changed_destination_policy_and_expired_grant() {
    let (wake, _rx) = async_channel::bounded(1);
    let mut win = super::PluginBridgeWindow::new(1, wake.clone());
    let session = crate::pty::PtySession::spawn_virtual(
        "mock".into(),
        crate::pty::TerminalSize {
            cols: 80,
            rows: 10,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        Box::new(std::io::sink()),
        wake,
    )
    .unwrap();
    let mut entry = super::BridgePaneEntry {
        scope: Default::default(),
        pane_id: super::PaneId(1),
        tab_id: 1,
        protection: edda::protection::resolve_protection(
            Default::default(),
            Default::default(),
            true,
        ),
        protected_grant: Some(tieline::Grant::permanent(
            tieline::CapabilityScope::ReadWrite,
        )),
        io: session.io_handle(),
    };
    let approved = win.write_stamp(&entry, 1);
    assert!(approved.grant);
    assert_eq!(approved, win.write_stamp(&entry, 1));
    assert_ne!(approved, win.write_stamp(&entry, 2));
    win.protection_epoch += 1;
    assert_ne!(approved, win.write_stamp(&entry, 1));
    win.protection_epoch -= 1;
    entry.tab_id = 2;
    assert_ne!(approved, win.write_stamp(&entry, 1));
    entry.tab_id = 1;
    entry.protected_grant.as_mut().unwrap().expires_at_unix = Some(0);
    assert_ne!(approved, win.write_stamp(&entry, 1));
    assert!(!win.write_stamp(&entry, 1).grant);
}

#[test]
fn m6_protection_confirm_defaults_cancel_and_enforces_cooldown_and_held_guard() {
    use super::shortcuts::{ProtectionConfirmKeyAction, evaluate_protection_confirm_key};

    // 1. Default confirm_focused is false (Cancel): bare Enter MUST NOT confirm.
    assert_eq!(
        evaluate_protection_confirm_key("enter", false, false, std::time::Duration::from_secs(5)),
        ProtectionConfirmKeyAction::Ignore
    );

    // 2. Held Enter MUST be rejected even when Confirm is focused and past cooldown.
    assert_eq!(
        evaluate_protection_confirm_key("enter", true, true, std::time::Duration::from_secs(5)),
        ProtectionConfirmKeyAction::Ignore
    );

    // 3. Rapid <300ms Enter MUST be rejected even when Confirm is focused.
    assert_eq!(
        evaluate_protection_confirm_key(
            "enter",
            false,
            true,
            std::time::Duration::from_millis(299)
        ),
        ProtectionConfirmKeyAction::Ignore
    );

    // 4. Explicit focus movement via Tab / Left / Right and >=300ms Enter confirms.
    assert_eq!(
        evaluate_protection_confirm_key("tab", false, false, std::time::Duration::from_millis(10)),
        ProtectionConfirmKeyAction::FocusConfirm
    );
    assert_eq!(
        evaluate_protection_confirm_key("tab", false, true, std::time::Duration::from_millis(10)),
        ProtectionConfirmKeyAction::FocusCancel
    );
    assert_eq!(
        evaluate_protection_confirm_key(
            "right",
            false,
            false,
            std::time::Duration::from_millis(10)
        ),
        ProtectionConfirmKeyAction::FocusConfirm
    );
    assert_eq!(
        evaluate_protection_confirm_key("left", false, true, std::time::Duration::from_millis(10)),
        ProtectionConfirmKeyAction::FocusCancel
    );
    assert_eq!(
        evaluate_protection_confirm_key(
            "enter",
            false,
            true,
            std::time::Duration::from_millis(300)
        ),
        ProtectionConfirmKeyAction::Confirm
    );

    // 5. Escape ALWAYS cancels immediately regardless of focus or cooldown.
    assert_eq!(
        evaluate_protection_confirm_key("escape", false, true, std::time::Duration::from_millis(0)),
        ProtectionConfirmKeyAction::Cancel
    );
}

#[test]
fn adapter_confirmation_routes_only_to_authenticated_window() {
    use edda::execution::{ExecutionSessionId, ExecutionTarget};
    let (req, verdict) = confirmation_fixture();
    let (tx1, rx1) = async_channel::bounded(1);
    let (tx2, rx2) = async_channel::bounded(1);
    let first = edda::protection::next_global_window_id();
    let second = edda::protection::next_global_window_id();
    super::register_adapter_confirm_sink(first, tx1);
    super::register_adapter_confirm_sink(second, tx2);
    let send = |owner: u64, target: Option<u64>| {
        let mut request = req.clone();
        request.session_id = ExecutionSessionId::new(format!("edda:win:{owner}:pane:1"));
        if let Some(window_id) = target {
            request.targets.push(ExecutionTarget::Pane {
                window_id,
                tab_id: 2,
                pane_id: 1,
                protection: edda::protection::resolve_protection(
                    Default::default(),
                    Default::default(),
                    true,
                ),
            });
        }
        super::dispatch_adapter_confirm_to_ui(super::PendingAdapterConfirmEnvelope {
            request,
            verdict: verdict.clone(),
            pending_id: "fixture".into(),
            eval_policy_rev: 1,
            preview: None,
        })
    };
    send(first, None).unwrap();
    assert!(rx1.try_recv().is_ok());
    assert!(rx2.is_empty());
    assert!(send(first, Some(second)).is_err());
    drop(rx1);
    assert!(send(first, None).is_err());
    assert!(rx2.is_empty());
    send(second, Some(second)).unwrap();
    assert!(rx2.try_recv().is_ok());
}

#[test]
fn target_rules_are_deduplicated_and_include_ungrouped_profiles() {
    use super::PanePolicyScope;
    use edda::execution::ExecutionHookKind::BeforeToolCall;
    let config: EddaConfig = toml::from_str(
        r#"
[[security.policy.rules]]
rule_id = "global"
[[profiles.dev.policy.rules]]
rule_id = "profile"
hooks = ["before_tool_call"]
[[groups.prod.policy.rules]]
rule_id = "group"
decision = "deny"
[[groups.other.policy.rules]]
rule_id = "wrong-group"
"#,
    )
    .unwrap();
    let profile = PanePolicyScope {
        profile: Some("dev".into()),
        group: None,
    };
    let group = PanePolicyScope {
        profile: None,
        group: Some("prod".into()),
    };
    let rules = EddaApp::rules_for_scopes(
        &config,
        BeforeToolCall,
        [profile.clone(), group.clone(), profile.clone(), group],
    );
    assert_eq!(
        rules.iter().map(|r| r.rule_id.as_str()).collect::<Vec<_>>(),
        ["global", "group", "profile"]
    );
    assert_eq!(
        EddaApp::rules_for_scopes(
            &config,
            edda::execution::ExecutionHookKind::BeforeClose,
            [profile]
        )
        .len(),
        1
    );
}

fn confirmation_fixture() -> (
    edda::execution::ExecutionRequest,
    edda::execution::ExecutionEvaluationVerdict,
) {
    use edda::execution::{
        CoverageDomain, ExecutionAction, ExecutionContext, ExecutionCoverage, ExecutionDecision,
        ExecutionEvaluationVerdict, ExecutionHookKind, ExecutionOrigin, ExecutionRequest,
        ExecutionRequestId, ExecutionSessionId, HostApplicationId, ScopeKind, ScopeRef,
    };
    use edda::identity::{ExecutionActor, ExecutionIdentity};
    use edda::protection::ScopeTargetDigest;

    let host_id = HostApplicationId::new("edda");
    let session_id = ExecutionSessionId::new("edda:win:1:pane:1");
    let identity = ExecutionIdentity::human_user();
    let digest = ScopeTargetDigest {
        epoch: 1,
        scope_count: 1,
        sha256_hex: "abc".repeat(21) + "a",
    };
    let req = ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook: ExecutionHookKind::BeforePaste,
        action: ExecutionAction::Paste,
        session_id: session_id.clone(),
        actor: ExecutionActor::new(identity.actor_id.clone(), identity.actor_kind),
        identity: identity.clone(),
        context: ExecutionContext {
            host_app_id: host_id.clone(),
            host_capabilities: Vec::new(),
            origin: ExecutionOrigin::InteractiveUi,
            scopes: vec![ScopeRef::new(ScopeKind::Terminal, "win:1:pane:1")],
            active_scope: Some(ScopeRef::new(ScopeKind::Terminal, "win:1:pane:1")),
            scope_target_digest: digest.clone(),
            policy_epoch: 1,
            snapshot: None,
        },
        targets: Vec::new(),
        resources: Vec::new(),
        required_capability: None,
        payload_hash: ExecutionRequest::hash_payload(b"echo test"),
        payload_bytes: 9,
        preview: Some("echo test".to_owned()),
        coverage_domain: CoverageDomain::CommandExec,
        observed_coverage: ExecutionCoverage::Observed,
        policy_hash: "policy-v1".to_owned(),
        any_protected: true,
        shell_capable_preexec: false,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    };
    let verdict = ExecutionEvaluationVerdict {
        request_id: req.request_id,
        decision: ExecutionDecision::Confirm,
        host_decision: ExecutionDecision::Confirm,
        blocked_by_host_mandatory: false,
        coverage_at_eval: ExecutionCoverage::Observed,
        coverage_deficit: false,
        reasons: Vec::new(),
        scope_target_digest: digest.clone(),
        payload_hash: req.payload_hash.clone(),
        policy_hash: "policy-v1".to_owned(),
    };
    (req, verdict)
}

#[test]
fn m6_human_authorization_token_single_use_policy_and_protection_revocation() {
    use edda::execution::{
        AuthorizationBinding, AuthorizationError, ExecutionAction, ExecutionCoordinator,
    };
    let coord = ExecutionCoordinator::new();
    let (req, verdict) = confirmation_fixture();
    let token = coord
        .issue_authorization_token(&req, &verdict, std::time::Duration::from_secs(60))
        .unwrap();

    // Policy mismatch rejected without consuming token.
    let bad_policy = AuthorizationBinding {
        host_app_id: &req.context.host_app_id,
        action: ExecutionAction::Paste,
        session_id: &req.session_id,
        actor_id: &req.identity.actor_id,
        scope_target_digest: &req.context.scope_target_digest,
        payload_hash: &req.payload_hash,
        policy_hash: "policy-v2",
        protection_protected: true,
    };
    assert_eq!(
        token.consume(&bad_policy),
        Err(AuthorizationError::PolicyMismatch)
    );

    // Protection change rejected without consuming token.
    let bad_prot = AuthorizationBinding {
        policy_hash: "policy-v1",
        protection_protected: false,
        ..bad_policy.clone()
    };
    assert_eq!(
        token.consume(&bad_prot),
        Err(AuthorizationError::ProtectionChanged)
    );

    // Valid binding consumes once; replay fails closed.
    let valid = AuthorizationBinding {
        protection_protected: true,
        ..bad_prot
    };
    assert!(token.consume(&valid).is_ok());
    assert_eq!(
        token.consume(&valid),
        Err(AuthorizationError::AlreadyConsumed)
    );

    // Explicit revoke invalidates unused tokens immediately.
    let token2 = coord
        .issue_authorization_token(&req, &verdict, std::time::Duration::from_secs(60))
        .unwrap();
    token2.revoke();
    assert_eq!(token2.consume(&valid), Err(AuthorizationError::Revoked));
}

#[test]
fn m6_hot_reload_preserves_shells_and_enforces_scope_precedence() {
    let dir = std::env::temp_dir().join(format!("edda-m6-hotreload-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("config.toml");

    std::fs::write(
        &cfg_path,
        r#"
theme = "nord"
[security.policy]
[[security.policy.rules]]
id = "global-confirm"
enforcement = "mandatory"
decision = "confirm"
reason = "Global requires confirm"

[workspaces.prod]
root = "/tmp"
[workspaces.prod.policy]
[[workspaces.prod.policy.rules]]
id = "ws-allow-attempt"
enforcement = "mandatory"
decision = "allow"
reason = "Workspace tries allow"
"#,
    )
    .unwrap();

    let current = EddaConfig::default();
    let (next, delta) = current.prepare_hot_reload_from(&cfg_path).unwrap();
    assert!(
        !delta.requires_shell_restart,
        "hot-reload must not require killing shells"
    );
    assert!(delta.security_changed || delta.policy_revision_bump_needed);

    // Global Mandatory Confirm outranks lower-scope Workspace Allow.
    let ctx = crate::config::PolicyResolutionContext {
        workspace: Some("prod"),
        ..Default::default()
    };
    let outcome = next.resolve_scoped_policy(&ctx);
    assert_eq!(outcome.decision, edda::policy::PolicyDecisionKind::Confirm);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn m6_zero_alloc_hot_path_and_all_19_hooks_coverage_and_audit() {
    use edda::audit::{AuditConfig, AuditEventKind, AuditFilter, AuditLog, AuditRecord};
    use edda::execution::{ExecutionCoordinator, ExecutionHookKind, FastPathOutcome};

    let coord = ExecutionCoordinator::new();
    for hook in ExecutionHookKind::ALL {
        assert_eq!(
            coord.evaluate_fast_or_skip(hook, true),
            FastPathOutcome::AllowNoAlloc,
            "uninterested hook {hook:?} must take AllowNoAlloc zero-alloc fast path"
        );
    }

    coord.set_interested_hooks_mask(ExecutionHookKind::BeforeFileWrite.bit());
    assert_eq!(
        coord.evaluate_fast_or_skip(ExecutionHookKind::BeforeFileWrite, true),
        FastPathOutcome::EvaluateFull
    );
    assert_eq!(
        coord.evaluate_fast_or_skip(ExecutionHookKind::BeforePaste, true),
        FastPathOutcome::AllowNoAlloc
    );

    // Verify shell transports report honest coverage and never claim pre-exec prevention.
    for transport in [
        crate::pty::ShellTransport::Zsh,
        crate::pty::ShellTransport::Bash,
        crate::pty::ShellTransport::Ssh,
        crate::pty::ShellTransport::Tmux,
        crate::pty::ShellTransport::Wsl,
    ] {
        let matrix = crate::pty::resolve_shell_capability_matrix(transport, true, None);
        assert!(!matrix.can_prevent_command_exec);
        let cov = matrix.execution_coverage_snapshot(false);
        assert!(
            !cov.get(edda::execution::CoverageDomain::CommandExec)
                .can_block_pre_exec()
        );
    }

    // Verify AuditLog redacts secrets during export.
    let audit_dir = std::env::temp_dir().join(format!("edda-m6-audit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&audit_dir);
    let log = AuditLog::open(AuditConfig::new(audit_dir.clone(), "edda")).unwrap();
    let mut rec = AuditRecord::new("edda", AuditEventKind::ExecutionEvaluated);
    rec.reason = Some("token=sk-proj-1234567890abcdefghijklmnop".to_owned());
    assert!(log.record(rec));
    let exported = log.export_redacted_ndjson(&AuditFilter::default()).unwrap();
    assert!(!exported.contains("sk-proj-1234567890abcdefghijklmnop"));
    let _ = std::fs::remove_dir_all(&audit_dir);
}

#[test]
fn m6_repair_issue_token_never_converts_deny_to_confirm_and_enforces_minimum_coverage() {
    use edda::execution::{
        CoverageDomain, EnforcementLevel, ExecutionAction, ExecutionContext, ExecutionCoordinator,
        ExecutionCoverage, ExecutionHookKind, ExecutionOrigin, ExecutionPolicy, ExecutionRequest,
        ExecutionRequestId, ExecutionScope, ExecutionSessionId, HostApplicationId, ScopeKind,
        ScopeRef,
    };
    use edda::identity::{ExecutionActor, ExecutionIdentity};
    use edda::policy::{PolicyDecisionKind, PolicyEnforcement, PolicyScopeLevel, ScopedPolicyRule};
    use edda::protection::ScopeTargetDigest;

    let coord = ExecutionCoordinator::new();
    let identity = ExecutionIdentity::human_user();
    let digest = ScopeTargetDigest {
        epoch: 1,
        scope_count: 2,
        sha256_hex: "f".repeat(64),
    };
    let req = ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook: ExecutionHookKind::BeforePaste,
        action: ExecutionAction::Paste,
        session_id: ExecutionSessionId::new("edda:win:1:pane:1"),
        actor: ExecutionActor::new(identity.actor_id.clone(), identity.actor_kind),
        identity,
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("edda"),
            host_capabilities: Vec::new(),
            origin: ExecutionOrigin::InteractiveUi,
            scopes: vec![ScopeRef::new(ScopeKind::Terminal, "win:1:pane:1")],
            active_scope: Some(ScopeRef::new(ScopeKind::Terminal, "win:1:pane:1")),
            scope_target_digest: digest.clone(),
            policy_epoch: 1,
            snapshot: None,
        },
        targets: Vec::new(),
        resources: Vec::new(),
        required_capability: None,
        payload_hash: ExecutionRequest::hash_payload(b"rm -rf /tmp/x"),
        payload_bytes: 13,
        preview: Some("rm -rf /tmp/x".to_owned()),
        coverage_domain: CoverageDomain::CommandExec,
        observed_coverage: ExecutionCoverage::Observed,
        policy_hash: "rev:1:epoch:1".to_owned(),
        any_protected: true,
        shell_capable_preexec: false,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    };

    // 1. Deny MUST return None (never converted into Confirm).
    let deny_rules = vec![ScopedPolicyRule {
        rule_id: "deny-prod".to_owned(),
        scope_level: PolicyScopeLevel::Global,
        scope_id: None,
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Deny,
        reason: "Denied".to_owned(),
        reason_es: None,
        code: None,
    }];
    assert!(
        EddaApp::issue_token_for_prepared_request(&coord, &req, &[], &deny_rules, None).is_none(),
        "Deny verdict must never be coerced into a HumanAuthorizationToken"
    );

    // 2. HostMandatory minimum_coverage above Observed also produces Deny -> None.
    let mandatory_cov_policy = vec![ExecutionPolicy::new(
        "min-cov",
        ExecutionScope::Global,
        EnforcementLevel::HostMandatory,
        Some(ExecutionCoverage::Enforced),
    )];
    assert!(
        EddaApp::issue_token_for_prepared_request(&coord, &req, &mandatory_cov_policy, &[], None)
            .is_none(),
        "HostMandatory minimum_coverage deficit must deny and never issue token"
    );

    // 3. Mandatory minimum_coverage above Observed produces Confirm -> valid token matching invariants.
    let confirm_cov_policy = vec![ExecutionPolicy::new(
        "min-cov-mandatory",
        ExecutionScope::Global,
        EnforcementLevel::Mandatory,
        Some(ExecutionCoverage::Enforced),
    )];
    let token =
        EddaApp::issue_token_for_prepared_request(&coord, &req, &confirm_cov_policy, &[], None)
            .expect("Mandatory coverage deficit should issue Confirm token");
    assert_eq!(token.scope_target_digest, digest);
    assert_eq!(token.payload_hash, req.payload_hash);

    // 4. Native host Confirm gate (Allow baseline) genuinely evaluates Confirm with matching binding.
    let host_token = EddaApp::issue_token_for_prepared_request(&coord, &req, &[], &[], None)
        .expect("Host confirm gate should issue single-use token");
    assert_eq!(host_token.scope_target_digest, digest);
    assert!(host_token.protection_protected);
}

#[test]
fn m6_repair_strict_sandbox_refuses_pty_and_audit_config_is_honored() {
    use edda::execution::{CoverageDomain, ExecutionCoverage};
    use edda::sandbox::{ExecutionSandbox, SandboxLevel, SandboxPolicy};

    // 1. Strict sandbox inside WSL guest / without OS PTY confinement refuses launch cleanly.
    let sb = ExecutionSandbox::new("edda");
    let mut policy = SandboxPolicy::strict_offline_workspace(std::env::temp_dir());
    policy.level = SandboxLevel::Strict;
    policy.target_is_wsl_guest = true;
    let plan = sb.evaluate_policy(&policy);
    assert!(!plan.can_launch, "WSL Strict sandbox must refuse launch");

    // Interactive PTY coverage snapshot never claims FileSystem or Network Enforced.
    let matrix =
        crate::pty::resolve_shell_capability_matrix(crate::pty::ShellTransport::Zsh, true, None);
    let snap = matrix.execution_coverage_snapshot(false);
    assert_ne!(
        snap.get(CoverageDomain::FileSystem),
        ExecutionCoverage::Enforced
    );
    assert_ne!(
        snap.get(CoverageDomain::Network),
        ExecutionCoverage::Enforced
    );

    // 2. [security.audit] settings map into AuditConfig and enabled=false disables AuditLog.
    let dir = std::env::temp_dir().join(format!("edda-m6-audit-cfg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut host_cfg = edda::plugin_host::HostAppConfig::edda_default();
    host_cfg.config_dir = dir.join("cfg");
    host_cfg.data_root = dir.join("data");
    host_cfg.runtime_dir = dir.join("rt");
    let mut audit_sec = crate::config::AuditRetentionConfig {
        enabled: true,
        max_file_mb: 7,
        max_rotated_files: 9,
        retention_days: 14,
        redact_on_ingest: false,
    };
    let built = EddaApp::build_audit_config(&audit_sec, &host_cfg);
    assert_eq!(built.max_file_bytes, 7 * 1024 * 1024);
    assert_eq!(built.max_rotated_files, 9);
    assert_eq!(built.max_age_secs, 14 * 86_400);
    assert!(!built.redact_on_ingest);
    assert!(EddaApp::audit_log_from_config(&audit_sec, &host_cfg).is_some());

    audit_sec.enabled = false;
    assert!(EddaApp::audit_log_from_config(&audit_sec, &host_cfg).is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn m6_repair_confirm_never_allows_on_control_or_fs_mediation() {
    use edda::execution::{
        CoverageDomain, ExecutionAction, ExecutionContext, ExecutionCoordinator, ExecutionCoverage,
        ExecutionDecision, ExecutionHookKind, ExecutionOrigin, ExecutionRequest,
        ExecutionRequestId, ExecutionSessionId, HostApplicationId, ScopeKind, ScopeRef,
    };
    use edda::fs_mediation::{FsAccessKind, FsMediationDecision, FsMediator, FsPolicyConfig};
    use edda::identity::{ExecutionActor, ExecutionActorKind, ExecutionIdentity};
    use edda::policy::{PolicyDecisionKind, PolicyEnforcement, PolicyScopeLevel, ScopedPolicyRule};
    use edda::protection::ScopeTargetDigest;

    let coord = ExecutionCoordinator::new();
    let ident = ExecutionIdentity::declared("mcp:client", ExecutionActorKind::McpClient);
    let req = ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook: ExecutionHookKind::BeforeToolCall,
        action: ExecutionAction::ToolCall,
        session_id: ExecutionSessionId::new("edda:win:1:pane:1"),
        actor: ExecutionActor::new(ident.actor_id.clone(), ident.actor_kind),
        identity: ident,
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("edda"),
            host_capabilities: Vec::new(),
            origin: ExecutionOrigin::McpStdio,
            scopes: vec![ScopeRef::new(ScopeKind::Terminal, "win:1:pane:1")],
            active_scope: Some(ScopeRef::new(ScopeKind::Terminal, "win:1:pane:1")),
            scope_target_digest: ScopeTargetDigest {
                epoch: 1,
                scope_count: 1,
                sha256_hex: "0".repeat(64),
            },
            policy_epoch: 1,
            snapshot: None,
        },
        targets: Vec::new(),
        resources: Vec::new(),
        required_capability: None,
        payload_hash: ExecutionRequest::hash_payload(b"mcp_tool"),
        payload_bytes: 8,
        preview: Some("mcp_tool".to_owned()),
        coverage_domain: CoverageDomain::ToolCall,
        observed_coverage: ExecutionCoverage::Observed,
        policy_hash: "rev:1:epoch:1".to_owned(),
        any_protected: false,
        shell_capable_preexec: false,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    };
    let confirm_rule = vec![ScopedPolicyRule {
        rule_id: "confirm-mcp".to_owned(),
        scope_level: PolicyScopeLevel::Global,
        scope_id: None,
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Confirm,
        reason: "MCP call requires confirmation".to_owned(),
        reason_es: None,
        code: None,
    }];
    let verdict = coord.evaluate(&req, &[], &confirm_rule, None);
    assert_eq!(verdict.decision, ExecutionDecision::Confirm);
    let resp = match verdict.decision {
        ExecutionDecision::Allow => crate::control::ControlResponse::ok(serde_json::json!({})),
        ExecutionDecision::Confirm => {
            crate::control::ControlResponse::requires_confirmation("requires confirmation")
        }
        ExecutionDecision::Deny => crate::control::ControlResponse::protected_denied("denied"),
    };
    assert_eq!(resp.error_code_str(), Some("requires_confirmation"));

    // FsMediator RequiresConfirmation / Denied fails closed (not treated as Allowed).
    let root = std::env::temp_dir().join(format!("edda-m6-fs-check-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let agent_dir = root.join(".claude");
    std::fs::create_dir_all(&agent_dir).unwrap();
    let cfg = FsPolicyConfig {
        allowed_roots: vec![root.clone()],
        agent_config_dirs: vec![agent_dir.clone()],
        ..Default::default()
    };
    let mediator = FsMediator::new(cfg);
    let decision = mediator
        .check_access(&agent_dir.join("settings.json"), FsAccessKind::Read)
        .unwrap();
    assert!(matches!(
        decision,
        FsMediationDecision::Denied { .. } | FsMediationDecision::RequiresConfirmation { .. }
    ));
    let _ = std::fs::remove_dir_all(&root);
}
