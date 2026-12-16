//! Unit tests for core application helpers.

use std::collections::{HashMap, VecDeque};
use std::path::Path;

use gpui::MouseButton;

use super::*;
use super::diff::compute_line_diff;
use super::hover::{resolve_link_path, should_blink_cursor};
use super::layout::merge_progress;
use super::panes::{can_detach_pane_to_tab, reconcile_active_tab_after_close, remove_tab_for_close};
use super::render::{shell_escape_path, should_sync_cursor_blink_task, tui_drag_button, tui_drag_dedup, tui_drag_mod_bits};
use super::settings::clamp_window_opacity;
use super::tab_groups::{close_tab_group_state, move_tab_with_groups, next_tab_index, reposition_tab};
use super::tmux_gateway::teardown_tmux_gateway_state;
use crate::config::{CursorBlinkConfig, EddaConfig};
use crate::pane::PaneNode;
use crate::pty::{ProgressStatus, TermCursorShape, TermSnapshot};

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
        let before = vec![
            "Mem:  100  50".to_owned(),
            "Swap:   8   0".to_owned(),
        ];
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
        let mut tabs = vec![dummy_tab(1, Some(10)), dummy_tab(2, None), dummy_tab(3, None)];
        let mut active = 1;
        assert!(reposition_tab(&mut tabs, &mut active, 1, TabDrop::After(0)));
        assert_eq!(tabs[1].group_id, Some(10));
        assert!(reposition_tab(&mut tabs, &mut active, 1, TabDrop::Before(2)));
        assert_eq!(tabs[1].group_id, None);
        assert_eq!(tabs[active].id, 2);
    }

    #[test]
    fn dropping_in_gutters_respects_group_boundaries() {
        let mut tabs = vec![dummy_tab(1, Some(10)), dummy_tab(2, Some(10)), dummy_tab(3, Some(20))];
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
        let mut tabs = vec![dummy_tab(1, None), dummy_tab(2, Some(10)), dummy_tab(3, Some(10))];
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
        assert_eq!(shell_escape_path("/tmp/simple_file-1.txt"), "/tmp/simple_file-1.txt");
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
        assert!(!should_blink_cursor(Some(&hidden_shape), CursorBlinkConfig::On));
        assert!(!should_blink_cursor(Some(&invisible), CursorBlinkConfig::On));

        assert!(!should_blink_cursor(Some(&steady_block), CursorBlinkConfig::Auto));
        assert!(should_blink_cursor(Some(&blink_beam), CursorBlinkConfig::Auto));
        assert!(should_blink_cursor(Some(&steady_block), CursorBlinkConfig::On));
        assert!(!should_blink_cursor(Some(&blink_beam), CursorBlinkConfig::Off));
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
        assert_eq!(tabs.iter().map(|t| t.id).collect::<Vec<_>>(), vec![1, 10, 2]);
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
        assert!(reconcile_active_tab_after_close(&tabs2, &mut active2, aid2, ra2));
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
        assert_eq!(
            tui_drag_dedup(&mut last, None, p2, 3, 5, 1, 0),
            Err(())
        );
        assert_eq!(last, None);
    }
