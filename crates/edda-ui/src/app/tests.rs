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

pub(super) fn dummy_snapshot(
    cursor_visible: bool,
    cursor_shape: TermCursorShape,
    cursor_blinking: bool,
) -> TermSnapshot {
    TermSnapshot {
        generation: 0,
        colors: Default::default(),
        title: String::new(),
        cursor_col: 0,
        cursor_row: 0,
        cursor_visible,
        cursor_shape,
        cursor_blinking,
        display_offset: 0,
        history_size: 0,
        viewport_top_abs: 0,
        columns: 80,
        alternate_screen: false,
        history_epoch: 0,
        exited: false,
        progress: None,
        last_exit_code: None,
        cwd: None,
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

mod panes;
mod policy;
mod profiles;
mod protection;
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

mod authorization;
