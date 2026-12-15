//! Unit tests for Mission Control state, layout math, and preview helpers.

use std::io::sink;
use std::path::Path;

use crate::i18n::{Language, strings};
use crate::pane::PaneId;
use crate::pty::{
    PaneLiveStatus, ProgressStatus, PtySession, TermCursorShape, TermLine, TermSnapshot,
};
use crate::theme::THEMES;

use super::card::card_status_pill;
use super::card_header::progress_badge_label;
use super::state::*;

#[test]
fn adaptive_grid_cols_scales_for_normal_and_compact() {
    assert_eq!(adaptive_grid_cols(1, GridDensity::Normal), 1);
    assert_eq!(adaptive_grid_cols(2, GridDensity::Normal), 2);
    assert_eq!(adaptive_grid_cols(4, GridDensity::Normal), 2);
    assert_eq!(adaptive_grid_cols(6, GridDensity::Normal), 3);
    assert_eq!(adaptive_grid_cols(9, GridDensity::Normal), 3);

    assert_eq!(adaptive_grid_cols(1, GridDensity::Compact), 1);
    assert_eq!(adaptive_grid_cols(4, GridDensity::Compact), 2);
    assert_eq!(adaptive_grid_cols(6, GridDensity::Compact), 3);
    assert_eq!(adaptive_grid_cols(7, GridDensity::Compact), 4);
    assert_eq!(adaptive_grid_cols(12, GridDensity::Compact), 4);
}

#[test]
fn urgency_rank_prioritizes_needs_input_then_failed_then_working() {
    let ranks = [
        urgency_rank(&PaneLiveStatus::NeedsInput { hint: "Confirmar" }),
        urgency_rank(&PaneLiveStatus::Failed { exit_code: 1 }),
        urgency_rank(&PaneLiveStatus::Working { elapsed_secs: 5 }),
        urgency_rank(&PaneLiveStatus::Done),
        urgency_rank(&PaneLiveStatus::Idle),
    ];
    assert!(ranks.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn status_filter_and_grant_scope_cycle_cleanly() {
    let mut f = StatusFilter::All;
    f.toggle(StatusFilter::Failed);
    assert_eq!(f, StatusFilter::Failed);
    f.toggle(StatusFilter::Failed);
    assert_eq!(f, StatusFilter::All);

    assert_eq!(
        next_grant_scope(tieline::CapabilityScope::None),
        tieline::CapabilityScope::ReadOnly
    );
    assert_eq!(
        next_grant_scope(tieline::CapabilityScope::ReadOnly),
        tieline::CapabilityScope::ReadWrite
    );
    assert_eq!(
        next_grant_scope(tieline::CapabilityScope::ReadWrite),
        tieline::CapabilityScope::None
    );
}

#[test]
fn state_scrolling_and_clamping_respects_density() {
    let mut mc = MissionControlState {
        density: GridDensity::Compact,
        ..Default::default()
    };
    // 16 cards in Compact => 4 cols x 4 rows, 3 visible rows => max_scroll = 1
    assert!(mc.scroll_rows(1, 16));
    assert_eq!(mc.scroll_row, 1);
    assert!(!mc.scroll_rows(1, 16));
    assert!(mc.move_selection(15, 16));
    assert_eq!(mc.selected, 15);
    assert_eq!(mc.scroll_row, 1);
}

#[test]
fn shorten_cwd_trims_deep_paths() {
    assert_eq!(
        shorten_cwd(Path::new("/var/log/nginx/sites/edda")),
        "…/sites/edda"
    );
    assert_eq!(shorten_cwd(Path::new("/tmp/edda")), "/tmp/edda");
}

#[test]
fn focus_mode_and_pins_toggle_cleanly() {
    let mut mc = MissionControlState::default();
    let p1 = PaneId(1);
    let p2 = PaneId(2);

    // Toggling focus with no pins pins the fallback pane and enables focus mode.
    mc.toggle_focus_mode(Some(p1));
    assert!(mc.focus_mode);
    assert!(mc.is_pinned(p1));

    // Adding a second pin keeps focus mode active.
    mc.toggle_pin(p2);
    assert!(mc.is_pinned(p2));
    assert_eq!(mc.pinned_panes.len(), 2);

    // Removing all pins automatically turns off focus mode.
    mc.toggle_pin(p1);
    assert!(mc.focus_mode);
    mc.toggle_pin(p2);
    assert!(!mc.focus_mode);
    assert!(mc.pinned_panes.is_empty());
}

#[test]
fn enter_live_clears_transient_modes() {
    let mut mc = MissionControlState {
        filter_focused: true,
        broadcast_mode: true,
        replying_pane: Some(PaneId(3)),
        ..Default::default()
    };
    mc.enter_live(PaneId(7));
    assert_eq!(mc.interactive_pane, Some(PaneId(7)));
    assert!(!mc.filter_focused);
    assert!(!mc.broadcast_mode);
    assert_eq!(mc.replying_pane, None);
    mc.exit_live();
    assert_eq!(mc.interactive_pane, None);
}

#[test]
fn preview_cursor_includes_blank_prompt_line() {
    let lines = vec![
        TermLine {
            spans: vec![crate::pty::TermSpan {
                text: "hello".to_owned(),
                fg: crate::theme::TermColor::DefaultFg,
                ..Default::default()
            }],
        },
        TermLine { spans: Vec::new() },
    ];
    let (preview, cursor) = extract_preview_lines_with_cursor(&lines, Some((1, 4)), 10);
    assert_eq!(preview.len(), 2);
    assert_eq!(cursor, Some((1, 4)));
}

fn spawn_test_virtual() -> PtySession {
    let (tx, _rx) = async_channel::unbounded();
    PtySession::spawn_virtual("test".to_owned(), 80, 10, 8, 16, 100, Box::new(sink()), tx).unwrap()
}

fn dummy_snapshot(progress: Option<ProgressStatus>, exited: bool) -> TermSnapshot {
    TermSnapshot {
        generation: 0,
        title: String::new(),
        cursor_col: 0,
        cursor_row: 0,
        cursor_visible: true,
        cursor_shape: TermCursorShape::Block,
        cursor_blinking: false,
        display_offset: 0,
        history_size: 0,
        viewport_top_abs: 0,
        exited,
        progress,
        last_exit_code: None,
        osc7: None,
        lines: Vec::new(),
        images: Vec::new(),
    }
}

#[test]
fn card_progress_propagates_from_pty_session_and_snapshot() {
    let session = spawn_test_virtual();
    assert_eq!(resolve_card_progress(Some(&session), None), None);

    session.feed_output(b"\x1b]9;4;1;42\x07");
    assert_eq!(
        resolve_card_progress(Some(&session), None),
        Some(ProgressStatus::Set(42))
    );

    session.feed_output(b"\x1b]9;4;4;65\x07");
    assert_eq!(
        resolve_card_progress(Some(&session), None),
        Some(ProgressStatus::Pause(65))
    );

    session.feed_output(b"\x1b]9;4;2;88\x07");
    assert_eq!(
        resolve_card_progress(Some(&session), None),
        Some(ProgressStatus::Error(88))
    );

    session.feed_output(b"\x1b]9;4;3\x07");
    assert_eq!(
        resolve_card_progress(Some(&session), None),
        Some(ProgressStatus::Indeterminate)
    );

    session.feed_output(b"\x1b]9;4;0\x07");
    assert_eq!(resolve_card_progress(Some(&session), None), None);

    let snap = dummy_snapshot(Some(ProgressStatus::Set(70)), false);
    assert_eq!(
        resolve_card_progress(None, Some(&snap)),
        Some(ProgressStatus::Set(70))
    );
    let exited_snap = dummy_snapshot(Some(ProgressStatus::Set(70)), true);
    assert_eq!(
        resolve_card_progress(Some(&session), Some(&exited_snap)),
        None
    );
}

#[test]
fn progress_badge_formats_all_osc94_states() {
    assert_eq!(progress_badge_label(ProgressStatus::Set(42)), "42%");
    assert_eq!(progress_badge_label(ProgressStatus::Set(140)), "100%");
    assert_eq!(progress_badge_label(ProgressStatus::Pause(60)), "⏸ 60%");
    assert_eq!(progress_badge_label(ProgressStatus::Error(80)), "! 80%");
    assert_eq!(progress_badge_label(ProgressStatus::Indeterminate), "···");
}

#[test]
fn shorten_display_cwd_preserves_remote_osc7_host() {
    let session = spawn_test_virtual();
    session.feed_output(b"\x1b]7;file://prod-web/var/log/nginx/sites/edda\x07");
    let raw = session
        .display_cwd()
        .expect("remote OSC 7 should populate display_cwd");
    assert_eq!(raw, "prod-web:/var/log/nginx/sites/edda");
    assert_eq!(shorten_display_cwd(&raw), "prod-web:…/sites/edda");

    assert_eq!(
        shorten_display_cwd("prod-web:/srv/api"),
        "prod-web:/srv/api"
    );
    assert_eq!(shorten_display_cwd("C:/Users/alice"), "C:/Users/alice");
    assert_eq!(
        shorten_display_cwd("/var/log/nginx/sites/edda"),
        "…/sites/edda"
    );
}

#[test]
fn mission_control_i18n_renders_distinct_en_and_es_strings() {
    let t = THEMES[0];

    let (lbl_en, _) = card_status_pill(
        &PaneLiveStatus::NeedsInput {
            hint: "Esperando contraseña",
        },
        Language::En,
        t,
    )
    .expect("needs input pill");
    let (lbl_es, _) = card_status_pill(
        &PaneLiveStatus::NeedsInput {
            hint: "Esperando contraseña",
        },
        Language::Es,
        t,
    )
    .expect("needs input pill");
    assert_eq!(lbl_en, "Waiting for password");
    assert_eq!(lbl_es, "Esperando contraseña");

    assert_eq!(
        card_status_pill(
            &PaneLiveStatus::Working { elapsed_secs: 0 },
            Language::En,
            t
        )
        .map(|(s, _)| s),
        Some("Working".to_owned())
    );
    assert_eq!(
        card_status_pill(&PaneLiveStatus::Done, Language::En, t).map(|(s, _)| s),
        Some("Done".to_owned())
    );
    assert_eq!(
        card_status_pill(&PaneLiveStatus::Failed { exit_code: 2 }, Language::En, t).map(|(s, _)| s),
        Some("Exit 2".to_owned())
    );
    assert_eq!(
        card_status_pill(&PaneLiveStatus::Failed { exit_code: 2 }, Language::Es, t).map(|(s, _)| s),
        Some("Salida 2".to_owned())
    );

    let en = strings(Language::En);
    let es = strings(Language::Es);
    assert_eq!(en.mc_empty_filters, "No panes match the active filters.");
    assert_eq!(
        es.mc_empty_filters,
        "No hay paneles que coincidan con los filtros activos."
    );
    assert_eq!(en.mc_new_btn, "New panel");
    assert_eq!(es.mc_new_btn, "Nuevo panel");
    assert_eq!(en.mc_card_current, "Current");
    assert_eq!(es.mc_card_current, "Actual");
}

fn detached_info(
    daemon_pane_id: u64,
    process_name: Option<&str>,
    cwd: Option<&str>,
    detached_secs: u64,
) -> crate::app::DetachedSessionInfo {
    crate::app::DetachedSessionInfo {
        daemon_pane_id,
        shell_pid: None,
        cwd: cwd.map(str::to_owned),
        process_name: process_name.map(str::to_owned),
        detached_secs,
        memory_bytes: 0,
    }
}

#[test]
fn detached_filter_age_toggle_and_deterministic_sort() {
    // StatusFilter::Detached toggling
    let mut f = StatusFilter::All;
    f.toggle(StatusFilter::Detached);
    assert_eq!(f, StatusFilter::Detached);
    f.toggle(StatusFilter::Detached);
    assert_eq!(f, StatusFilter::All);
    f.toggle(StatusFilter::Failed);
    f.toggle(StatusFilter::Detached);
    assert_eq!(f, StatusFilter::Detached);

    // format_detached_age (EN & ES across all buckets)
    assert_eq!(format_detached_age(0, true), "0s ago");
    assert_eq!(format_detached_age(45, false), "hace 45s");
    assert_eq!(format_detached_age(180, true), "3m ago");
    assert_eq!(format_detached_age(180, false), "hace 3m");
    assert_eq!(format_detached_age(7200, true), "2h ago");
    assert_eq!(format_detached_age(7200, false), "hace 2h");
    assert_eq!(format_detached_age(259_200, true), "3d ago");
    assert_eq!(format_detached_age(259_200, false), "hace 3d");

    // Deterministic sorting of equal-detached_secs DetachedSessionInfo records
    let mut sessions = vec![
        detached_info(30, Some("zsh"), Some("/home/user/edda"), 10),
        detached_info(99, Some("claude"), Some("/var/log"), 5),
        detached_info(7, Some("nvim"), Some("/tmp/proj"), 10),
        detached_info(12, None, None, 5),
    ];
    sort_detached_sessions(&mut sessions);
    let ordered_ids: Vec<u64> = sessions.iter().map(|d| d.daemon_pane_id).collect();
    assert_eq!(ordered_ids, vec![12, 99, 7, 30]);

    // Reversed input produces the exact same deterministic order
    let mut reversed = sessions.clone();
    reversed.reverse();
    sort_detached_sessions(&mut reversed);
    assert_eq!(
        reversed
            .iter()
            .map(|d| d.daemon_pane_id)
            .collect::<Vec<_>>(),
        vec![12, 99, 7, 30]
    );

    // filter_detached_sessions: empty/whitespace, process_name, cwd, case-insensitivity, miss
    assert_eq!(filter_detached_sessions(&sessions, "").len(), 4);
    assert_eq!(filter_detached_sessions(&sessions, "   ").len(), 4);
    let by_proc = filter_detached_sessions(&sessions, "CLAUDE");
    assert_eq!(by_proc.len(), 1);
    assert_eq!(by_proc[0].daemon_pane_id, 99);
    let by_cwd = filter_detached_sessions(&sessions, "EDDA");
    assert_eq!(by_cwd.len(), 1);
    assert_eq!(by_cwd[0].daemon_pane_id, 30);
    assert!(filter_detached_sessions(&sessions, "nonexistent").is_empty());
}

#[test]
fn sending_is_stable_across_scroll_and_detects_replaced_panes() {
    let mut mc = MissionControlState::default();
    mc.set_viewport(1180., 760., 7);
    let targets: Vec<_> = (1..=7).map(PaneId).collect();
    mc.start_broadcast(targets.clone());
    assert_eq!(mc.visible_range(7), 0..6);
    mc.scroll_rows(1, 7);
    assert_eq!(mc.visible_range(7), 3..7);
    assert!(!mc.targets_changed(&targets));
    let mut reordered = targets;
    reordered.reverse();
    assert!(!mc.targets_changed(&reordered));
    reordered[0] = PaneId(99);
    assert!(mc.targets_changed(&reordered));
    assert!(mc.targets_changed(&[]));
}

#[test]
fn keyboard_navigation_keeps_selected_card_in_responsive_grid() {
    let mut mc = MissionControlState::default();
    for density in [GridDensity::Normal, GridDensity::Compact] {
        mc.density = density;
        for (w, h) in [(480., 320.), (640., 420.), (800., 520.), (1180., 760.)] {
            mc.set_viewport(w, h, 13);
            mc.reset_view();
            for _ in 1..13 {
                mc.move_selection(1, 13);
                assert!(mc.visible_range(13).contains(&mc.selected));
            }
        }
    }
}

#[test]
fn resize_preserves_selection_in_two_column_grid_and_detached_list() {
    let mut mc = MissionControlState::default();
    mc.set_viewport(480., 320., 4);
    mc.move_selection(2, 4);
    mc.set_viewport(1000., 320., 4);
    assert_eq!(mc.visible_range(4), 2..4);
    mc.status_filter = StatusFilter::Detached;
    mc.set_viewport(480., 320., 0);
    assert_eq!(mc.selected, 2);
}

#[test]
fn preview_history_is_independent_and_returns_to_live_output() {
    let session = spawn_test_virtual();
    for i in 0..30 {
        session.feed_output(format!("line {i}\r\n").as_bytes());
    }
    let snap = session.snapshot();
    let mut mc = MissionControlState::default();
    let pane = PaneId(1);
    assert!(mc.scroll_preview(pane, &session, &snap, 4, 3));
    let end = mc.history[&pane].lines.last().unwrap().plain_text();
    assert_eq!(end, "line 27");
    session.feed_output(b"line 30\r\n");
    let latest = session.snapshot();
    assert_eq!(latest.display_offset, snap.display_offset);
    assert_eq!(mc.history[&pane].lines.last().unwrap().plain_text(), end);
    assert!(mc.scroll_preview(pane, &session, &latest, 4, 1000));
    assert_eq!(mc.history[&pane].lines[0].plain_text(), "line 0");
    assert!(!mc.scroll_preview(pane, &session, &latest, 4, 1));
    assert!(mc.scroll_preview(pane, &session, &latest, 4, -1000));
    assert!(!mc.history.contains_key(&pane));
    assert_eq!(session.snapshot().display_offset, snap.display_offset);
}

#[test]
fn trackpad_motion_accumulates_per_target_and_direction() {
    use gpui::{ScrollDelta, point, px};
    let mut wheel = Wheel::default();
    let pane = Some(PaneId(1));
    let pixels = |y| ScrollDelta::Pixels(point(px(0.), px(y)));
    for _ in 0..7 {
        assert_eq!(wheel.steps(pane, pixels(2.), false), 0);
    }
    assert_eq!(wheel.steps(pane, pixels(2.), false), 1);
    assert_eq!(wheel.steps(pane, pixels(-15.), false), 0);
    assert_eq!(wheel.steps(pane, pixels(2.), false), 0);
    assert_eq!(wheel.steps(Some(PaneId(2)), pixels(14.), false), 0);
    assert_eq!(wheel.steps(None, pixels(-95.), false), 0);
    assert_eq!(wheel.steps(None, pixels(-1.), false), -1);
    assert_eq!(
        wheel.steps(pane, ScrollDelta::Lines(point(1., 0.)), true),
        3
    );
}

#[test]
fn scrolling_keeps_keyboard_actions_on_a_visible_card() {
    let mut mc = MissionControlState::default();
    mc.set_viewport(1180., 760., 13);
    mc.selected = 2;
    assert!(mc.scroll_rows(2, 13));
    assert_eq!(mc.selected, 8);
    assert!(mc.scroll_rows(10, 13));
    assert!(mc.visible_range(13).contains(&mc.selected));
    assert!(mc.scroll_rows(-10, 13));
    assert!(mc.visible_range(13).contains(&mc.selected));
}

#[test]
fn live_preview_keeps_cursor_visible_with_output_below_and_wide_text() {
    use super::card_footer::cursor_byte_end;
    assert_eq!(preview_start(20, 6, Some((3, 5))), 3);
    assert_eq!(preview_start(20, 6, Some((19, 5))), 14);
    assert_eq!(preview_start(20, 6, None), 14);
    assert_eq!(cursor_byte_end("ñ界a", 3), "ñ界a".len());
    assert_eq!(cursor_byte_end("e\u{301}x", 0), "e\u{301}".len());
}

#[test]
fn closing_a_pane_preserves_unrelated_input_and_does_not_redirect_keys() {
    let mut mc = MissionControlState::default();
    let (a, b) = (PaneId(1), PaneId(2));
    mc.enter_live(b);
    mc.remove_pane(a);
    assert_eq!(mc.interactive_pane, Some(b));
    mc.remove_pane(b);
    assert_eq!(mc.interactive_pane, None);
    mc.filter_focused = true;
    mc.filter.text = "editing".into();
    mc.remove_pane(a);
    assert!(mc.filter_focused);
    assert_eq!(mc.filter.text, "editing");
    mc.start_broadcast(vec![a, b]);
    mc.remove_pane(a);
    assert!(mc.targets_changed(&[b]));
}

#[test]
fn detached_ids_keep_the_distinguishing_suffix() {
    use super::detached::display_id;
    assert_eq!(display_id(12), "#12");
    assert_eq!(display_id(123_000_001), "…00001");
    assert_eq!(display_id(u64::MAX), "…51615");
}

#[test]
fn filtering_resets_scroll_and_selection() {
    let mut mc = MissionControlState {
        selected: 19,
        ..Default::default()
    };
    mc.scroll_row = 5;
    mc.reset_view();
    assert_eq!(mc.selected, 0);
    assert_eq!(mc.scroll_row, 0);
}

#[test]
fn gallery_only_builds_neighbours_and_keeps_selection_across_view_changes() {
    use super::layout::Layout;
    let mut mc = MissionControlState::new(false);
    mc.set_viewport(1180., 760., 1000);
    mc.move_selection(998, 1000);
    assert_eq!(Layout::new(&mc, 1000, false).indices, [997, 999, 998]);
    mc.filter.insert_str("edda");
    mc.switch_view();
    assert!(!mc.gallery);
    mc.transition = None;
    assert!(Layout::new(&mc, 1000, false).indices.contains(&998));
    mc.switch_view();
    assert!(mc.gallery);
    assert_eq!(mc.selected, 998);
    assert_eq!(mc.filter.text, "edda");
    assert!(mc.scroll_rows(1, 1000));
    assert_eq!(mc.selected, 999);
}

#[test]
fn gallery_geometry_is_stable_across_navigation() {
    use super::layout::Layout;
    let mut mc = MissionControlState::new(false);
    mc.set_viewport(1180., 760., 4);
    for index in [0, 1, 2, 3, 0, 3] {
        mc.select_gallery(index, Some(PaneId(index as u64)));
        let layout = Layout::new(&mc, 4, false);
        assert_eq!(layout.projection(index), (0., 0.));
        assert_eq!(layout.projection((index + 1) % 4).0, 1.);
        assert_eq!(layout.projection((index + 3) % 4).0, -1.);
        assert!(mc.transition.is_none());
    }
    mc.switch_view();
    assert!(!mc.gallery);
    assert!(Layout::new(&mc, 0, true).indices.is_empty());
}

#[test]
fn gallery_arrows_cycle_within_visible_results() {
    let mut mc = MissionControlState::new(false);
    assert_eq!(mc.gallery_neighbor(0, false), 0);
    assert_eq!(mc.gallery_neighbor(1, true), 0);
    assert_eq!(mc.gallery_neighbor(3, false), 2);
    assert_eq!(mc.gallery_neighbor(3, true), 1);
    mc.selected = 2;
    assert_eq!(mc.gallery_neighbor(3, true), 0);
    assert_eq!(mc.gallery_neighbor(3, false), 1);
}

#[test]
fn gallery_routes_input_only_to_an_explicit_live_selection() {
    let mut mc = MissionControlState::new(false);
    mc.select_gallery(2, Some(PaneId(42)));
    assert_eq!(mc.interactive_pane, Some(PaneId(42)));
    mc.select_gallery(mc.gallery_neighbor(3, true), Some(PaneId(7)));
    assert_eq!(mc.selected, 0);
    assert_eq!(mc.interactive_pane, Some(PaneId(7)));
    mc.focus_search();
    assert!(mc.interactive_pane.is_none());
    mc.status_filter = StatusFilter::Detached;
    mc.select_gallery(1, None);
    assert!(mc.interactive_pane.is_none());
}
