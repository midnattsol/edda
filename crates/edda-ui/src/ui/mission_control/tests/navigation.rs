use super::*;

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
    let copied = mc.preview_for_copy(pane, &latest);
    assert_eq!(copied.len(), 4);
    assert_eq!(copied.last().unwrap().plain_text(), "line 27");
    assert!(mc.scroll_preview(pane, &session, &latest, 4, 1000));
    assert_eq!(mc.history[&pane].lines[0].plain_text(), "line 0");
    assert!(!mc.scroll_preview(pane, &session, &latest, 4, 1));
    assert!(mc.scroll_preview(pane, &session, &latest, 4, -1000));
    assert!(!mc.history.contains_key(&pane));
    assert!(
        mc.preview_for_copy(pane, &latest)
            .iter()
            .any(|line| line.plain_text() == "line 30")
    );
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
    use super::super::card_footer::cursor_byte_end;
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
    use super::super::detached::display_id;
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
fn grid_only_builds_visible_rows_and_keeps_keyboard_selection_in_view() {
    let mut mc = MissionControlState::default();
    mc.set_viewport(1180., 760., 1000);
    mc.selected = 998;
    mc.clamp_selection(1000);
    let layout = super::super::layout::Layout::new(&mc, 1000, false);
    assert_eq!(layout.indices, mc.visible_range(1000));
    assert!(layout.indices.contains(&998));
    assert!(layout.indices.len() < 1000);
    assert!(mc.interactive_pane.is_none());
    mc.enter_live(PaneId(42));
    mc.focus_search();
    assert!(mc.interactive_pane.is_none());
}

#[test]
fn grid_reserves_space_for_a_new_pane_only_when_requested() {
    let mut mc = MissionControlState::default();
    mc.set_viewport(1180., 760., 1);
    assert_eq!(
        super::super::layout::Layout::new(&mc, 1, true).indices,
        0..2
    );
    assert_eq!(
        super::super::layout::Layout::new(&mc, 1, false).indices,
        0..1
    );
    assert!(
        super::super::layout::Layout::new(&mc, 0, true)
            .indices
            .is_empty()
    );
}

#[test]
fn shortcuts_popover_preserves_visible_panes() {
    let mut mc = MissionControlState::default();
    mc.set_viewport(1180., 520., 60);
    mc.selected = 41;
    mc.clamp_selection(60);
    let visible = mc.visible_range(60);
    mc.show_shortcuts = true;
    assert_eq!(visible, mc.visible_range(60));
    assert!(visible.contains(&mc.selected));
}

#[test]
fn preview_shape_key_invalidates_on_any_visual_dimension() {
    let base = PreviewShapeKey {
        generation: 10,
        history_end: None,
        compact: false,
        theme_id: "carbon",
        font_family: gpui::SharedString::from("JetBrains Mono"),
        ligatures: true,
        width_bits: 320.0f32.to_bits(),
        rows: 18,
        cursor: Some((3, 5)),
    };
    let same = base.clone();
    assert_eq!(base, same);

    let variants = [
        PreviewShapeKey {
            generation: 11,
            ..base.clone()
        },
        PreviewShapeKey {
            history_end: Some(42),
            ..base.clone()
        },
        PreviewShapeKey {
            compact: true,
            ..base.clone()
        },
        PreviewShapeKey {
            theme_id: "nord",
            ..base.clone()
        },
        PreviewShapeKey {
            font_family: gpui::SharedString::from("monospace"),
            ..base.clone()
        },
        PreviewShapeKey {
            ligatures: false,
            ..base.clone()
        },
        PreviewShapeKey {
            width_bits: 321.0f32.to_bits(),
            ..base.clone()
        },
        PreviewShapeKey {
            rows: 10,
            ..base.clone()
        },
        PreviewShapeKey {
            cursor: None,
            ..base.clone()
        },
        PreviewShapeKey {
            cursor: Some((3, 6)),
            ..base.clone()
        },
    ];
    for variant in variants {
        assert_ne!(base, variant);
    }
}

#[test]
fn cached_home_dir_and_shorten_cwd_with_home_work() {
    let mc = MissionControlState::default();
    let _ = mc.cached_home_dir();
    assert_eq!(
        shorten_cwd_with_home(Path::new("/home/alice/code/edda"), Some("/home/alice")),
        "~/code/edda"
    );
    assert_eq!(
        shorten_cwd_with_home(
            Path::new("/home/alice/work/org/team/edda"),
            Some("/home/alice")
        ),
        "~/…/team/edda"
    );
}

#[test]
fn card_menu_backdrop_dismissal_preserves_other_state() {
    let mut mc = MissionControlState::default();
    let p1 = PaneId(1);
    mc.toggle_pin(p1);
    mc.card_menu = Some(MissionCardMenu {
        pane_id: p1,
        tab_idx: 0,
        position: gpui::point(gpui::px(24.), gpui::px(36.)),
    });
    assert!(super::super::card_menu::dismiss_card_menu(&mut mc));
    assert!(mc.card_menu.is_none());
    assert!(mc.is_pinned(p1));
    assert!(!super::super::card_menu::dismiss_card_menu(&mut mc));
}

#[test]
fn preview_refresh_before_extract_advances_generation_same_frame() {
    let session = spawn_test_virtual();
    session.feed_output(b"first\r\n");
    let snap1 = session
        .take_ready_snapshot()
        .unwrap_or_else(|| session.snapshot());

    session.feed_output(b"second\r\n");
    // Refreshing snapshot before reading preview/status yields the newer generation immediately.
    let snap2 = session
        .take_ready_snapshot()
        .unwrap_or_else(|| session.snapshot());
    assert!(snap2.generation > snap1.generation);
    let (lines, _) = extract_preview_lines_with_cursor(&snap2.lines, None, 10);
    assert!(lines.iter().any(|l| l.plain_text().contains("second")));
}

#[test]
fn clean_done_counts_only_closed_panes_and_suppresses_toast_on_pending_close() {
    struct MockApp {
        panes: Vec<PaneId>,
        pending_close_on: Option<PaneId>,
        pending_close: bool,
    }
    let mut app = MockApp {
        panes: vec![PaneId(1), PaneId(2), PaneId(3), PaneId(4)],
        pending_close_on: Some(PaneId(3)),
        pending_close: false,
    };
    // Closing PaneId(2) succeeds, PaneId(3) triggers pending_close and keeps PaneId(3) open:
    // loop must stop and suppress toast (`None`).
    let res = super::super::toolbar::run_clean_done(
        &mut app,
        &[PaneId(2), PaneId(3), PaneId(4)],
        |a| a.panes.len(),
        |a, id| a.panes.contains(&id),
        |a| a.pending_close,
        |a, id| {
            if a.pending_close_on == Some(id) {
                a.pending_close = true;
            } else {
                a.panes.retain(|&p| p != id);
            }
        },
    );
    assert_eq!(res, None);
    assert_eq!(app.panes, vec![PaneId(1), PaneId(3), PaneId(4)]);

    // When all targeted panes actually close (leaving at least 1 pane), returns exact count.
    app.pending_close = false;
    app.pending_close_on = None;
    let res2 = super::super::toolbar::run_clean_done(
        &mut app,
        &[PaneId(3), PaneId(4), PaneId(1)],
        |a| a.panes.len(),
        |a, id| a.panes.contains(&id),
        |a| a.pending_close,
        |a, id| a.panes.retain(|&p| p != id),
    );
    assert_eq!(res2, Some(2));
    assert_eq!(app.panes, vec![PaneId(1)]);
}
