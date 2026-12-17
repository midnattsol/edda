use super::{TAB_EPSILON, TAB_SPRING};
use gpui::SpringState;

#[test]
fn preview_slots_match_the_order_after_release() {
    for from in 0..5 {
        for to in 0..5 {
            let preview = super::DropPreview {
                from,
                to,
                group: None,
            };
            let mut expected = vec![0, 1, 2, 3, 4];
            let moved = expected.remove(from);
            expected.insert(to, moved);
            assert_eq!(
                (0..5).map(|i| preview.source(i)).collect::<Vec<_>>(),
                expected
            );
        }
    }
}

#[test]
fn outline_reverses_mid_drag_without_overshooting() {
    for fps in [60, 120, 144] {
        let mut state = SpringState {
            position: 1.,
            velocity: 0.,
        };
        for (target, ms) in [(2., 80), (1., 350)] {
            for _ in 0..(fps * ms / 1000) {
                state = super::GROUP_SPRING.step(state, target, 1. / fps as f32);
                assert!((1.0..=2.0).contains(&state.position));
            }
            assert!(state.position > 1. && state.position < 2.);
        }
        assert!(state.position - 1. < 0.001);
    }
}

#[test]
fn tab_transition_settles_without_overshoot() {
    for fps in [60, 120, 144] {
        let mut state = SpringState::default();
        for target in [1., 0.36, 0.] {
            for _ in 0..(fps * 160 / 1000) {
                let before = state.position;
                state = TAB_SPRING.step(state, target, 1. / fps as f32);
                assert!((before.min(target)..=before.max(target)).contains(&state.position));
            }
            assert!(TAB_SPRING.is_settled(state, target, TAB_EPSILON));
        }
    }
}

#[test]
fn viewport_culling_skips_offscreen_tabs_and_preserves_total_width() {
    use super::{StripItemLayout, TAB_GAP, compute_culled_strip_range};

    let tab_w = 140.0;
    let pad = crate::ui::ds::space::MD;
    let mut items = Vec::with_capacity(120);
    let mut x = pad;
    for _ in 0..120 {
        items.push(StripItemLayout {
            x,
            width: tab_w,
            must_render: false,
        });
        x += tab_w + TAB_GAP;
    }
    let expected_total = x - TAB_GAP + pad;

    // Scrolled into the middle of 120 tabs with 800px viewport and 280px overscan.
    let range = compute_culled_strip_range(&items, 5000.0, 800.0, 280.0);
    assert!(range.first_vis > 20);
    assert!(range.end_vis < 50);
    let rendered_count = range.end_vis - range.first_vis;
    assert!(
        rendered_count < 15,
        "expected culled visible slice, got {rendered_count}"
    );
    assert!((range.total_content_w - expected_total).abs() < 0.01);

    // Verify spacer + visible items + trailing spacer equals exact total scrollable width.
    let vis_start = items[range.first_vis].x;
    let vis_end = items[range.end_vis - 1].x + items[range.end_vis - 1].width;
    let reconstructed_total = pad
        + range.leading_spacer_w
        + TAB_GAP
        + (vis_end - vis_start)
        + TAB_GAP
        + range.trailing_spacer_w
        + pad;
    assert!(
        (reconstructed_total - expected_total).abs() < 0.01,
        "reconstructed {reconstructed_total} != expected {expected_total}"
    );

    // At scroll=0, leading spacer is 0 and trailing spacer covers the culled tail.
    let at_start = compute_culled_strip_range(&items, 0.0, 800.0, 280.0);
    assert_eq!(at_start.first_vis, 0);
    assert_eq!(at_start.leading_spacer_w, 0.0);
    assert!(at_start.trailing_spacer_w > 0.0);
    assert!(at_start.end_vis < 15);
}

#[test]
fn dropping_tab_on_own_group_header_moves_it_to_group_end_matching_preview() {
    use super::group_header_drop_target;
    use crate::app::{Tab, TabDrop};
    use crate::pane::{PaneId, PaneNode};

    let mk_tab = |id: u64, group_id: Option<u64>| Tab {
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
    };

    let tabs = vec![mk_tab(1, Some(10)), mk_tab(2, Some(10)), mk_tab(3, None)];
    // Dragging T0 onto its own group header (10) targets TabDrop::After(1) (end of group).
    assert_eq!(
        group_header_drop_target(&tabs, 0, 10),
        Some(TabDrop::After(1))
    );
    // Dragging T2 (ungrouped) onto group 10 returns None -> delegates to assign_tab_to_group.
    assert_eq!(group_header_drop_target(&tabs, 2, 10), None);
}
