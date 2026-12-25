use super::*;
use crate::app::tests::dummy_snapshot;
use crate::pty::{TermCursorShape, TermLine, TermSpan};

fn view(top: usize, alternate: bool) -> TermSnapshot {
    let mut snap = dummy_snapshot(false, TermCursorShape::Block, false);
    snap.alternate_screen = alternate;
    if !alternate {
        snap.history_size = 100;
        snap.display_offset = 100 - top;
        snap.viewport_top_abs = top as i64;
    }
    snap.lines = (top..top + 8)
        .map(|row| TermLine {
            spans: [TermSpan {
                text: format!("line{row:03}"),
                ..Default::default()
            }]
            .into(),
            wrapped: false,
        })
        .collect();
    snap
}

fn press(snap: &TermSnapshot) -> PaneSelection {
    let cells = TextSelection {
        pane_id: PaneId(1),
        anchor: (5, 7),
        head: (5, 7),
        dragging: true,
        rectangular: false,
    };
    PaneSelection::new(cells, snap, None)
}

#[test]
fn wheel_moves_only_the_head_under_a_stationary_pointer_until_release() {
    let bottom = view(100, false);
    let top = view(60, false);
    let mut selection = press(&bottom);
    assert!(!selection.non_empty(&bottom));
    assert!(selection.non_empty(&top));
    assert_eq!(selection.absolute(&top).ordered(), ((65, 7), (105, 7)));
    assert_eq!(
        selection.visible(&top).unwrap().ordered(),
        ((5, 7), (7, usize::MAX))
    );
    let back = view(98, false);
    assert_eq!(selection.absolute(&back).ordered(), ((103, 7), (105, 7)));
    selection.freeze(&back);
    assert!(!selection.is_dragging());
    assert_eq!(selection.absolute(&bottom).ordered(), ((103, 7), (105, 7)));
    assert_eq!(
        selection.visible(&bottom).unwrap().ordered(),
        ((3, 7), (5, 7))
    );
    assert!(selection.visible(&top).is_none());
    assert!(selection.non_empty(&top));
}

#[test]
fn a_selection_belongs_to_one_buffer_and_column_layout() {
    let mut snap = view(20, false);
    let selection = press(&snap);
    assert!(!selection.matches(&view(20, true)));
    snap.history_epoch += 1;
    assert!(!selection.matches(&snap));
    snap.history_epoch -= 1;
    snap.columns -= 1;
    assert!(!selection.matches(&snap));
}

#[test]
fn only_a_drag_with_wheel_input_tracks_alternate_screen_redraws() {
    let first = view(40, true);
    let next = view(36, true);
    let mut selection = press(&first);
    selection.cells.head = (1, 0);
    selection.frame_changed(&first, &next);
    assert!(!selection.tui.is_active());
    selection.wheel = Some((Instant::now(), true));
    selection.frame_changed(&first, &next);
    let text = selection.tui.text(selection.cells).unwrap();
    assert_eq!(
        text,
        "line037\nline038\nline039\nline040\nline041\nline042\nline043\nline044\nline045"
    );
    selection.committed = Some(text.into());
    selection.freeze(&next);
    assert!(!selection.tui.is_active());
    assert!(selection.visible(&next).is_some());
    selection.frame_changed(&next, &first);
    assert!(selection.visible(&first).is_none());
    assert!(selection.non_empty(&first));
    assert!(selection.committed.as_deref().unwrap().ends_with("line045"));
}

#[test]
fn selection_edge_scroll_has_a_dead_zone_and_is_bounded_in_both_directions() {
    let delta = |y| edge_scroll_delta(y, 50., 650., 20.);
    assert_eq!(delta(65.), 0);
    assert_eq!(delta(635.), 0);
    assert_eq!(delta(53.), 1);
    assert_eq!(delta(648.), -1);
    assert_eq!(delta(-200.), 5);
    assert_eq!(delta(950.), -5);
}
