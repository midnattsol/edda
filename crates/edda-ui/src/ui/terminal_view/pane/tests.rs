use gpui::{ScrollDelta, point, px};

use super::{accumulate_scroll_lines, clip_image_rect};

#[test]
fn shift_wheel_recovers_linux_axis_swap_for_terminal_selection() {
    use super::input::terminal_scroll_delta;

    let lines = ScrollDelta::Lines(point(-2., 0.));
    let pixels = ScrollDelta::Pixels(point(px(35.), px(0.)));
    let mixed = ScrollDelta::Lines(point(9., 1.));
    let mut accum = 0.;
    let mut steps = |delta, shift| {
        accumulate_scroll_lines(&mut accum, terminal_scroll_delta(delta, shift), 16.)
    };
    assert_eq!(steps(lines, false), 0);
    assert_eq!(steps(lines, true), -6);
    assert_eq!(steps(mixed, true), 3);
    assert_eq!(steps(pixels, false), 0);
    assert_eq!(steps(pixels, true), 2);
    assert_eq!(accum, 3.);
}

#[test]
fn clip_image_rect_in_bounds() {
    let res = clip_image_rect(
        20.0,
        30.0,
        120.0,
        80.0,
        10.0,
        8.0,
        Some((0.0, 0.0, 400.0, 300.0)),
    );
    assert_eq!(res, Some((20.0, 30.0, 120.0, 80.0)));
}

#[test]
fn clip_image_rect_scrolled_partially_above_and_below() {
    // Partially scrolled above top padding (top = -12, pad_y = 8 => 20px cropped off top)
    let above = clip_image_rect(
        20.0,
        -12.0,
        120.0,
        80.0,
        10.0,
        8.0,
        Some((0.0, 0.0, 400.0, 300.0)),
    );
    assert_eq!(above, Some((20.0, 8.0, 120.0, 60.0)));

    // Partially scrolled below bottom padding (ph = 300, pad_y = 8 => bottom edge = 292)
    let below = clip_image_rect(
        20.0,
        250.0,
        120.0,
        80.0,
        10.0,
        8.0,
        Some((0.0, 0.0, 400.0, 300.0)),
    );
    assert_eq!(below, Some((20.0, 250.0, 120.0, 42.0)));

    // Partially scrolled past right edge
    let right = clip_image_rect(
        350.0,
        30.0,
        120.0,
        80.0,
        10.0,
        8.0,
        Some((0.0, 0.0, 400.0, 300.0)),
    );
    assert_eq!(right, Some((350.0, 30.0, 40.0, 80.0)));
}

#[test]
fn clip_image_rect_completely_off_screen_returns_none() {
    assert_eq!(
        clip_image_rect(
            20.0,
            -80.0,
            120.0,
            80.0,
            10.0,
            8.0,
            Some((0.0, 0.0, 400.0, 300.0))
        ),
        None
    );
    assert_eq!(
        clip_image_rect(
            20.0,
            295.0,
            120.0,
            80.0,
            10.0,
            8.0,
            Some((0.0, 0.0, 400.0, 300.0))
        ),
        None
    );
    assert_eq!(
        clip_image_rect(
            390.0,
            30.0,
            120.0,
            80.0,
            10.0,
            8.0,
            Some((0.0, 0.0, 400.0, 300.0))
        ),
        None
    );
    assert_eq!(
        clip_image_rect(
            20.0,
            30.0,
            0.0,
            80.0,
            10.0,
            8.0,
            Some((0.0, 0.0, 400.0, 300.0))
        ),
        None
    );
}

#[test]
fn clip_image_rect_narrow_or_short_pane_returns_none() {
    // pw == 2 * pad_x -> zero inner width
    assert_eq!(
        clip_image_rect(
            10.0,
            8.0,
            100.0,
            80.0,
            10.0,
            8.0,
            Some((0.0, 0.0, 20.0, 300.0))
        ),
        None
    );
    // pw < 2 * pad_x -> negative inner width
    assert_eq!(
        clip_image_rect(
            10.0,
            8.0,
            100.0,
            80.0,
            10.0,
            8.0,
            Some((0.0, 0.0, 12.0, 300.0))
        ),
        None
    );
    // ph <= 2 * pad_y
    assert_eq!(
        clip_image_rect(
            10.0,
            8.0,
            100.0,
            80.0,
            10.0,
            8.0,
            Some((0.0, 0.0, 400.0, 16.0))
        ),
        None
    );
}

#[test]
fn clip_image_rect_without_pane_bounds_still_clamps_to_padding() {
    // In-bounds with None
    assert_eq!(
        clip_image_rect(20.0, 30.0, 120.0, 80.0, 10.0, 8.0, None),
        Some((20.0, 30.0, 120.0, 80.0))
    );
    // Partially above pad_y and left of pad_x
    assert_eq!(
        clip_image_rect(4.0, -10.0, 100.0, 50.0, 10.0, 8.0, None),
        Some((10.0, 8.0, 94.0, 32.0))
    );
    // Completely clipped above pad_y even with pane_bounds == None
    assert_eq!(
        clip_image_rect(20.0, -50.0, 100.0, 50.0, 10.0, 8.0, None),
        None
    );
    // Completely clipped left of pad_x even with pane_bounds == None
    assert_eq!(
        clip_image_rect(-95.0, 20.0, 100.0, 50.0, 10.0, 8.0, None),
        None
    );
}

#[test]
fn clip_image_rect_non_finite_inputs_return_none() {
    let bounds = Some((0.0, 0.0, 400.0, 300.0));
    assert_eq!(
        clip_image_rect(f32::NAN, 30.0, 100.0, 80.0, 10.0, 8.0, bounds),
        None
    );
    assert_eq!(
        clip_image_rect(20.0, f32::NAN, 100.0, 80.0, 10.0, 8.0, bounds),
        None
    );
    assert_eq!(
        clip_image_rect(20.0, 30.0, f32::NAN, 80.0, 10.0, 8.0, bounds),
        None
    );
    assert_eq!(
        clip_image_rect(20.0, 30.0, 100.0, f32::NAN, 10.0, 8.0, bounds),
        None
    );
    assert_eq!(
        clip_image_rect(20.0, 30.0, 100.0, 80.0, f32::NAN, 8.0, bounds),
        None
    );
    assert_eq!(
        clip_image_rect(20.0, 30.0, 100.0, 80.0, 10.0, f32::NAN, bounds),
        None
    );
    assert_eq!(
        clip_image_rect(
            20.0,
            30.0,
            100.0,
            80.0,
            10.0,
            8.0,
            Some((0.0, 0.0, f32::NAN, 300.0))
        ),
        None
    );
    assert_eq!(
        clip_image_rect(
            20.0,
            30.0,
            100.0,
            80.0,
            10.0,
            8.0,
            Some((0.0, 0.0, 400.0, f32::NAN))
        ),
        None
    );
    assert_eq!(
        clip_image_rect(20.0, 30.0, f32::INFINITY, 80.0, 10.0, 8.0, None),
        None
    );
    assert_eq!(
        clip_image_rect(20.0, 30.0, 100.0, f32::INFINITY, 10.0, 8.0, None),
        None
    );
    assert_eq!(
        clip_image_rect(f32::NEG_INFINITY, 30.0, 100.0, 80.0, 10.0, 8.0, bounds),
        None
    );
    assert_eq!(
        clip_image_rect(
            20.0,
            30.0,
            100.0,
            80.0,
            10.0,
            8.0,
            Some((0.0, 0.0, f32::INFINITY, 300.0))
        ),
        None
    );
}

#[test]
fn accumulate_scroll_lines_accumulates_fractional_pixels_and_resets_cleanly() {
    let mut accum = 0.0;
    let line_h = 20.0;

    // Sub-line trackpad events accumulate across calls until reaching 1 line step.
    assert_eq!(
        accumulate_scroll_lines(
            &mut accum,
            ScrollDelta::Pixels(point(px(0.0), px(8.0))),
            line_h
        ),
        0
    );
    assert!((accum - 8.0).abs() < 1e-5);
    assert_eq!(
        accumulate_scroll_lines(
            &mut accum,
            ScrollDelta::Pixels(point(px(0.0), px(8.0))),
            line_h
        ),
        0
    );
    assert!((accum - 16.0).abs() < 1e-5);
    assert_eq!(
        accumulate_scroll_lines(
            &mut accum,
            ScrollDelta::Pixels(point(px(0.0), px(8.0))),
            line_h
        ),
        1
    );
    assert!((accum - 4.0).abs() < 1e-5);

    // Direction reversal discards the prior positive remainder.
    assert_eq!(
        accumulate_scroll_lines(
            &mut accum,
            ScrollDelta::Pixels(point(px(0.0), px(-10.0))),
            line_h
        ),
        0
    );
    assert!((accum - (-10.0)).abs() < 1e-5);
    assert_eq!(
        accumulate_scroll_lines(
            &mut accum,
            ScrollDelta::Pixels(point(px(0.0), px(-15.0))),
            line_h
        ),
        -1
    );
    assert!((accum - (-5.0)).abs() < 1e-5);

    // Zero and non-finite pixel deltas do not disturb the accumulator.
    assert_eq!(
        accumulate_scroll_lines(
            &mut accum,
            ScrollDelta::Pixels(point(px(0.0), px(0.0))),
            line_h
        ),
        0
    );
    assert_eq!(
        accumulate_scroll_lines(
            &mut accum,
            ScrollDelta::Pixels(point(px(0.0), px(f32::NAN))),
            line_h
        ),
        0
    );
    assert!((accum - (-5.0)).abs() < 1e-5);

    // Discrete line deltas reset accumulator and preserve sign for small non-zero values.
    assert_eq!(
        accumulate_scroll_lines(&mut accum, ScrollDelta::Lines(point(0.0, 0.1)), line_h),
        1
    );
    assert_eq!(accum, 0.0);
    assert_eq!(
        accumulate_scroll_lines(&mut accum, ScrollDelta::Lines(point(0.0, -0.1)), line_h),
        -1
    );
    assert_eq!(
        accumulate_scroll_lines(&mut accum, ScrollDelta::Lines(point(0.0, 2.0)), line_h),
        6
    );
    assert_eq!(
        accumulate_scroll_lines(&mut accum, ScrollDelta::Lines(point(0.0, 0.0)), line_h),
        0
    );
}

#[test]
fn snap_wide_col_start_includes_wide_char_from_second_cell() {
    use crate::pty::{TermCursorShape, TermLine, TermSnapshot, TermSpan};
    use crate::selection::TextSelection;
    use crate::theme::TermColor;

    let snap = TermSnapshot {
        generation: 1,
        colors: Default::default(),
        title: String::new(),
        cursor_col: 0,
        cursor_row: 0,
        cursor_visible: false,
        cursor_shape: TermCursorShape::Block,
        cursor_blinking: false,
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
        lines: vec![
            TermLine {
                wrapped: false,
                spans: vec![TermSpan {
                    text: "a中x".to_owned(),
                    fg: TermColor::DefaultFg,
                    ..Default::default()
                }]
                .into(),
            },
            TermLine {
                wrapped: false,
                spans: vec![TermSpan {
                    text: "👨‍💻 ok".to_owned(),
                    fg: TermColor::DefaultFg,
                    ..Default::default()
                }]
                .into(),
            },
        ],
        images: Vec::new(),
    };

    // Row 0: "a" at col 0, "中" at [1, 3), "x" at col 3.
    assert_eq!(super::snap_wide_col_start(Some(&snap), 0, 0), 0);
    assert_eq!(super::snap_wide_col_start(Some(&snap), 0, 1), 1);
    assert_eq!(super::snap_wide_col_start(Some(&snap), 0, 2), 1);
    assert_eq!(super::snap_wide_col_start(Some(&snap), 0, 3), 3);

    let anchor_col = super::snap_wide_col_start(Some(&snap), 0, 2);
    let sel = TextSelection {
        pane_id: crate::pane::PaneId(1),
        anchor: (0, anchor_col),
        head: (0, 4),
        dragging: false,
        rectangular: false,
    };
    assert_eq!(sel.extract_text(&snap).as_deref(), Some("中x"));

    // Row 1: "👨‍💻" at [0, 2). Dragging from 2nd cell (col 1) snaps to col 0.
    assert_eq!(super::snap_wide_col_start(Some(&snap), 1, 1), 0);
}
