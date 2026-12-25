use super::*;
use crate::pty::TermSpan;
use crate::theme::TermColor;

fn line_from_parts(parts: &[&str]) -> TermLine {
    TermLine {
        wrapped: false,
        spans: parts
            .iter()
            .map(|s| TermSpan {
                text: (*s).to_owned(),
                fg: TermColor::DefaultFg,
                ..Default::default()
            })
            .collect(),
    }
}

#[test]
#[ignore = "microbenchmark for 1000 filtered viewports"]
fn filter_viewport_cost() {
    let line = line_from_parts(&["ERROR", &" message".repeat(18), " error"]);
    let mut matches = Vec::new();
    let start = std::time::Instant::now();
    for _ in 0..1000 {
        for _ in 0..50 {
            find_line_query_matches(std::hint::black_box(&line), "error", None, &mut matches);
            assert_eq!(matches.len(), 2);
        }
    }
    eprintln!("50 filtered rows: {:?} per frame", start.elapsed() / 1000);
}

#[test]
fn live_filter_query_matches_across_spans_and_unicode() {
    let line = line_from_parts(&["ERR", "OR: failed ", "error"]);
    let mut out = Vec::new();
    find_line_query_matches(&line, "error", None, &mut out);
    assert_eq!(out.len(), 2);
    assert_eq!((out[0].start_col, out[0].end_col), (0, 5));
    assert_eq!((out[1].start_col, out[1].end_col), (14, 19));

    // CJK wide char (width 2) before match
    let wide = line_from_parts(&["中", "Test"]);
    find_line_query_matches(&wide, "test", None, &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].start_col, out[0].end_col), (2, 6));

    // Multi-char lowercase expansion ('İ' -> "i\u{0307}") maps interior match start to base col.
    let expanded = line_from_parts(&["İx"]);
    find_line_query_matches(&expanded, "\u{0307}x", None, &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].start_col, out[0].end_col), (0, 2));

    // Regex mode highlights pattern matches across spans.
    let re = regex::RegexBuilder::new("err[a-z]+|failed")
        .case_insensitive(true)
        .build()
        .unwrap();
    find_line_query_matches(&line, "", Some(&re), &mut out);
    assert_eq!(out.len(), 3);
    assert_eq!((out[0].start_col, out[0].end_col), (0, 5));
    assert_eq!((out[1].start_col, out[1].end_col), (7, 13));
    assert_eq!((out[2].start_col, out[2].end_col), (14, 19));
}

#[test]
fn combining_marks_stay_attached_to_base_cell_and_plain_lines_skip_highlights() {
    let theme = crate::theme::THEMES[0];

    // Plain default-styled line without cursor/selection/search emits zero highlight runs.
    let plain = line_from_parts(&["hello world"]);
    let (text, highlights) = build_line_text_and_highlights(&plain, None, None, &[], None, theme);
    assert_eq!(text, "hello world");
    assert!(highlights.is_empty());

    // Combining acute on 'e' stays merged with col 0 for cursor and does not leak to col 1.
    let combining = line_from_parts(&["e\u{0301}x"]);
    let (text, hl_col0) =
        build_line_text_and_highlights(&combining, Some(0), None, &[], None, theme);
    assert_eq!(text, "e\u{0301}x");
    assert_eq!(hl_col0.len(), 1);
    assert_eq!(&text[hl_col0[0].0.clone()], "e\u{0301}");

    let (_, hl_col1) = build_line_text_and_highlights(&combining, Some(1), None, &[], None, theme);
    assert_eq!(hl_col1.len(), 1);
    assert_eq!(&text[hl_col1[0].0.clone()], "x");
}

#[test]
fn curly_underline_uses_wavy_true_and_sgr58_color() {
    let theme = crate::theme::THEMES[0];
    let ul_rgb = TermColor::Rgb(255, 80, 90);
    let line = TermLine {
        wrapped: false,
        spans: vec![TermSpan {
            text: "err".to_owned(),
            fg: TermColor::DefaultFg,
            underline: TermUnderline::Curly,
            underline_color: Some(ul_rgb),
            ..Default::default()
        }]
        .into(),
    };

    let (text, highlights, decors) =
        build_line_text_and_highlights_with_decors(&line, None, None, &[], None, theme);
    assert_eq!(text, "err");
    assert!(decors.is_empty());
    assert_eq!(highlights.len(), 1);
    let ul = highlights[0].1.underline.expect("curly underline style");
    assert!(ul.wavy);
    assert_eq!(ul.color, Some(theme.resolve_span_colors(ul_rgb, None).0));
}

#[test]
fn dotted_dashed_double_extract_underline_decors_and_skip_text_run() {
    let theme = crate::theme::THEMES[0];
    let ul_rgb = TermColor::Rgb(240, 190, 70);
    let line = TermLine {
        wrapped: false,
        spans: vec![
            TermSpan {
                text: "ab".to_owned(),
                fg: TermColor::DefaultFg,
                underline: TermUnderline::Dotted,
                underline_color: Some(ul_rgb),
                ..Default::default()
            },
            TermSpan {
                text: "c".to_owned(),
                fg: TermColor::Ansi(4),
                underline: TermUnderline::Dotted,
                underline_color: Some(ul_rgb),
                ..Default::default()
            },
            TermSpan {
                text: "中d".to_owned(),
                fg: TermColor::DefaultFg,
                underline: TermUnderline::Dashed,
                ..Default::default()
            },
        ]
        .into(),
    };

    let (_, highlights, decors) =
        build_line_text_and_highlights_with_decors(&line, None, None, &[], None, theme);
    for (_, style) in &highlights {
        assert!(style.underline.is_none());
    }
    assert_eq!(decors.len(), 2);
    assert_eq!(decors[0].start_col, 0);
    assert_eq!(decors[0].end_col, 3);
    assert_eq!(decors[0].kind, DecorKind::Underline(TermUnderline::Dotted));
    assert_eq!(decors[0].color, theme.resolve_span_colors(ul_rgb, None).0);
    assert_eq!(decors[1].start_col, 3);
    assert_eq!(decors[1].end_col, 6);
    assert_eq!(decors[1].kind, DecorKind::Underline(TermUnderline::Dashed));
}

#[test]
fn unfocused_cursor_uses_hollow_block_and_only_focused_blink_on_block_inverts() {
    use super::super::decor::{CursorPaintKind, CursorPaintSpec, resolve_cursor_paint_spec};
    use crate::pty::TermCursorShape;

    assert_eq!(
        resolve_cursor_paint_spec(true, false, TermCursorShape::Block, true, 2, 4),
        Some(CursorPaintSpec {
            row: 2,
            col: 4,
            kind: CursorPaintKind::HollowBlock,
        })
    );
    assert_eq!(
        resolve_cursor_paint_spec(true, false, TermCursorShape::Beam, false, 1, 3),
        Some(CursorPaintSpec {
            row: 1,
            col: 3,
            kind: CursorPaintKind::HollowBlock,
        })
    );
    assert_eq!(
        resolve_cursor_paint_spec(true, true, TermCursorShape::Block, false, 0, 0),
        None
    );
    assert_eq!(
        resolve_cursor_paint_spec(true, true, TermCursorShape::Beam, true, 0, 1),
        Some(CursorPaintSpec {
            row: 0,
            col: 1,
            kind: CursorPaintKind::Beam,
        })
    );
    assert_eq!(
        resolve_cursor_paint_spec(true, true, TermCursorShape::Underline, true, 0, 2),
        Some(CursorPaintSpec {
            row: 0,
            col: 2,
            kind: CursorPaintKind::Underline,
        })
    );
    assert_eq!(
        resolve_cursor_paint_spec(false, false, TermCursorShape::Block, true, 0, 0),
        None
    );

    let theme = crate::theme::THEMES[0];
    let line = line_from_parts(&["abc"]);
    let unfocused_spec =
        resolve_cursor_paint_spec(true, false, TermCursorShape::Block, true, 0, 1).unwrap();
    let block_col = (unfocused_spec.kind == CursorPaintKind::Block).then_some(unfocused_spec.col);
    assert_eq!(block_col, None);
    let (_, hl_unfocused, _) =
        build_line_text_and_highlights_with_decors(&line, block_col, None, &[], None, theme);
    assert!(hl_unfocused.is_empty());

    let focused_spec =
        resolve_cursor_paint_spec(true, true, TermCursorShape::Block, true, 0, 1).unwrap();
    let block_col = (focused_spec.kind == CursorPaintKind::Block).then_some(focused_spec.col);
    assert_eq!(block_col, Some(1));
    let (_, hl_focused, _) =
        build_line_text_and_highlights_with_decors(&line, block_col, None, &[], None, theme);
    assert_eq!(hl_focused.len(), 1);
    assert_eq!(hl_focused[0].1.background_color, Some(theme.cursor_hsla()));
}
