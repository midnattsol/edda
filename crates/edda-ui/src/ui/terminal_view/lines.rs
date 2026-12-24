//! Terminal line shaping, span highlight merging, and live-filter match highlighting.

use std::ops::Range;

use gpui::{FontStyle, FontWeight, HighlightStyle, UnderlineStyle, px};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use crate::pty::{SearchMatch, TermLine, TermUnderline};
use crate::theme::Theme;

use super::decor::{DecorKind, LineDecor};

pub(super) type HighlightSpan = (Range<usize>, HighlightStyle);
pub(super) type LineHighlightsWithDecors = (String, Vec<HighlightSpan>, Vec<LineDecor>);

fn span_display_width(text: &str) -> usize {
    if text.is_ascii() {
        text.len()
    } else {
        text.width()
    }
}

fn push_merged_decor(decors: &mut Vec<LineDecor>, decor: LineDecor) {
    if decor.start_col >= decor.end_col {
        return;
    }
    if let Some(last) = decors.last_mut()
        && last.end_col == decor.start_col
        && last.kind == decor.kind
        && last.color == decor.color
    {
        last.end_col = decor.end_col;
        return;
    }
    decors.push(decor);
}

fn push_merged_highlight(
    highlights: &mut Vec<(Range<usize>, HighlightStyle)>,
    range: Range<usize>,
    style: HighlightStyle,
) {
    if range.start >= range.end || style == HighlightStyle::default() {
        return;
    }
    if let Some((last_range, last_style)) = highlights.last_mut()
        && last_range.end == range.start
        && *last_style == style
    {
        last_range.end = range.end;
        return;
    }
    highlights.push((range, style));
}

pub(super) fn build_line_text_and_highlights_with_decors(
    line: &TermLine,
    cursor_col: Option<usize>,
    sel_range: Option<(usize, usize)>,
    row_matches: &[SearchMatch],
    row_active_match: Option<(usize, usize)>,
    t: Theme,
) -> LineHighlightsWithDecors {
    let text_cap: usize = line.spans.iter().map(|s| s.text.len()).sum();
    let mut text = String::with_capacity(text_cap);
    let mut highlights: Vec<(Range<usize>, HighlightStyle)> = Vec::new();
    let mut decors: Vec<LineDecor> = Vec::new();
    let mut current_col = 0usize;
    let mut prev_col = 0usize;
    let has_row_match = !row_matches.is_empty();
    let has_custom_underline = line.spans.iter().any(|s| {
        matches!(
            s.underline,
            TermUnderline::Dotted | TermUnderline::Dashed | TermUnderline::Double
        )
    });
    let needs_per_char = cursor_col.is_some() || sel_range.is_some() || has_row_match;
    let mut row_match_idx = 0usize;
    let default_fg = t.fg_hsla();
    let bg_hsla = t.bg_hsla();
    let cursor_hsla = t.cursor_hsla();
    let bar_hsla = t.bar_hsla();
    let accent_hsla = t.accent_hsla();
    let selection_bg_hsla = t.selection_bg_hsla();

    for span in &line.spans {
        let (fg, bg) = t.resolve_span_colors(span.fg, span.bg);
        let ul_col = span
            .underline_color
            .map_or(fg, |uc| t.resolve_span_colors(uc, span.bg).0);
        let gpui_underline = match span.underline {
            TermUnderline::Single => Some(UnderlineStyle {
                thickness: px(1.0),
                color: Some(ul_col),
                wavy: false,
            }),
            TermUnderline::Curly => Some(UnderlineStyle {
                thickness: px(1.0),
                color: Some(ul_col),
                wavy: true,
            }),
            TermUnderline::None
            | TermUnderline::Dotted
            | TermUnderline::Dashed
            | TermUnderline::Double => None,
        };
        let base_style = HighlightStyle {
            color: (fg != default_fg).then_some(fg),
            background_color: bg,
            font_weight: span.bold.then_some(FontWeight::BOLD),
            font_style: span.italic.then_some(FontStyle::Italic),
            underline: gpui_underline,
            ..Default::default()
        };
        let span_start_col = current_col;

        if needs_per_char {
            for ch in span.text.graphemes(true) {
                let w = ch.width();
                let char_col = if w == 0 {
                    prev_col
                } else {
                    prev_col = current_col;
                    current_col
                };
                let start = text.len();
                text.push_str(ch);
                let end = text.len();
                let is_cursor = cursor_col == Some(char_col);
                let is_selected = sel_range.is_some_and(|(sc, ec)| char_col >= sc && char_col < ec);
                let is_active_match =
                    row_active_match.is_some_and(|(sc, ec)| char_col >= sc && char_col < ec);
                while row_match_idx < row_matches.len()
                    && row_matches[row_match_idx].end_col <= char_col
                {
                    row_match_idx += 1;
                }
                let is_any_match = !is_active_match
                    && row_matches
                        .get(row_match_idx)
                        .is_some_and(|m| char_col >= m.start_col && char_col < m.end_col);

                let style = if is_cursor {
                    HighlightStyle {
                        color: Some(bg_hsla),
                        background_color: Some(cursor_hsla),
                        ..base_style
                    }
                } else if is_active_match {
                    HighlightStyle {
                        color: Some(bar_hsla),
                        background_color: Some(accent_hsla),
                        ..base_style
                    }
                } else if is_any_match || is_selected {
                    HighlightStyle {
                        color: Some(default_fg),
                        background_color: Some(selection_bg_hsla),
                        ..base_style
                    }
                } else {
                    base_style
                };
                push_merged_highlight(&mut highlights, start..end, style);
                current_col += w;
            }
        } else {
            let start = text.len();
            text.push_str(&span.text);
            let end = text.len();
            push_merged_highlight(&mut highlights, start..end, base_style);
            if has_custom_underline {
                current_col += span_display_width(&span.text);
            }
        }

        if matches!(
            span.underline,
            TermUnderline::Dotted | TermUnderline::Dashed | TermUnderline::Double
        ) {
            push_merged_decor(
                &mut decors,
                LineDecor {
                    start_col: span_start_col,
                    end_col: current_col,
                    kind: DecorKind::Underline(span.underline),
                    color: ul_col,
                },
            );
        }
    }

    if let Some(c_col) = cursor_col
        && c_col >= current_col
    {
        let pad = c_col - current_col;
        for _ in 0..pad {
            text.push(' ');
        }
        let start = text.len();
        text.push(' ');
        let end = text.len();
        push_merged_highlight(
            &mut highlights,
            start..end,
            HighlightStyle {
                color: Some(t.bg_hsla()),
                background_color: Some(t.cursor_hsla()),
                ..Default::default()
            },
        );
    }

    (text, highlights, decors)
}

#[cfg(test)]
pub(super) fn build_line_text_and_highlights(
    line: &TermLine,
    cursor_col: Option<usize>,
    sel_range: Option<(usize, usize)>,
    row_matches: &[SearchMatch],
    row_active_match: Option<(usize, usize)>,
    t: Theme,
) -> (String, Vec<(Range<usize>, HighlightStyle)>) {
    let (text, highlights, _) = build_line_text_and_highlights_with_decors(
        line,
        cursor_col,
        sel_range,
        row_matches,
        row_active_match,
        t,
    );
    (text, highlights)
}

/// Finds all case-insensitive occurrences of `query_lower` (or `regex` when provided) in `line`
/// and writes their display-column ranges into `out`.
pub(super) fn find_line_query_matches(
    line: &TermLine,
    query_lower: &str,
    regex: Option<&regex::Regex>,
    out: &mut Vec<SearchMatch>,
) {
    out.clear();
    if (regex.is_none() && query_lower.is_empty()) || line.spans.is_empty() {
        return;
    }

    // For ordinary ASCII logs every byte is one cell, even across style spans.
    if line.spans.iter().all(|span| span.text.is_ascii()) {
        let mut text = line.plain_text();
        let mut push = |start_col, end_col| {
            if start_col < end_col {
                out.push(SearchMatch {
                    abs_row: 0,
                    start_col,
                    end_col,
                });
            }
        };
        if let Some(re) = regex {
            for m in re.find_iter(&text) {
                push(m.start(), m.end());
            }
        } else {
            text.make_ascii_lowercase();
            for (start, hit) in text.match_indices(query_lower) {
                push(start, start + hit.len());
            }
        }
        return;
    }

    let cap: usize = line.spans.iter().map(|s| s.text.len()).sum();
    let mut text = String::with_capacity(cap);
    let mut byte_to_col: Vec<(usize, usize, usize)> = Vec::with_capacity(cap);
    let mut col = 0usize;

    for span in &line.spans {
        for ch in span.text.graphemes(true) {
            let w = ch.width();
            let start_b = text.len();
            if regex.is_some() {
                text.push_str(ch);
            } else if ch.is_ascii() {
                text.extend(ch.chars().map(|c| c.to_ascii_lowercase()));
            } else {
                for lc in ch.chars().flat_map(char::to_lowercase) {
                    text.push(lc);
                }
            }
            byte_to_col.push((start_b, col, col + w));
            col += w;
        }
    }

    let push_range = |match_start_b: usize, match_end_b: usize, out: &mut Vec<SearchMatch>| {
        if match_start_b >= match_end_b {
            return;
        }
        let start_idx = byte_to_col
            .partition_point(|&(b, _, _)| b <= match_start_b)
            .saturating_sub(1);
        let end_idx = byte_to_col
            .partition_point(|&(b, _, _)| b < match_end_b)
            .saturating_sub(1);
        let start_col = byte_to_col[start_idx].1;
        let end_col = byte_to_col[end_idx].2;
        if start_col < end_col {
            out.push(SearchMatch {
                abs_row: 0,
                start_col,
                end_col,
            });
        }
    };

    if let Some(re) = regex {
        for m in re.find_iter(&text) {
            push_range(m.start(), m.end(), out);
        }
        return;
    }

    let mut search_from = 0usize;
    while search_from < text.len() {
        let Some(rel) = text[search_from..].find(query_lower) else {
            break;
        };
        let match_start_b = search_from + rel;
        let match_end_b = match_start_b + query_lower.len();
        push_range(match_start_b, match_end_b, out);
        search_from = match_end_b;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pty::TermSpan;
    use crate::theme::TermColor;

    fn line_from_parts(parts: &[&str]) -> TermLine {
        TermLine {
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
        let (text, highlights) =
            build_line_text_and_highlights(&plain, None, None, &[], None, theme);
        assert_eq!(text, "hello world");
        assert!(highlights.is_empty());

        // Combining acute on 'e' stays merged with col 0 for cursor and does not leak to col 1.
        let combining = line_from_parts(&["e\u{0301}x"]);
        let (text, hl_col0) =
            build_line_text_and_highlights(&combining, Some(0), None, &[], None, theme);
        assert_eq!(text, "e\u{0301}x");
        assert_eq!(hl_col0.len(), 1);
        assert_eq!(&text[hl_col0[0].0.clone()], "e\u{0301}");

        let (_, hl_col1) =
            build_line_text_and_highlights(&combining, Some(1), None, &[], None, theme);
        assert_eq!(hl_col1.len(), 1);
        assert_eq!(&text[hl_col1[0].0.clone()], "x");
    }

    #[test]
    fn curly_underline_uses_wavy_true_and_sgr58_color() {
        let theme = crate::theme::THEMES[0];
        let ul_rgb = TermColor::Rgb(255, 80, 90);
        let line = TermLine {
            spans: vec![TermSpan {
                text: "err".to_owned(),
                fg: TermColor::DefaultFg,
                underline: TermUnderline::Curly,
                underline_color: Some(ul_rgb),
                ..Default::default()
            }],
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
            ],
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
        let block_col =
            (unfocused_spec.kind == CursorPaintKind::Block).then_some(unfocused_spec.col);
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
}
