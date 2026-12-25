//! Terminal line shaping, span highlight merging, and live-filter match highlighting.

use std::ops::Range;

use gpui::{FontStyle, FontWeight, HighlightStyle, UnderlineStyle, px};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use crate::pty::{SearchMatch, TermLine, TermUnderline};
use crate::theme::Theme;

use super::decor::{DecorKind, LineDecor};

type HighlightSpan = (Range<usize>, HighlightStyle);
#[cfg(test)]
type LineHighlightsWithDecors = (String, Vec<HighlightSpan>, Vec<LineDecor>);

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

/// Visit adjacent runs in byte order. The canvas emits final GPUI TextRuns
/// directly, with no intermediate list of ranges and no gaps to reconstruct.
pub(super) fn visit_line_styles(
    line: &TermLine,
    cursor_col: Option<usize>,
    sel_range: Option<(usize, usize)>,
    row_matches: &[SearchMatch],
    row_active_match: Option<(usize, usize)>,
    t: Theme,
    mut emit: impl FnMut(Range<usize>, HighlightStyle),
) -> (String, Vec<LineDecor>) {
    let text_cap: usize = line.spans.iter().map(|s| s.text.len()).sum();
    let mut text = String::with_capacity(text_cap);
    let mut pending: Option<HighlightSpan> = None;
    let mut push = |range: Range<usize>, style| {
        if range.is_empty() {
            return;
        }
        if let Some((last, prev)) = &mut pending
            && *prev == style
        {
            last.end = range.end;
        } else if let Some((last, prev)) = pending.replace((range, style)) {
            emit(last, prev);
        }
    };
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
    let needs_per_char =
        cursor_col.is_some() || sel_range.is_some() || has_row_match || row_active_match.is_some();
    let mut row_match_idx = 0usize;
    let default_fg = t.fg_hsla();
    let bg_hsla = t.bg_hsla();
    let cursor_hsla = t.cursor_hsla();
    let bar_hsla = t.bar_hsla();
    let accent_hsla = t.accent_hsla();
    let selection_bg_hsla = t.selection_bg_hsla();

    for span in line.spans.iter() {
        let (fg, bg) = if span.fg == crate::pty::TermColor::DefaultFg && span.bg.is_none() {
            (default_fg, None)
        } else {
            t.resolve_span_colors(span.fg, span.bg)
        };
        let fg = if span.dim { fg.opacity(0.6) } else { fg };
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
            strikethrough: span.strikeout.then_some(gpui::StrikethroughStyle {
                thickness: px(1.0),
                color: None,
            }),
            ..Default::default()
        };
        let span_start_col = current_col;

        let start = text.len();
        text.push_str(&span.text);
        if needs_per_char {
            let mut glyph = |range, w: usize| {
                let char_col = if w == 0 {
                    prev_col
                } else {
                    prev_col = current_col;
                    current_col
                };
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
                push(range, style);
                current_col += w;
            };
            if span.text.is_ascii() {
                for i in start..text.len() {
                    glyph(i..i + 1, 1);
                }
            } else {
                for (offset, cluster) in span.text.grapheme_indices(true) {
                    let i = start + offset;
                    glyph(i..i + cluster.len(), cluster.width());
                }
            }
        } else {
            push(start..text.len(), base_style);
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
        let padding_start = text.len();
        text.extend(std::iter::repeat_n(' ', pad));
        push(padding_start..text.len(), HighlightStyle::default());
        let start = text.len();
        text.push(' ');
        let end = text.len();
        push(
            start..end,
            HighlightStyle {
                color: Some(t.bg_hsla()),
                background_color: Some(t.cursor_hsla()),
                ..Default::default()
            },
        );
    }

    if let Some((range, style)) = pending {
        emit(range, style);
    }
    (text, decors)
}

#[cfg(test)]
fn build_line_text_and_highlights_with_decors(
    line: &TermLine,
    cursor_col: Option<usize>,
    sel_range: Option<(usize, usize)>,
    row_matches: &[SearchMatch],
    row_active_match: Option<(usize, usize)>,
    t: Theme,
) -> LineHighlightsWithDecors {
    let mut highlights = Vec::new();
    let (text, decors) = visit_line_styles(
        line,
        cursor_col,
        sel_range,
        row_matches,
        row_active_match,
        t,
        |range, style| {
            if style != HighlightStyle::default() {
                highlights.push((range, style));
            }
        },
    );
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

    for span in line.spans.iter() {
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
mod tests;
