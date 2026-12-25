//! Low-level `rio-vt` cell/line extraction, color mapping, and terminal sizing helpers.

use rio_vt::ansi::CursorShape;
use rio_vt::config::colors::{AnsiColor, ColorRgb, NamedColor, term::TermColors};
use rio_vt::crosswords::pos::Line;
use rio_vt::crosswords::square::ContentTag;
use rio_vt::crosswords::style::{Style, StyleFlags, UnderlineKind};
use rio_vt::crosswords::{Crosswords, CrosswordsSize};
use rio_vt::event::EventListener;
use unicode_width::UnicodeWidthStr;

use crate::pty::TermColor;

use super::{TermCursorShape, TermLine, TermSpan, TermUnderline};

impl From<CursorShape> for TermCursorShape {
    fn from(shape: CursorShape) -> Self {
        match shape {
            CursorShape::Block => Self::Block,
            CursorShape::Underline => Self::Underline,
            CursorShape::Beam => Self::Beam,
            CursorShape::Hidden => Self::Hidden,
        }
    }
}

impl From<UnderlineKind> for TermUnderline {
    fn from(kind: UnderlineKind) -> Self {
        match kind {
            UnderlineKind::Single => Self::Single,
            UnderlineKind::Double => Self::Double,
            UnderlineKind::Curly => Self::Curly,
            UnderlineKind::Dotted => Self::Dotted,
            UnderlineKind::Dashed => Self::Dashed,
        }
    }
}

pub(super) fn normalize_size(
    cols: u16,
    rows: u16,
    cell_w: u16,
    cell_h: u16,
) -> (u16, u16, u16, u16, u16, u16) {
    let cols = cols.clamp(10, 500);
    let rows = rows.clamp(4, 200);
    let cell_w = cell_w.max(4);
    let cell_h = cell_h.max(8);
    let width_px = cols.saturating_mul(cell_w);
    let height_px = rows.saturating_mul(cell_h);
    (cols, rows, cell_w, cell_h, width_px, height_px)
}

pub(super) fn make_crosswords_size(
    cols: u16,
    rows: u16,
    width_px: u16,
    height_px: u16,
    cell_w: u16,
    cell_h: u16,
) -> CrosswordsSize {
    CrosswordsSize::new_with_dimensions(
        usize::from(cols),
        usize::from(rows),
        u32::from(width_px),
        u32::from(height_px),
        u32::from(cell_w),
        u32::from(cell_h),
    )
}

pub fn extract_line<T: EventListener>(
    term: &Crosswords<T>,
    line_idx: Line,
    cols: usize,
) -> TermLine {
    let grid = &term.grid;
    let row = &grid[line_idx];
    let styles = grid.styles();
    let mut cells = &row.inner[..cols.min(row.len())];
    let wrapped = cells.last().is_some_and(|sq| sq.wrapline());
    while let Some(&sq) = cells.last() {
        // Spaces at a soft wrap are part of the text, not right padding.
        if wrapped {
            break;
        }
        if !sq.is_default() && !sq.is_spacer() && !sq.is_leading_spacer() {
            let Some(id) = sq.style_id_checked() else {
                break;
            };
            if !matches!(sq.c(), ' ' | '\0')
                || sq.extras_id().is_some()
                || styles
                    .get(usize::from(id))
                    .is_some_and(Style::renders_on_blank)
            {
                break;
            }
        }
        cells = &cells[..cells.len() - 1];
    }
    if cells.is_empty() {
        return TermLine::default();
    }

    // Decode the style once per run. A palette-only or RGB-only cell stores its
    // background in the same bits as a codepoint's style and extras indices.
    let mut spans = Vec::new();
    while let Some(&first) = cells.first() {
        if first.is_spacer() || first.is_leading_spacer() {
            cells = &cells[1..];
            continue;
        }
        let Some(id) = first.style_id_checked() else {
            let len = cells
                .iter()
                .take_while(|sq| sq.raw() == first.raw())
                .count();
            let bg = match first.content_tag() {
                ContentTag::BgPalette => indexed_color(first.bg_palette_index(), term.colors()),
                ContentTag::BgRgb => {
                    let (r, g, b) = first.bg_rgb();
                    TermColor::Rgb(r, g, b)
                }
                ContentTag::Codepoint => unreachable!(),
            };
            spans.push(TermSpan {
                text: " ".repeat(len),
                bg: Some(bg),
                ..Default::default()
            });
            cells = &cells[len..];
            continue;
        };
        let style = styles.get(usize::from(id)).copied().unwrap_or_default();
        let hidden = style.flags.contains(StyleFlags::HIDDEN);
        let mut text = String::with_capacity(cells.len().min(64));
        let mut consumed = 0;
        for &sq in cells {
            if sq.is_spacer() || sq.is_leading_spacer() {
                consumed += 1;
                continue;
            }
            if sq.style_id_checked() != Some(id) {
                break;
            }
            consumed += 1;
            // Keep the grid intact for terminal operations, but never put a
            // concealed glyph in a shaped run, even under a selection/cursor.
            if hidden {
                text.push(' ');
                if sq.is_wide() {
                    text.push(' ');
                }
                continue;
            }
            let ch = sq.c();
            text.push(if ch == '\0' { ' ' } else { ch });
            if row.has_extras
                && let Some(ex) = sq.extras_id().and_then(|eid| grid.extras_table.get(eid))
            {
                text.extend(ex.zerowidth.iter().copied());
            }
        }
        let span = styled_span(style, text, term.colors());
        cells = &cells[consumed..];
        if cells.is_empty() && spans.is_empty() {
            return TermLine {
                spans: [span].into(),
                wrapped,
            };
        }
        spans.push(span);
    }
    TermLine {
        spans: spans.into(),
        wrapped,
    }
}

#[inline]
fn styled_span(style: Style, text: String, colors: &TermColors) -> TermSpan {
    let fg = map_color(style.fg, colors);
    let bg = map_color(style.bg, colors);
    let (fg, bg) = if style.flags.contains(StyleFlags::INVERSE) {
        (bg, Some(fg))
    } else {
        (fg, (bg != TermColor::DefaultBg).then_some(bg))
    };
    TermSpan {
        text,
        fg,
        bg,
        bold: style.flags.contains(StyleFlags::BOLD),
        italic: style.flags.contains(StyleFlags::ITALIC),
        dim: style.flags.contains(StyleFlags::DIM),
        strikeout: style.flags.contains(StyleFlags::STRIKEOUT),
        underline: style
            .flags
            .underline_kind()
            .map_or(TermUnderline::None, Into::into),
        underline_color: style.underline_color.map(|c| map_color(c, colors)),
    }
}

fn indexed_color(index: u8, colors: &TermColors) -> TermColor {
    match colors[usize::from(index)] {
        Some(override_rgb) => {
            let ColorRgb { r, g, b } = ColorRgb::from_color_arr(override_rgb);
            TermColor::Rgb(r, g, b)
        }
        None => TermColor::Ansi(index),
    }
}

fn map_color(color: AnsiColor, colors: &TermColors) -> TermColor {
    match color {
        AnsiColor::Named(NamedColor::Foreground | NamedColor::LightForeground) => {
            TermColor::DefaultFg
        }
        AnsiColor::Named(NamedColor::Background) => TermColor::DefaultBg,
        AnsiColor::Named(named) => indexed_color(named as u8, colors),
        AnsiColor::Indexed(idx) => indexed_color(idx, colors),
        AnsiColor::Spec(rgb) => TermColor::Rgb(rgb.r, rgb.g, rgb.b),
    }
}

#[inline]
pub(super) fn display_width(s: &str) -> usize {
    if s.is_ascii() { s.len() } else { s.width() }
}
