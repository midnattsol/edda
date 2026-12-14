//! Low-level `rio-vt` cell/line extraction, color mapping, and terminal sizing helpers.

use rio_vt::ansi::CursorShape;
use rio_vt::config::colors::{AnsiColor, NamedColor};
use rio_vt::crosswords::pos::{Column, Line};
use rio_vt::crosswords::square::{ContentTag, Square};
use rio_vt::crosswords::style::{StyleFlags, UnderlineKind};
use rio_vt::crosswords::{Crosswords, CrosswordsSize};
use rio_vt::event::EventListener;
use unicode_width::UnicodeWidthChar;

use crate::theme::TermColor;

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

pub(super) fn normalize_size(cols: u16, rows: u16, cell_w: u16, cell_h: u16) -> (u16, u16, u16, u16, u16, u16) {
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

pub fn extract_line<T: EventListener>(term: &Crosswords<T>, line_idx: Line, cols: usize) -> TermLine {
    let grid = &term.grid;
    let row = &grid[line_idx];
    let styles = grid.styles();

    // Trim trailing default-bg non-underlined blank cells up front so empty lines do zero allocations.
    let mut effective_cols = cols.min(row.len());
    while effective_cols > 0 {
        let sq = row[Column(effective_cols - 1)];
        if sq.is_spacer() || sq.is_leading_spacer() {
            effective_cols -= 1;
            continue;
        }
        if matches!(sq.content_tag(), ContentTag::Codepoint)
            && matches!(sq.c(), ' ' | '\0')
            && sq.extras_id_checked().is_none()
        {
            let has_visible_attr = styles
                .get(usize::from(sq.style_id()))
                .is_some_and(|s| {
                    s.flags.contains(StyleFlags::INVERSE)
                        || s.flags.underline_kind().is_some()
                        || map_color(s.bg) != TermColor::DefaultBg
                });
            if !has_visible_attr {
                effective_cols -= 1;
                continue;
            }
        }
        break;
    }
    if effective_cols == 0 {
        return TermLine { spans: Vec::new() };
    }

    let mut spans: Vec<TermSpan> = Vec::with_capacity(4);
    #[allow(clippy::type_complexity)]
    let mut cached_style: Option<(
        u16,
        TermColor,
        Option<TermColor>,
        bool,
        bool,
        TermUnderline,
        Option<TermColor>,
    )> = None;

    for col in 0..effective_cols {
        let sq: Square = row[Column(col)];
        if sq.is_spacer() || sq.is_leading_spacer() {
            continue;
        }

        let (fg, bg, bold, italic, underline, underline_color, ch) = match sq.content_tag() {
            ContentTag::BgPalette => (
                TermColor::DefaultFg,
                Some(TermColor::Ansi(sq.bg_palette_index())),
                false,
                false,
                TermUnderline::None,
                None,
                ' ',
            ),
            ContentTag::BgRgb => {
                let (r, g, b) = sq.bg_rgb();
                (
                    TermColor::DefaultFg,
                    Some(TermColor::Rgb(r, g, b)),
                    false,
                    false,
                    TermUnderline::None,
                    None,
                    ' ',
                )
            }
            ContentTag::Codepoint => {
                let sid = sq.style_id();
                let (fg, bg, bold, italic, underline, underline_color) = match cached_style {
                    Some((prev_sid, fg, bg, bold, italic, underline, underline_color))
                        if prev_sid == sid =>
                    {
                        (fg, bg, bold, italic, underline, underline_color)
                    }
                    _ => {
                        let style = styles.get(usize::from(sid)).copied().unwrap_or_default();
                        let inverse = style.flags.contains(StyleFlags::INVERSE);
                        let raw_fg = map_color(style.fg);
                        let raw_bg = map_color(style.bg);
                        let (fg, bg) = if inverse {
                            (raw_bg, Some(raw_fg))
                        } else {
                            (raw_fg, (raw_bg != TermColor::DefaultBg).then_some(raw_bg))
                        };
                        let bold = style.flags.contains(StyleFlags::BOLD);
                        let italic = style.flags.contains(StyleFlags::ITALIC);
                        let underline = style
                            .flags
                            .underline_kind()
                            .map_or(TermUnderline::None, Into::into);
                        let underline_color = style.underline_color.map(map_color);
                        cached_style =
                            Some((sid, fg, bg, bold, italic, underline, underline_color));
                        (fg, bg, bold, italic, underline, underline_color)
                    }
                };
                let c = sq.c();
                (
                    fg,
                    bg,
                    bold,
                    italic,
                    underline,
                    underline_color,
                    if c == '\0' { ' ' } else { c },
                )
            }
        };

        let zerowidth = sq
            .extras_id_checked()
            .and_then(|eid| grid.extras_table.get(eid))
            .map(|ex| ex.zerowidth.as_slice());

        if let Some(last) = spans.last_mut()
            && last.fg == fg
            && last.bg == bg
            && last.bold == bold
            && last.italic == italic
            && last.underline == underline
            && last.underline_color == underline_color
        {
            last.text.push(ch);
            if let Some(zw) = zerowidth {
                last.text.extend(zw.iter().copied());
            }
            continue;
        }

        let mut text = String::new();
        text.push(ch);
        if let Some(zw) = zerowidth {
            text.extend(zw.iter().copied());
        }
        spans.push(TermSpan {
            text,
            fg,
            bg,
            bold,
            italic,
            underline,
            underline_color,
        });
    }

    TermLine { spans }
}

fn map_color(color: AnsiColor) -> TermColor {
    match color {
        AnsiColor::Named(NamedColor::Foreground | NamedColor::LightForeground) => {
            TermColor::DefaultFg
        }
        AnsiColor::Named(NamedColor::Background) => TermColor::DefaultBg,
        AnsiColor::Named(named) => TermColor::Ansi(named as u8),
        AnsiColor::Indexed(idx) => TermColor::Ansi(idx),
        AnsiColor::Spec(rgb) => TermColor::Rgb(rgb.r, rgb.g, rgb.b),
    }
}

#[inline]
pub(super) fn display_width(s: &str) -> usize {
    if s.is_ascii() {
        s.len()
    } else {
        s.chars().map(|c| c.width().unwrap_or(1)).sum()
    }
}
