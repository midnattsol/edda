//! High-performance direct GPU canvas renderer for terminal panes with line-level shaping cache.
//!
//! Replaces per-row GPUI `Div`/`StyledText` flexbox trees with a single `canvas` element:
//! - Zero Taffy flexbox layout per terminal row.
//! - Per-row `ShapedLine` cache keyed by fast content+overlay hash, so unchanged rows skip
//!   text shaping completely across frames.
//! - Direct `ShapedLine::paint_background` + `ShapedLine::paint` calls on the GPU window.
//! - Captures exact `PanePaintedLayout` bounds in `prepaint` for pixel-accurate HiDPI hit testing.

use std::cell::RefCell;
use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::rc::Rc;
use std::sync::Arc;

use gpui::{
    AnyElement, Bounds, Font, FontStyle, FontWeight, IntoElement, Pixels, ShapedLine, SharedString,
    Styled, TextAlign, TextRun, UnderlineStyle, canvas, font, point, px,
};

use crate::app::PanePaintedLayout;
use crate::pane::PaneId;
use crate::pty::{SearchMatch, TermLine};
use crate::selection::TextSelection;
use crate::theme::Theme;

use super::lines::build_line_text_and_highlights;

/// Cached shaped rows for a single terminal pane.
#[derive(Default)]
pub struct PaneLineCache {
    font_size_bits: u32,
    theme_id: &'static str,
    font_family: SharedString,
    cell_w: Option<f32>,
    rows: Vec<(u64, Option<Arc<ShapedLine>>)>,
}

/// Shared per-pane line shaping caches owned by `EddaApp`.
pub type TerminalRenderCaches = Rc<RefCell<HashMap<PaneId, PaneLineCache>>>;

/// Owned snapshot of one visible row's content and transient overlays (cursor/selection/search).
struct RowRenderJob {
    hash: u64,
    line: TermLine,
    cursor_col: Option<usize>,
    sel_range: Option<(usize, usize)>,
    row_matches: Vec<SearchMatch>,
    row_active_match: Option<(usize, usize)>,
}

fn hash_row(
    line: &TermLine,
    cursor_col: Option<usize>,
    sel_range: Option<(usize, usize)>,
    row_matches: &[SearchMatch],
    row_active_match: Option<(usize, usize)>,
) -> u64 {
    let mut h = DefaultHasher::new();
    line.spans.len().hash(&mut h);
    for s in &line.spans {
        s.text.hash(&mut h);
        // Hash color discriminant & values without requiring Hash derive on TermColor
        match s.fg {
            crate::theme::TermColor::DefaultFg => 0u8.hash(&mut h),
            crate::theme::TermColor::DefaultBg => 1u8.hash(&mut h),
            crate::theme::TermColor::Ansi(c) => {
                2u8.hash(&mut h);
                c.hash(&mut h);
            }
            crate::theme::TermColor::Rgb(r, g, b) => {
                3u8.hash(&mut h);
                (r, g, b).hash(&mut h);
            }
        }
        match s.bg {
            None => 0u8.hash(&mut h),
            Some(crate::theme::TermColor::DefaultFg) => 1u8.hash(&mut h),
            Some(crate::theme::TermColor::DefaultBg) => 2u8.hash(&mut h),
            Some(crate::theme::TermColor::Ansi(c)) => {
                3u8.hash(&mut h);
                c.hash(&mut h);
            }
            Some(crate::theme::TermColor::Rgb(r, g, b)) => {
                4u8.hash(&mut h);
                (r, g, b).hash(&mut h);
            }
        }
        (s.bold, s.italic, s.underline).hash(&mut h);
    }
    cursor_col.hash(&mut h);
    sel_range.hash(&mut h);
    row_active_match.hash(&mut h);
    row_matches.len().hash(&mut h);
    for m in row_matches {
        (m.start_col, m.end_col).hash(&mut h);
    }
    h.finish()
}

/// Builds `(text, Vec<TextRun>)` for GPUI's `TextSystem::shape_line` from a terminal row.
pub fn build_line_text_and_runs(
    line: &TermLine,
    cursor_col: Option<usize>,
    sel_range: Option<(usize, usize)>,
    row_matches: &[SearchMatch],
    row_active_match: Option<(usize, usize)>,
    base_font: &Font,
    t: Theme,
) -> (String, Vec<TextRun>) {
    let (text, highlights) = build_line_text_and_highlights(
        line,
        cursor_col,
        sel_range,
        row_matches,
        row_active_match,
        t,
    );
    if text.is_empty() {
        return (text, Vec::new());
    }

    let default_fg = t.fg_hsla();
    let mut runs = Vec::with_capacity(highlights.len() * 2 + 1);
    let mut pos = 0usize;

    for (range, style) in highlights {
        if range.start > pos {
            runs.push(TextRun {
                len: range.start - pos,
                font: base_font.clone(),
                color: default_fg,
                background_color: None,
                underline: None,
                strikethrough: None,
            });
        }
        let mut run_font = base_font.clone();
        if let Some(w) = style.font_weight {
            run_font.weight = w;
        }
        if let Some(st) = style.font_style {
            run_font.style = st;
        }
        runs.push(TextRun {
            len: range.end - range.start,
            font: run_font,
            color: style.color.unwrap_or(default_fg),
            background_color: style.background_color,
            underline: style.underline.map(|u| UnderlineStyle {
                thickness: u.thickness,
                color: u.color,
                wavy: u.wavy,
            }),
            strikethrough: None,
        });
        pos = range.end;
    }

    if pos < text.len() {
        runs.push(TextRun {
            len: text.len() - pos,
            font: base_font.clone(),
            color: default_fg,
            background_color: None,
            underline: None,
            strikethrough: None,
        });
    }

    // Silence unused imports when FontWeight/FontStyle are inferred from HighlightStyle
    let _ = (FontWeight::NORMAL, FontStyle::Normal);
    (text, runs)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_terminal_canvas(
    pane_id: PaneId,
    lines: &[TermLine],
    cursor: Option<(usize, usize)>,
    active_sel: Option<TextSelection>,
    viewport_top_abs: i64,
    search_matches: &[SearchMatch],
    active_match: Option<SearchMatch>,
    font_family: SharedString,
    font_size_px: f32,
    line_h: f32,
    t: Theme,
    painted_layouts: Rc<RefCell<HashMap<PaneId, PanePaintedLayout>>>,
    render_caches: TerminalRenderCaches,
) -> AnyElement {
    let mut jobs = Vec::with_capacity(lines.len());
    let mut match_cursor = if search_matches.is_empty() {
        0
    } else {
        search_matches.partition_point(|m| m.abs_row < viewport_top_abs)
    };

    for (row_idx, line) in lines.iter().enumerate() {
        let cursor_col = cursor.and_then(|(cr, cc)| (cr == row_idx).then_some(cc));
        let sel_range = active_sel.and_then(|s| s.row_range(row_idx));
        let abs_row = viewport_top_abs + row_idx as i64;
        while match_cursor < search_matches.len() && search_matches[match_cursor].abs_row < abs_row
        {
            match_cursor += 1;
        }
        let row_match_start = match_cursor;
        while match_cursor < search_matches.len() && search_matches[match_cursor].abs_row == abs_row
        {
            match_cursor += 1;
        }
        let row_matches_slice = &search_matches[row_match_start..match_cursor];
        let row_active_match = active_match
            .filter(|m| m.abs_row == abs_row)
            .map(|m| (m.start_col, m.end_col));
        let hash = hash_row(
            line,
            cursor_col,
            sel_range,
            row_matches_slice,
            row_active_match,
        );
        jobs.push(RowRenderJob {
            hash,
            line: line.clone(),
            cursor_col,
            sel_range,
            row_matches: row_matches_slice.to_vec(),
            row_active_match,
        });
    }

    canvas(
        move |bounds: Bounds<Pixels>, window, _| {
            let font_size_bits = font_size_px.to_bits();
            let base_font = font(font_family.clone());
            let mut caches = render_caches.borrow_mut();
            let cache = caches.entry(pane_id).or_default();

            if cache.font_size_bits != font_size_bits
                || cache.theme_id != t.id
                || cache.font_family != font_family
            {
                cache.font_size_bits = font_size_bits;
                cache.theme_id = t.id;
                cache.font_family = font_family.clone();
                cache.cell_w = None;
                cache.rows.clear();
            }

            if cache.cell_w.is_none() {
                let sample = SharedString::from("0123456789");
                let run = TextRun {
                    len: sample.len(),
                    font: base_font.clone(),
                    color: gpui::black(),
                    background_color: None,
                    underline: None,
                    strikethrough: None,
                };
                let shaped = window
                    .text_system()
                    .shape_line(sample, px(font_size_px), &[run], None);
                let measured_w = f32::from(shaped.width) / 10.0;
                cache.cell_w = (measured_w > 3.0 && measured_w < 60.0).then_some(measured_w);
            }

            let origin_x = f32::from(bounds.origin.x);
            let origin_y = f32::from(bounds.origin.y);
            let row_bounds: Vec<(f32, f32)> = (0..jobs.len())
                .map(|r| {
                    let top = origin_y + r as f32 * line_h;
                    (top, top + line_h)
                })
                .collect();
            painted_layouts.borrow_mut().insert(
                pane_id,
                PanePaintedLayout {
                    origin_x,
                    cell_w: cache.cell_w,
                    row_bounds,
                },
            );

            cache.rows.resize_with(jobs.len(), || (0, None));
            let mut prepared: Vec<Option<Arc<ShapedLine>>> = Vec::with_capacity(jobs.len());

            for (idx, job) in jobs.iter().enumerate() {
                if job.line.spans.is_empty() && job.cursor_col.is_none() {
                    cache.rows[idx] = (job.hash, None);
                    prepared.push(None);
                    continue;
                }
                if cache.rows[idx].0 == job.hash && cache.rows[idx].1.is_some() {
                    prepared.push(cache.rows[idx].1.clone());
                    continue;
                }
                let (text, runs) = build_line_text_and_runs(
                    &job.line,
                    job.cursor_col,
                    job.sel_range,
                    &job.row_matches,
                    job.row_active_match,
                    &base_font,
                    t,
                );
                let shaped = if text.is_empty() {
                    None
                } else {
                    Some(Arc::new(window.text_system().shape_line(
                        SharedString::from(text),
                        px(font_size_px),
                        &runs,
                        None,
                    )))
                };
                cache.rows[idx] = (job.hash, shaped.clone());
                prepared.push(shaped);
            }

            prepared
        },
        move |bounds: Bounds<Pixels>, prepared, window, cx| {
            let line_h_px = px(line_h);
            for (row_idx, shaped_opt) in prepared.into_iter().enumerate() {
                if let Some(shaped) = shaped_opt {
                    let origin = point(bounds.origin.x, bounds.origin.y + px(row_idx as f32 * line_h));
                    let _ = shaped.paint_background(
                        origin,
                        line_h_px,
                        TextAlign::Left,
                        None,
                        window,
                        cx,
                    );
                    let _ = shaped.paint(origin, line_h_px, TextAlign::Left, None, window, cx);
                }
            }
        },
    )
    .flex_1()
    .w_full()
    .min_h(px(0.0))
    .overflow_hidden()
    .into_any_element()
}
