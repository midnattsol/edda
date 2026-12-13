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
    AnyElement, Bounds, Font, FontFeatures, FontStyle, FontWeight, IntoElement, Pixels, ShapedLine,
    SharedString, Styled, TextAlign, TextRun, UnderlineStyle, canvas, font, point, px,
};

use crate::app::PanePaintedLayout;
use crate::pane::PaneId;
use crate::pty::{SearchMatch, TermLine, TermSnapshot};
use crate::selection::TextSelection;
use crate::theme::Theme;

use super::decor::{
    self, CursorPaintKind, CursorPaintSpec, UnderlineDecor,
};
use super::lines::build_line_text_and_highlights_with_decors;

type UnderlineDecors = Arc<Vec<UnderlineDecor>>;
type CachedRowEntry = (u64, Option<Arc<ShapedLine>>, UnderlineDecors);
type PreparedRow = (Option<Arc<ShapedLine>>, UnderlineDecors);

/// Cached shaped rows for a single terminal pane.
#[derive(Default)]
pub struct PaneLineCache {
    font_size_bits: u32,
    theme_id: &'static str,
    font_family: SharedString,
    ligatures: bool,
    cell_w: Option<f32>,
    last_snap_ptr: usize,
    last_overlay_hash: u64,
    rows: Vec<CachedRowEntry>,
}

/// Shared per-pane line shaping caches owned by `EddaApp`.
pub type TerminalRenderCaches = Rc<RefCell<HashMap<PaneId, PaneLineCache>>>;

fn hash_overlays(
    block_cursor: Option<(usize, usize)>,
    active_sel: Option<TextSelection>,
    hover_link: Option<(usize, usize, usize)>,
    visible_matches: &[SearchMatch],
    active_match: Option<SearchMatch>,
) -> u64 {
    let mut h = DefaultHasher::new();
    block_cursor.hash(&mut h);
    active_sel.map(|s| (s.anchor, s.head, s.rectangular)).hash(&mut h);
    hover_link.hash(&mut h);
    active_match
        .map(|m| (m.abs_row, m.start_col, m.end_col))
        .hash(&mut h);
    visible_matches.len().hash(&mut h);
    for m in visible_matches {
        (m.abs_row, m.start_col, m.end_col).hash(&mut h);
    }
    h.finish()
}

fn hash_row(
    line: &TermLine,
    cursor_col: Option<usize>,
    sel_range: Option<(usize, usize)>,
    row_matches: &[SearchMatch],
    row_active_match: Option<(usize, usize)>,
    row_hover: Option<(usize, usize)>,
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
        match s.underline_color {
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
    }
    cursor_col.hash(&mut h);
    sel_range.hash(&mut h);
    row_active_match.hash(&mut h);
    row_hover.hash(&mut h);
    row_matches.len().hash(&mut h);
    for m in row_matches {
        (m.start_col, m.end_col).hash(&mut h);
    }
    h.finish()
}

/// Builds `(text, Vec<TextRun>, Vec<UnderlineDecor>)` for GPUI's `TextSystem::shape_line` and overlay painting.
pub(super) fn build_line_text_runs_and_decors(
    line: &TermLine,
    cursor_col: Option<usize>,
    sel_range: Option<(usize, usize)>,
    row_matches: &[SearchMatch],
    row_active_match: Option<(usize, usize)>,
    base_font: &Font,
    t: Theme,
) -> (String, Vec<TextRun>, Vec<UnderlineDecor>) {
    let (text, highlights, decors) = build_line_text_and_highlights_with_decors(
        line,
        cursor_col,
        sel_range,
        row_matches,
        row_active_match,
        t,
    );
    if text.is_empty() {
        return (text, Vec::new(), decors);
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
    (text, runs, decors)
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
    let (text, runs, _) = build_line_text_runs_and_decors(
        line,
        cursor_col,
        sel_range,
        row_matches,
        row_active_match,
        base_font,
        t,
    );
    (text, runs)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_terminal_canvas(
    pane_id: PaneId,
    snap: Arc<TermSnapshot>,
    cursor: Option<CursorPaintSpec>,
    hover_link: Option<(usize, usize, usize)>,
    active_sel: Option<TextSelection>,
    search_matches: &[SearchMatch],
    active_match: Option<SearchMatch>,
    font_family: SharedString,
    font_size_px: f32,
    ligatures: bool,
    line_h: f32,
    t: Theme,
    painted_layouts: Rc<RefCell<HashMap<PaneId, PanePaintedLayout>>>,
    render_caches: TerminalRenderCaches,
) -> AnyElement {
    let viewport_top_abs = snap.viewport_top_abs;
    let viewport_end_abs = viewport_top_abs + snap.lines.len() as i64;
    let visible_matches: Vec<SearchMatch> = if search_matches.is_empty() {
        Vec::new()
    } else {
        let start = search_matches.partition_point(|m| m.abs_row < viewport_top_abs);
        let end = search_matches.partition_point(|m| m.abs_row < viewport_end_abs);
        search_matches[start..end].to_vec()
    };
    let block_cursor = cursor
        .filter(|c| c.kind == CursorPaintKind::Block)
        .map(|c| (c.row, c.col));
    let overlay_hash = hash_overlays(
        block_cursor,
        active_sel,
        hover_link,
        &visible_matches,
        active_match,
    );

    canvas(
        move |bounds: Bounds<Pixels>, window, _| {
            let font_size_bits = font_size_px.to_bits();
            let mut base_font = font(font_family.clone());
            if !ligatures {
                base_font.features = FontFeatures::disable_ligatures();
            }
            let mut caches = render_caches.borrow_mut();
            let cache = caches.entry(pane_id).or_default();

            if cache.font_size_bits != font_size_bits
                || cache.theme_id != t.id
                || cache.font_family != font_family
                || cache.ligatures != ligatures
            {
                cache.font_size_bits = font_size_bits;
                cache.theme_id = t.id;
                cache.font_family = font_family.clone();
                cache.ligatures = ligatures;
                cache.cell_w = None;
                cache.last_snap_ptr = 0;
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

            let cell_w = cache.cell_w.unwrap_or(font_size_px * 0.6);
            let origin_x = f32::from(bounds.origin.x);
            let origin_y = f32::from(bounds.origin.y);
            let row_count = snap.lines.len();
            let row_bounds: Vec<(f32, f32)> = (0..row_count)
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

            // O(1) fast path: exact same Arc<TermSnapshot> and identical overlays -> skip per-row hashing.
            let snap_ptr = Arc::as_ptr(&snap) as usize;
            if cache.last_snap_ptr == snap_ptr
                && cache.last_overlay_hash == overlay_hash
                && cache.rows.len() == row_count
            {
                let prepared: Vec<PreparedRow> = cache
                    .rows
                    .iter()
                    .map(|(_, shaped, decors)| (shaped.clone(), Arc::clone(decors)))
                    .collect();
                return (prepared, cell_w);
            }

            let empty_decors: UnderlineDecors = Arc::default();
            cache
                .rows
                .resize_with(row_count, || (0, None, Arc::clone(&empty_decors)));
            let mut prepared: Vec<PreparedRow> = Vec::with_capacity(row_count);
            let mut match_cursor = 0usize;

            for (row_idx, line) in snap.lines.iter().enumerate() {
                let cursor_col = block_cursor.and_then(|(r, c)| (r == row_idx).then_some(c));
                let sel_range = active_sel.and_then(|s| s.row_range(row_idx));
                let row_hover = hover_link.and_then(|(hr, sc, ec)| (hr == row_idx).then_some((sc, ec)));
                let abs_row = viewport_top_abs + row_idx as i64;
                while match_cursor < visible_matches.len()
                    && visible_matches[match_cursor].abs_row < abs_row
                {
                    match_cursor += 1;
                }
                let row_match_start = match_cursor;
                while match_cursor < visible_matches.len()
                    && visible_matches[match_cursor].abs_row == abs_row
                {
                    match_cursor += 1;
                }
                let row_matches_slice = &visible_matches[row_match_start..match_cursor];
                let row_active_match = active_match
                    .filter(|m| m.abs_row == abs_row)
                    .map(|m| (m.start_col, m.end_col));
                let hash = hash_row(
                    line,
                    cursor_col,
                    sel_range,
                    row_matches_slice,
                    row_active_match,
                    row_hover,
                );

                if line.spans.is_empty() && cursor_col.is_none() {
                    cache.rows[row_idx] = (hash, None, Arc::clone(&empty_decors));
                    prepared.push((None, Arc::clone(&empty_decors)));
                    continue;
                }
                if cache.rows[row_idx].0 == hash && cache.rows[row_idx].1.is_some() {
                    prepared.push((
                        cache.rows[row_idx].1.clone(),
                        Arc::clone(&cache.rows[row_idx].2),
                    ));
                    continue;
                }
                let (text, runs, decors_vec) = build_line_text_runs_and_decors(
                    line,
                    cursor_col,
                    sel_range,
                    row_matches_slice,
                    row_active_match,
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
                let decors = if decors_vec.is_empty() {
                    Arc::clone(&empty_decors)
                } else {
                    Arc::new(decors_vec)
                };
                cache.rows[row_idx] = (hash, shaped.clone(), Arc::clone(&decors));
                prepared.push((shaped, decors));
            }

            cache.last_snap_ptr = snap_ptr;
            cache.last_overlay_hash = overlay_hash;
            (prepared, cell_w)
        },
        move |bounds: Bounds<Pixels>, (prepared, cell_w), window, cx| {
            let line_h_px = px(line_h);
            let row_count = prepared.len();
            for (row_idx, (shaped_opt, decors)) in prepared.into_iter().enumerate() {
                let origin = point(bounds.origin.x, bounds.origin.y + px(row_idx as f32 * line_h));
                if let Some(shaped) = shaped_opt {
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
                if !decors.is_empty() {
                    decor::paint_underlines(origin, cell_w, line_h, &decors, window);
                }
            }
            if let Some((hover_row, start_col, end_col)) = hover_link
                && hover_row < row_count
            {
                let origin =
                    point(bounds.origin.x, bounds.origin.y + px(hover_row as f32 * line_h));
                decor::paint_hover_underline(
                    origin,
                    cell_w,
                    line_h,
                    start_col,
                    end_col,
                    t.accent_hsla(),
                    window,
                );
            }
            if let Some(spec) = cursor
                && spec.row < row_count
            {
                let origin =
                    point(bounds.origin.x, bounds.origin.y + px(spec.row as f32 * line_h));
                decor::paint_cursor(origin, cell_w, line_h, spec, t.cursor_hsla(), window);
            }
        },
    )
    .flex_1()
    .w_full()
    .min_h(px(0.0))
    .overflow_hidden()
    .into_any_element()
}
