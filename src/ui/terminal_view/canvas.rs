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
use unicode_width::UnicodeWidthChar;

use crate::app::PanePaintedLayout;
use crate::pane::PaneId;
use crate::pty::{SearchMatch, TermLine, TermSnapshot};
use crate::selection::TextSelection;
use crate::theme::Theme;

use super::decor::{
    self, CursorPaintKind, CursorPaintSpec, UnderlineDecor,
};
use super::lines::build_line_text_and_highlights_with_decors;

type UnderlineDecors = Rc<Vec<UnderlineDecor>>;
type PreparedRow = (Option<Rc<ShapedLine>>, UnderlineDecors);

/// Cached shaped rows for a single terminal pane.
pub struct PaneLineCache {
    font_size_bits: u32,
    theme_id: &'static str,
    font_family: SharedString,
    ligatures: bool,
    base_font: Font,
    cell_w: Option<f32>,
    last_snap_gen: u64,
    last_overlay_hash: u64,
    /// Prepared rows for the last rendered frame (shared via `Rc` for O(1) fast-path hits).
    last_prepared: Rc<Vec<PreparedRow>>,
    /// Content-addressed pool of recently shaped rows so scrolling hits in O(1) instead of 0%.
    row_pool: HashMap<u64, PreparedRow>,
    /// Previous frame's row pool for two-generation bounded eviction.
    prev_pool: HashMap<u64, PreparedRow>,
}

impl Default for PaneLineCache {
    fn default() -> Self {
        Self {
            font_size_bits: 0,
            theme_id: "",
            font_family: SharedString::default(),
            ligatures: false,
            base_font: font("monospace"),
            cell_w: None,
            last_snap_gen: 0,
            last_overlay_hash: 0,
            last_prepared: Rc::new(Vec::new()),
            row_pool: HashMap::new(),
            prev_pool: HashMap::new(),
        }
    }
}

/// Shared per-pane line shaping caches owned by `EddaApp`.
pub type TerminalRenderCaches = Rc<RefCell<HashMap<PaneId, PaneLineCache>>>;

fn hash_overlays(
    active_sel: Option<TextSelection>,
    visible_matches: &[SearchMatch],
    active_match: Option<SearchMatch>,
) -> u64 {
    let mut h = DefaultHasher::new();
    active_sel.map(|s| (s.anchor, s.head, s.rectangular)).hash(&mut h);
    active_match
        .map(|m| (m.abs_row, m.start_col, m.end_col))
        .hash(&mut h);
    visible_matches.len().hash(&mut h);
    for m in visible_matches {
        (m.abs_row, m.start_col, m.end_col).hash(&mut h);
    }
    h.finish()
}

/// Extracts the grapheme (base char + trailing zero-width combining marks/variation selectors)
/// and display width at `target_col` on `line` for block-cursor overlay painting.
fn cell_char_at(line: &TermLine, target_col: usize) -> Option<(String, usize, bool, bool)> {
    let mut col = 0usize;
    let mut found: Option<(String, usize, bool, bool)> = None;
    for span in &line.spans {
        for ch in span.text.chars() {
            let w = ch.width().unwrap_or(1);
            if w == 0 {
                if let Some((ref mut grapheme, _, _, _)) = found {
                    grapheme.push(ch);
                }
                continue;
            }
            if found.is_some() {
                return found;
            }
            if col == target_col {
                let mut g = String::with_capacity(4);
                g.push(ch);
                found = Some((g, w, span.bold, span.italic));
            } else if col > target_col {
                return None;
            }
            col += w;
        }
    }
    found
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

/// High-performance GPU canvas renderer for Live Filter mode, reusing `PaneLineCache`'s
/// content-addressed `row_pool` so Live Filter avoids per-row `Div`/`StyledText` Taffy trees.
#[allow(clippy::too_many_arguments)]
pub(super) fn render_live_filter_canvas(
    pane_id: PaneId,
    lines: Vec<TermLine>,
    query_lower: String,
    compiled_regex: Option<regex::Regex>,
    font_family: SharedString,
    font_size_px: f32,
    ligatures: bool,
    line_h: f32,
    t: Theme,
    render_caches: TerminalRenderCaches,
) -> AnyElement {
    use super::lines::find_line_query_matches;

    canvas(
        move |_bounds: Bounds<Pixels>, window, _| {
            let font_size_bits = font_size_px.to_bits();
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
                let mut f = font(font_family.clone());
                if !ligatures {
                    f.features = FontFeatures::disable_ligatures();
                }
                cache.base_font = f;
                cache.cell_w = None;
                cache.last_snap_gen = 0;
                cache.last_prepared = Rc::new(Vec::new());
                cache.row_pool.clear();
                cache.prev_pool.clear();
            }

            if cache.cell_w.is_none() {
                let sample = SharedString::from("0123456789");
                let run = TextRun {
                    len: sample.len(),
                    font: cache.base_font.clone(),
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
            let max_pool = (lines.len() * 2).max(128);
            if cache.row_pool.len() > max_pool {
                cache.prev_pool = std::mem::take(&mut cache.row_pool);
            }
            let empty_decors: UnderlineDecors = Rc::default();
            let mut prepared: Vec<PreparedRow> = Vec::with_capacity(lines.len());
            let mut row_matches: Vec<SearchMatch> = Vec::new();

            for line in &lines {
                if line.spans.is_empty() {
                    prepared.push((None, Rc::clone(&empty_decors)));
                    continue;
                }
                find_line_query_matches(line, &query_lower, compiled_regex.as_ref(), &mut row_matches);
                let hash = hash_row(line, None, None, &row_matches, None);
                if let Some(hit) = cache.row_pool.get(&hash) {
                    prepared.push((hit.0.clone(), Rc::clone(&hit.1)));
                    continue;
                }
                if let Some(hit) = cache.prev_pool.get(&hash) {
                    let entry = (hit.0.clone(), Rc::clone(&hit.1));
                    cache
                        .row_pool
                        .insert(hash, (entry.0.clone(), Rc::clone(&entry.1)));
                    prepared.push(entry);
                    continue;
                }
                let (text, runs, decors_vec) = build_line_text_runs_and_decors(
                    line,
                    None,
                    None,
                    &row_matches,
                    None,
                    &cache.base_font,
                    t,
                );
                let shaped = if text.is_empty() {
                    None
                } else {
                    Some(Rc::new(window.text_system().shape_line(
                        SharedString::from(text),
                        px(font_size_px),
                        &runs,
                        None,
                    )))
                };
                let decors = if decors_vec.is_empty() {
                    Rc::clone(&empty_decors)
                } else {
                    Rc::new(decors_vec)
                };
                cache
                    .row_pool
                    .insert(hash, (shaped.clone(), Rc::clone(&decors)));
                prepared.push((shaped, decors));
            }

            (prepared, cell_w)
        },
        move |bounds: Bounds<Pixels>, (prepared, cell_w), window, cx| {
            let line_h_px = px(line_h);
            let max_x = f32::from(bounds.right());
            for (row_idx, (shaped_opt, decors)) in prepared.iter().enumerate() {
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
                    decor::paint_underlines(origin, max_x, cell_w, line_h, decors, window);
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
    let overlay_hash = hash_overlays(active_sel, &visible_matches, active_match);
    let snap_for_paint = Arc::clone(&snap);

    canvas(
        move |bounds: Bounds<Pixels>, window, _| {
            let font_size_bits = font_size_px.to_bits();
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
                let mut f = font(font_family.clone());
                if !ligatures {
                    f.features = FontFeatures::disable_ligatures();
                }
                cache.base_font = f;
                cache.cell_w = None;
                cache.last_snap_gen = 0;
                cache.last_prepared = Rc::new(Vec::new());
                cache.row_pool.clear();
                cache.prev_pool.clear();
            }

            if cache.cell_w.is_none() {
                let sample = SharedString::from("0123456789");
                let run = TextRun {
                    len: sample.len(),
                    font: cache.base_font.clone(),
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
            painted_layouts.borrow_mut().insert(
                pane_id,
                PanePaintedLayout {
                    origin_x,
                    origin_y,
                    cell_w: cache.cell_w,
                    line_h,
                    row_count,
                },
            );

            // O(1) fast path: monotonic snapshot generation (ABA-safe) + identical overlays.
            // Block cursor blink is painted as an overlay in `paint()`, so it hits this fast path.
            let snap_gen = snap.generation;
            if snap_gen != 0
                && cache.last_snap_gen == snap_gen
                && cache.last_overlay_hash == overlay_hash
                && cache.last_prepared.len() == row_count
            {
                return (Rc::clone(&cache.last_prepared), cell_w, cache.base_font.clone());
            }

            // Content-addressed two-generation pool: scrolled rows hit in O(1).
            let max_pool = (row_count * 2).max(128);
            if cache.row_pool.len() > max_pool {
                cache.prev_pool = std::mem::take(&mut cache.row_pool);
            }

            let empty_decors: UnderlineDecors = Rc::default();
            let mut prepared: Vec<PreparedRow> = Vec::with_capacity(row_count);
            let mut match_cursor = 0usize;

            for (row_idx, line) in snap.lines.iter().enumerate() {
                let sel_range = active_sel.and_then(|s| s.row_range(row_idx));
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

                if line.spans.is_empty() {
                    prepared.push((None, Rc::clone(&empty_decors)));
                    continue;
                }

                let hash = hash_row(line, None, sel_range, row_matches_slice, row_active_match);

                if let Some(hit) = cache.row_pool.get(&hash) {
                    prepared.push((hit.0.clone(), Rc::clone(&hit.1)));
                    continue;
                }
                if let Some(hit) = cache.prev_pool.get(&hash) {
                    let entry = (hit.0.clone(), Rc::clone(&hit.1));
                    cache.row_pool.insert(hash, (entry.0.clone(), Rc::clone(&entry.1)));
                    prepared.push(entry);
                    continue;
                }

                let (text, runs, decors_vec) = build_line_text_runs_and_decors(
                    line,
                    None,
                    sel_range,
                    row_matches_slice,
                    row_active_match,
                    &cache.base_font,
                    t,
                );
                let shaped = if text.is_empty() {
                    None
                } else {
                    Some(Rc::new(window.text_system().shape_line(
                        SharedString::from(text),
                        px(font_size_px),
                        &runs,
                        None,
                    )))
                };
                let decors = if decors_vec.is_empty() {
                    Rc::clone(&empty_decors)
                } else {
                    Rc::new(decors_vec)
                };
                cache
                    .row_pool
                    .insert(hash, (shaped.clone(), Rc::clone(&decors)));
                prepared.push((shaped, decors));
            }

            let prepared_rc = Rc::new(prepared);
            cache.last_prepared = Rc::clone(&prepared_rc);
            cache.last_snap_gen = snap_gen;
            cache.last_overlay_hash = overlay_hash;
            (prepared_rc, cell_w, cache.base_font.clone())
        },
        move |bounds: Bounds<Pixels>, (prepared, cell_w, base_font), window, cx| {
            let line_h_px = px(line_h);
            let max_x = f32::from(bounds.right());
            let row_count = prepared.len();
            for (row_idx, (shaped_opt, decors)) in prepared.iter().enumerate() {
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
                    decor::paint_underlines(origin, max_x, cell_w, line_h, decors, window);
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
                let cell_info = snap_for_paint
                    .lines
                    .get(spec.row)
                    .and_then(|line| cell_char_at(line, spec.col));
                let width_cells = cell_info.as_ref().map_or(1, |(_, w, _, _)| (*w).max(1));
                if spec.kind == CursorPaintKind::Block {
                    decor::paint_cursor(
                        origin,
                        cell_w,
                        width_cells,
                        line_h,
                        spec,
                        t.cursor_hsla(),
                        window,
                    );
                    if let Some((grapheme, _, bold, italic)) = cell_info
                        && grapheme != " "
                    {
                        let mut glyph_font = base_font;
                        if bold {
                            glyph_font.weight = FontWeight::BOLD;
                        }
                        if italic {
                            glyph_font.style = FontStyle::Italic;
                        }
                        let run = TextRun {
                            len: grapheme.len(),
                            font: glyph_font,
                            color: t.bg_hsla(),
                            background_color: None,
                            underline: None,
                            strikethrough: None,
                        };
                        let shaped = window.text_system().shape_line(
                            SharedString::from(grapheme),
                            px(font_size_px),
                            &[run],
                            None,
                        );
                        let glyph_origin =
                            point(origin.x + px(spec.col as f32 * cell_w), origin.y);
                        let _ = shaped.paint(
                            glyph_origin,
                            line_h_px,
                            TextAlign::Left,
                            None,
                            window,
                            cx,
                        );
                    }
                } else {
                    let cursor_cells = if spec.kind == CursorPaintKind::Beam {
                        1
                    } else {
                        width_cells
                    };
                    decor::paint_cursor(
                        origin,
                        cell_w,
                        cursor_cells,
                        line_h,
                        spec,
                        t.cursor_hsla(),
                        window,
                    );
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pty::TermSpan;
    use crate::theme::TermColor;

    fn make_line(parts: &[(&str, bool, bool)]) -> TermLine {
        TermLine {
            spans: parts
                .iter()
                .map(|&(text, bold, italic)| TermSpan {
                    text: text.to_owned(),
                    fg: TermColor::DefaultFg,
                    bold,
                    italic,
                    ..Default::default()
                })
                .collect(),
        }
    }

    #[test]
    fn cell_char_at_handles_ascii_wide_cjk_trailing_and_combining_marks() {
        // ASCII across spans
        let ascii = make_line(&[("ab", false, false), ("c", true, true)]);
        assert_eq!(cell_char_at(&ascii, 0), Some(("a".to_owned(), 1, false, false)));
        assert_eq!(cell_char_at(&ascii, 2), Some(("c".to_owned(), 1, true, true)));
        assert_eq!(cell_char_at(&ascii, 3), None);

        // Wide CJK ('中' occupies cols 0..2, trailing cell at col 1 yields None, 'x' is at col 2)
        let cjk = make_line(&[("中x", false, false)]);
        assert_eq!(cell_char_at(&cjk, 0), Some(("中".to_owned(), 2, false, false)));
        assert_eq!(cell_char_at(&cjk, 1), None);
        assert_eq!(cell_char_at(&cjk, 2), Some(("x".to_owned(), 1, false, false)));

        // Combining mark stays attached to base cell and does not shift following cell
        let combining = make_line(&[("e\u{0301}y", true, false)]);
        assert_eq!(
            cell_char_at(&combining, 0),
            Some(("e\u{0301}".to_owned(), 1, true, false))
        );
        assert_eq!(
            cell_char_at(&combining, 1),
            Some(("y".to_owned(), 1, true, false))
        );
    }

    #[test]
    fn hash_row_is_sensitive_to_selection_matches_and_active_match() {
        let line = make_line(&[("cargo test", false, false)]);
        let base = hash_row(&line, None, None, &[], None);

        let with_sel = hash_row(&line, None, Some((0, 5)), &[], None);
        let with_other_sel = hash_row(&line, None, Some((0, 6)), &[], None);
        assert_ne!(base, with_sel);
        assert_ne!(with_sel, with_other_sel);

        let m = SearchMatch {
            abs_row: 10,
            start_col: 6,
            end_col: 10,
        };
        let with_match = hash_row(&line, None, None, &[m], None);
        assert_ne!(base, with_match);
        assert_ne!(with_sel, with_match);

        let with_active = hash_row(&line, None, None, &[m], Some((6, 10)));
        assert_ne!(with_match, with_active);

        let with_cursor = hash_row(&line, Some(2), None, &[], None);
        assert_ne!(base, with_cursor);
    }
}
