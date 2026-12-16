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
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use crate::app::PanePaintedLayout;
use crate::pane::PaneId;
use crate::pty::{SearchMatch, TermLine, TermSnapshot};
use crate::selection::TextSelection;
use crate::theme::Theme;

use super::decor::{self, CursorPaintKind, CursorPaintSpec, DecorKind, LineDecor};
use super::lines::build_line_text_and_highlights_with_decors;

type LineDecors = Rc<Vec<LineDecor>>;
type PreparedRow = (Option<Rc<ShapedLine>>, LineDecors);
type CursorGlyphKey = (String, bool, bool);

/// Draw straight box rules across the entire cell, independent of font bearings
/// and line spacing. Only the canvas shaping copy changes, never the PTY text.
fn prepare_rules(text: &mut String, runs: &mut [TextRun], decors: &mut Vec<LineDecor>) {
    if text.is_ascii() || !text.contains(['─', '│']) {
        return;
    }
    let mut output = String::with_capacity(text.len());
    let mut offset = 0;
    let mut col = 0;
    for run in runs {
        let start = output.len();
        for cluster in text[offset..offset + run.len].graphemes(true) {
            let kind = match cluster {
                "─" => DecorKind::Horizontal,
                "│" => DecorKind::Vertical,
                _ => {
                    output.push_str(cluster);
                    col += cluster.width();
                    continue;
                }
            };
            output.push(' ');
            if kind == DecorKind::Horizontal
                && let Some(last) = decors.last_mut()
                && last.kind == kind
                && last.color == run.color
                && last.end_col == col
            {
                last.end_col += 1;
            } else {
                decors.push(LineDecor {
                    start_col: col,
                    end_col: col + 1,
                    kind,
                    color: run.color,
                });
            }
            col += 1;
        }
        offset += run.len;
        run.len = output.len() - start;
    }
    *text = output;
}

#[derive(Clone, PartialEq, Eq)]
struct FilterFrameKey {
    lines_ptr: usize,
    lines_len: usize,
    visible: std::ops::Range<usize>,
    query_lower: String,
    regex_str: Option<String>,
}

impl FilterFrameKey {
    fn new(
        lines: &Rc<Vec<TermLine>>,
        visible: std::ops::Range<usize>,
        query_lower: String,
        regex_str: Option<String>,
    ) -> Self {
        Self {
            lines_ptr: Rc::as_ptr(lines) as usize,
            lines_len: lines.len(),
            visible,
            query_lower,
            regex_str,
        }
    }
}

/// Cached shaped rows for a single terminal pane.
pub struct PaneLineCache {
    font_size_bits: u32,
    theme_id: &'static str,
    font_family: SharedString,
    ligatures: bool,
    base_font: Font,
    last_snap_gen: u64,
    last_overlay_hash: u64,
    /// Prepared rows for the last rendered frame (shared via `Rc` for O(1) fast-path hits).
    last_prepared: Rc<Vec<PreparedRow>>,
    /// Content-addressed pool of recently shaped rows so scrolling hits in O(1) instead of 0%.
    row_pool: HashMap<u64, PreparedRow>,
    /// Previous frame's row pool for two-generation bounded eviction.
    prev_pool: HashMap<u64, PreparedRow>,
    /// Frame-level fast-path key for Live Filter mode.
    last_filter_key: Option<FilterFrameKey>,
    /// Weak handle to the `Rc<Vec<TermLine>>` backing `last_filter_key` (ABA-safe).
    last_filter_lines: std::rc::Weak<Vec<TermLine>>,
    /// Prepared rows for the last rendered Live Filter frame.
    last_filter_prepared: Rc<Vec<PreparedRow>>,
    /// Key for the cached block cursor glyph: `(grapheme, bold, italic)`.
    cursor_glyph_key: Option<CursorGlyphKey>,
    /// Cached shaped block cursor glyph (foreground inverted to `t.bg_hsla()`).
    cursor_glyph: Option<ShapedLine>,
    // Snapshot and position identify both the cell width and the shaped glyph.
    cursor_cell: Option<(u64, CursorPaintSpec, usize, bool)>,
}

impl Default for PaneLineCache {
    fn default() -> Self {
        Self {
            font_size_bits: 0,
            theme_id: "",
            font_family: SharedString::default(),
            ligatures: false,
            base_font: font("monospace"),
            last_snap_gen: 0,
            last_overlay_hash: 0,
            last_prepared: Rc::new(Vec::new()),
            row_pool: HashMap::new(),
            prev_pool: HashMap::new(),
            last_filter_key: None,
            last_filter_lines: std::rc::Weak::new(),
            last_filter_prepared: Rc::new(Vec::new()),
            cursor_glyph_key: None,
            cursor_glyph: None,
            cursor_cell: None,
        }
    }
}

impl PaneLineCache {
    fn sync_style(
        &mut self,
        font_size_bits: u32,
        theme_id: &'static str,
        font_family: &SharedString,
        ligatures: bool,
    ) {
        if self.font_size_bits != font_size_bits
            || self.theme_id != theme_id
            || self.font_family != *font_family
            || self.ligatures != ligatures
        {
            self.font_size_bits = font_size_bits;
            self.theme_id = theme_id;
            self.font_family = font_family.clone();
            self.ligatures = ligatures;
            let mut f = font(font_family.clone());
            if !ligatures {
                f.features = FontFeatures::disable_ligatures();
            }
            self.base_font = f;
            self.last_snap_gen = 0;
            self.last_overlay_hash = 0;
            self.last_prepared = Rc::new(Vec::new());
            self.row_pool.clear();
            self.prev_pool.clear();
            self.last_filter_key = None;
            self.last_filter_lines = std::rc::Weak::new();
            self.last_filter_prepared = Rc::new(Vec::new());
            self.cursor_glyph_key = None;
            self.cursor_glyph = None;
            self.cursor_cell = None;
        }
    }

    fn get_filter_prepared(
        &self,
        key: &FilterFrameKey,
        lines: &Rc<Vec<TermLine>>,
    ) -> Option<Rc<Vec<PreparedRow>>> {
        if self.last_filter_key.as_ref() == Some(key)
            && self
                .last_filter_lines
                .upgrade()
                .is_some_and(|prev| Rc::ptr_eq(&prev, lines))
        {
            Some(Rc::clone(&self.last_filter_prepared))
        } else {
            None
        }
    }

    fn store_filter_prepared(
        &mut self,
        key: FilterFrameKey,
        lines: &Rc<Vec<TermLine>>,
        prepared: Rc<Vec<PreparedRow>>,
    ) {
        self.last_filter_prepared = Rc::clone(&prepared);
        self.last_filter_lines = Rc::downgrade(lines);
        self.last_filter_key = Some(key);
    }

    fn cached_cursor_cell(
        &self,
        generation: u64,
        spec: CursorPaintSpec,
    ) -> Option<(usize, Option<ShapedLine>)> {
        let (previous, position, width, has_glyph) = self.cursor_cell?;
        if generation == 0 || previous != generation || position != spec {
            return None;
        }
        Some((
            width,
            if has_glyph {
                self.cursor_glyph.clone()
            } else {
                None
            },
        ))
    }

    fn get_cursor_glyph(&self, grapheme: &str, bold: bool, italic: bool) -> Option<ShapedLine> {
        let (k_grapheme, k_bold, k_italic) = self.cursor_glyph_key.as_ref()?;
        if k_grapheme == grapheme && *k_bold == bold && *k_italic == italic {
            self.cursor_glyph.clone()
        } else {
            None
        }
    }

    fn store_cursor_glyph(
        &mut self,
        grapheme: String,
        bold: bool,
        italic: bool,
        shaped: ShapedLine,
    ) {
        self.cursor_glyph_key = Some((grapheme, bold, italic));
        self.cursor_glyph = Some(shaped);
    }
}

fn cursor_cell_width_and_glyph_key(
    lines: &[TermLine],
    spec: CursorPaintSpec,
) -> Option<(usize, Option<CursorGlyphKey>)> {
    let line = lines.get(spec.row)?;
    let cell_info = cell_char_at(line, spec.col);
    let width_cells = cell_info.as_ref().map_or(1, |(_, w, _, _)| (*w).max(1));
    let glyph_key = if spec.kind == CursorPaintKind::Block {
        cell_info.and_then(|(grapheme, _, bold, italic)| {
            (grapheme != " ").then_some((grapheme, bold, italic))
        })
    } else {
        None
    };
    Some((width_cells, glyph_key))
}

/// Shared per-pane line shaping caches owned by `EddaApp`.
pub type TerminalRenderCaches = Rc<RefCell<HashMap<PaneId, PaneLineCache>>>;

fn hash_overlays(
    active_sel: Option<TextSelection>,
    visible_matches: &[SearchMatch],
    active_match: Option<SearchMatch>,
) -> u64 {
    let mut h = DefaultHasher::new();
    active_sel
        .map(|s| (s.anchor, s.head, s.rectangular))
        .hash(&mut h);
    active_match
        .map(|m| (m.abs_row, m.start_col, m.end_col))
        .hash(&mut h);
    visible_matches.len().hash(&mut h);
    for m in visible_matches {
        (m.abs_row, m.start_col, m.end_col).hash(&mut h);
    }
    h.finish()
}

fn cell_char_at(line: &TermLine, target_col: usize) -> Option<(String, usize, bool, bool)> {
    let mut col = 0;
    for span in &line.spans {
        for cluster in span.text.graphemes(true) {
            let width = cluster.width();
            if col == target_col && width > 0 {
                return Some((cluster.to_owned(), width, span.bold, span.italic));
            }
            col += width;
            if col > target_col {
                return None;
            }
        }
    }
    None
}

// Glyph indices are byte offsets, including when a fallback font shapes a
// wide character. Keep every cluster anchored to the terminal grid.
fn cluster_columns(text: &str) -> Vec<usize> {
    let mut columns = Vec::with_capacity(text.len() + 1);
    let mut col = 0;
    for cluster in text.graphemes(true) {
        columns.resize(columns.len() + cluster.len(), col);
        col += cluster.width();
    }
    columns.push(col);
    columns
}

fn align_to_grid(mut shaped: ShapedLine, cell_w: f32) -> ShapedLine {
    let text = &shaped.text;
    if text.is_ascii() && (f32::from(shaped.width) - text.len() as f32 * cell_w).abs() < 0.1 {
        return shaped;
    }
    let columns = (!text.is_ascii()).then(|| cluster_columns(text));
    let col_for = |byte: usize| {
        columns
            .as_ref()
            .map_or(byte, |map| map[byte.min(text.len())])
    };
    // GPUI shares the original layout across windows. Only copy on a row cache miss.
    let mut runs = shaped.runs.clone();
    let mut cluster_shift: Option<(usize, Pixels)> = None;
    for glyph in runs.iter_mut().flat_map(|run| &mut run.glyphs) {
        let col = col_for(glyph.index);
        let delta = match cluster_shift {
            Some((prev_col, prev_delta)) if prev_col == col => prev_delta,
            _ => {
                let target_x = px(col as f32 * cell_w);
                let delta = target_x - glyph.position.x;
                cluster_shift = Some((col, delta));
                delta
            }
        };
        glyph.position.x += delta;
    }
    *shaped = Arc::new(gpui::LineLayout {
        width: px(col_for(text.len()) as f32 * cell_w),
        font_size: shaped.font_size,
        ascent: shaped.ascent,
        descent: shaped.descent,
        len: shaped.len,
        runs,
    });
    shaped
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

/// Builds `(text, Vec<TextRun>, Vec<LineDecor>)` for GPUI's `TextSystem::shape_line` and overlay painting.
pub(super) fn build_line_text_runs_and_decors(
    line: &TermLine,
    cursor_col: Option<usize>,
    sel_range: Option<(usize, usize)>,
    row_matches: &[SearchMatch],
    row_active_match: Option<(usize, usize)>,
    base_font: &Font,
    t: Theme,
) -> (String, Vec<TextRun>, Vec<LineDecor>) {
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

pub(super) struct CanvasFont {
    pub(super) font_family: SharedString,
    pub(super) font_size_px: f32,
    pub(super) cell_w: f32,
    pub(super) ligatures: bool,
    pub(super) line_h: f32,
}

pub(super) struct FilterContent {
    pub(super) lines: Rc<Vec<TermLine>>,
    pub(super) visible: std::ops::Range<usize>,
    pub(super) query_lower: String,
    pub(super) compiled_regex: Option<regex::Regex>,
}

/// High-performance GPU canvas renderer for Live Filter mode, reusing `PaneLineCache`'s
/// content-addressed `row_pool` so Live Filter avoids per-row `Div`/`StyledText` Taffy trees.
pub(super) fn render_live_filter_canvas(
    pane_id: PaneId,
    FilterContent {
        lines,
        visible,
        query_lower,
        compiled_regex,
    }: FilterContent,
    CanvasFont {
        font_family,
        font_size_px,
        cell_w,
        ligatures,
        line_h,
    }: CanvasFont,
    t: Theme,
    render_caches: TerminalRenderCaches,
) -> AnyElement {
    use super::lines::find_line_query_matches;

    canvas(
        move |_bounds: Bounds<Pixels>, window, _| {
            let font_size_bits = font_size_px.to_bits();
            let mut caches = render_caches.borrow_mut();
            let cache = caches.entry(pane_id).or_default();
            cache.sync_style(font_size_bits, t.id, &font_family, ligatures);

            let filter_key = FilterFrameKey::new(
                &lines,
                visible.clone(),
                query_lower,
                compiled_regex.as_ref().map(|re| re.as_str().to_owned()),
            );
            if let Some(hit) = cache.get_filter_prepared(&filter_key, &lines) {
                return (hit, cell_w);
            }

            let visible_lines = &lines[visible];
            let max_pool = (visible_lines.len() * 2).max(128);
            if cache.row_pool.len() > max_pool {
                cache.prev_pool = std::mem::take(&mut cache.row_pool);
            }
            let empty_decors: LineDecors = Rc::default();
            let mut prepared: Vec<PreparedRow> = Vec::with_capacity(visible_lines.len());
            let mut row_matches: Vec<SearchMatch> = Vec::new();

            for line in visible_lines {
                if line.spans.is_empty() {
                    prepared.push((None, Rc::clone(&empty_decors)));
                    continue;
                }
                find_line_query_matches(
                    line,
                    &filter_key.query_lower,
                    compiled_regex.as_ref(),
                    &mut row_matches,
                );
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
                let (mut text, mut runs, mut decors_vec) = build_line_text_runs_and_decors(
                    line,
                    None,
                    None,
                    &row_matches,
                    None,
                    &cache.base_font,
                    t,
                );
                prepare_rules(&mut text, &mut runs, &mut decors_vec);
                let shaped = if text.is_empty() {
                    None
                } else {
                    let shaped = window.text_system().shape_line(
                        SharedString::from(text),
                        px(font_size_px),
                        &runs,
                        None,
                    );
                    Some(Rc::new(align_to_grid(shaped, cell_w)))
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
            cache.store_filter_prepared(filter_key, &lines, Rc::clone(&prepared_rc));
            (prepared_rc, cell_w)
        },
        move |bounds: Bounds<Pixels>, (prepared, cell_w), window, cx| {
            let line_h_px = px(line_h);
            let max_x = f32::from(bounds.right());
            for (row_idx, (shaped_opt, decors)) in prepared.iter().enumerate() {
                let origin = point(
                    bounds.origin.x,
                    bounds.origin.y + px(row_idx as f32 * line_h),
                );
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
                    decor::paint_line_decors(origin, max_x, cell_w, line_h, decors, window);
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

pub(super) struct TerminalOverlay<'a> {
    pub(super) cursor: Option<CursorPaintSpec>,
    pub(super) hover_link: Option<(usize, usize, usize)>,
    pub(super) active_sel: Option<TextSelection>,
    pub(super) search_matches: &'a [SearchMatch],
    pub(super) active_match: Option<SearchMatch>,
}

pub(super) fn render_terminal_canvas(
    pane_id: PaneId,
    snap: Arc<TermSnapshot>,
    TerminalOverlay {
        cursor,
        hover_link,
        active_sel,
        search_matches,
        active_match,
    }: TerminalOverlay<'_>,
    CanvasFont {
        font_family,
        font_size_px,
        cell_w,
        ligatures,
        line_h,
    }: CanvasFont,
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

    canvas(
        move |bounds: Bounds<Pixels>, window, _| {
            let font_size_bits = font_size_px.to_bits();
            let mut caches = render_caches.borrow_mut();
            let cache = caches.entry(pane_id).or_default();
            cache.sync_style(font_size_bits, t.id, &font_family, ligatures);

            let origin_x = f32::from(bounds.origin.x);
            let origin_y = f32::from(bounds.origin.y);
            let row_count = snap.lines.len();
            painted_layouts.borrow_mut().insert(
                pane_id,
                PanePaintedLayout {
                    origin_x,
                    origin_y,
                    cell_w: Some(cell_w),
                    line_h,
                    row_count,
                },
            );

            let cursor_paint_info: Option<(usize, Option<ShapedLine>)> = cursor.and_then(|spec| {
                if let Some(hit) = cache.cached_cursor_cell(snap.generation, spec) {
                    return Some(hit);
                }
                let (width_cells, glyph_key) = cursor_cell_width_and_glyph_key(&snap.lines, spec)?;
                let shaped_glyph = glyph_key.map(|(grapheme, bold, italic)| {
                    if let Some(cached) = cache.get_cursor_glyph(&grapheme, bold, italic) {
                        cached
                    } else {
                        let mut glyph_font = cache.base_font.clone();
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
                            SharedString::from(grapheme.clone()),
                            px(font_size_px),
                            &[run],
                            None,
                        );
                        cache.store_cursor_glyph(grapheme, bold, italic, shaped.clone());
                        shaped
                    }
                });
                cache.cursor_cell =
                    Some((snap.generation, spec, width_cells, shaped_glyph.is_some()));
                Some((width_cells, shaped_glyph))
            });

            // O(1) fast path: monotonic snapshot generation (ABA-safe) + identical overlays.
            // Block cursor blink is painted as an overlay in `paint()`, so it hits this fast path.
            let snap_gen = snap.generation;
            if snap_gen != 0
                && cache.last_snap_gen == snap_gen
                && cache.last_overlay_hash == overlay_hash
                && cache.last_prepared.len() == row_count
            {
                return (Rc::clone(&cache.last_prepared), cell_w, cursor_paint_info);
            }

            // Content-addressed two-generation pool: scrolled rows hit in O(1).
            let max_pool = (row_count * 2).max(128);
            if cache.row_pool.len() > max_pool {
                cache.prev_pool = std::mem::take(&mut cache.row_pool);
            }

            let empty_decors: LineDecors = Rc::default();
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
                    cache
                        .row_pool
                        .insert(hash, (entry.0.clone(), Rc::clone(&entry.1)));
                    prepared.push(entry);
                    continue;
                }

                let (mut text, mut runs, mut decors_vec) = build_line_text_runs_and_decors(
                    line,
                    None,
                    sel_range,
                    row_matches_slice,
                    row_active_match,
                    &cache.base_font,
                    t,
                );
                prepare_rules(&mut text, &mut runs, &mut decors_vec);
                let shaped = if text.is_empty() {
                    None
                } else {
                    let shaped = window.text_system().shape_line(
                        SharedString::from(text),
                        px(font_size_px),
                        &runs,
                        None,
                    );
                    Some(Rc::new(align_to_grid(shaped, cell_w)))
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
            (prepared_rc, cell_w, cursor_paint_info)
        },
        move |bounds: Bounds<Pixels>, (prepared, cell_w, cursor_paint_info), window, cx| {
            let line_h_px = px(line_h);
            let max_x = f32::from(bounds.right());
            let row_count = prepared.len();
            for (row_idx, (shaped_opt, decors)) in prepared.iter().enumerate() {
                let origin = point(
                    bounds.origin.x,
                    bounds.origin.y + px(row_idx as f32 * line_h),
                );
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
                    decor::paint_line_decors(origin, max_x, cell_w, line_h, decors, window);
                }
            }
            if let Some((hover_row, start_col, end_col)) = hover_link
                && hover_row < row_count
            {
                let origin = point(
                    bounds.origin.x,
                    bounds.origin.y + px(hover_row as f32 * line_h),
                );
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
                && let Some((width_cells, cursor_glyph)) = cursor_paint_info
            {
                let origin = point(
                    bounds.origin.x,
                    bounds.origin.y + px(spec.row as f32 * line_h),
                );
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
                    if let Some(shaped) = cursor_glyph {
                        let glyph_origin = point(origin.x + px(spec.col as f32 * cell_w), origin.y);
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
        assert_eq!(
            cell_char_at(&ascii, 0),
            Some(("a".to_owned(), 1, false, false))
        );
        assert_eq!(
            cell_char_at(&ascii, 2),
            Some(("c".to_owned(), 1, true, true))
        );
        assert_eq!(cell_char_at(&ascii, 3), None);

        // Wide CJK ('中' occupies cols 0..2, trailing cell at col 1 yields None, 'x' is at col 2)
        let cjk = make_line(&[("中x", false, false)]);
        assert_eq!(
            cell_char_at(&cjk, 0),
            Some(("中".to_owned(), 2, false, false))
        );
        assert_eq!(cell_char_at(&cjk, 1), None);
        assert_eq!(
            cell_char_at(&cjk, 2),
            Some(("x".to_owned(), 1, false, false))
        );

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
    fn box_rules_merge_across_cells_and_keep_unicode_column_positions() {
        let line = make_line(&[("中───", false, false), ("│X", true, false)]);
        let (mut text, mut runs, mut decors) = build_line_text_runs_and_decors(
            &line,
            None,
            None,
            &[],
            None,
            &font("monospace"),
            crate::theme::THEMES[0],
        );
        prepare_rules(&mut text, &mut runs, &mut decors);
        assert_eq!(text, "中    X");
        assert_eq!(runs.iter().map(|r| r.len).sum::<usize>(), text.len());
        assert_eq!(decors.len(), 2);
        assert_eq!((decors[0].start_col, decors[0].end_col), (2, 5));
        assert_eq!(decors[1].start_col, 5);
        assert_eq!(line.plain_text(), "中───│X");
    }

    #[test]
    fn clusters_keep_the_following_glyph_on_its_cell() {
        for (prefix, width) in [("A", 1), ("漢", 2), ("🔥", 2), ("👨‍💻", 2), ("e\u{301}", 1)]
        {
            let text = format!("{prefix}X");
            let columns = cluster_columns(&text);
            assert!(columns[..prefix.len()].iter().all(|&col| col == 0));
            assert_eq!(columns[prefix.len()..], [width, width + 1]);
            let line = make_line(&[(&text, false, false)]);
            assert_eq!(cell_char_at(&line, width).unwrap().0, "X");
        }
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

    #[test]
    fn filter_frame_key_hits_on_identical_inputs_and_misses_on_changes_or_style_reset() {
        let mut cache = PaneLineCache::default();
        let font_fam = SharedString::from("monospace");
        cache.sync_style(14.0f32.to_bits(), "dark", &font_fam, true);

        let lines = Rc::new(vec![make_line(&[("error line", false, false)])]);
        let prepared = Rc::new(vec![(None, Rc::default())]);
        let key = FilterFrameKey::new(&lines, 0..1, "error".to_owned(), None);
        cache.store_filter_prepared(key.clone(), &lines, Rc::clone(&prepared));

        // Exact match returns the cached Rc in O(1).
        let hit = cache.get_filter_prepared(&key, &lines).expect("cache hit");
        assert!(Rc::ptr_eq(&hit, &prepared));

        // Changing visible range, query_lower, regex_str, or lines_len misses.
        let diff_visible = FilterFrameKey::new(&lines, 0..0, "error".to_owned(), None);
        assert!(cache.get_filter_prepared(&diff_visible, &lines).is_none());

        let diff_query = FilterFrameKey::new(&lines, 0..1, "warn".to_owned(), None);
        assert!(cache.get_filter_prepared(&diff_query, &lines).is_none());

        let diff_regex = FilterFrameKey::new(&lines, 0..1, String::new(), Some("err.*".to_owned()));
        assert!(cache.get_filter_prepared(&diff_regex, &lines).is_none());

        let mut diff_len_key = key.clone();
        diff_len_key.lines_len = 2;
        assert!(cache.get_filter_prepared(&diff_len_key, &lines).is_none());

        // Different Rc allocation with identical contents misses (Weak ptr_eq check).
        let other_lines = Rc::new(vec![make_line(&[("error line", false, false)])]);
        let other_key = FilterFrameKey::new(&other_lines, 0..1, "error".to_owned(), None);
        assert!(
            cache
                .get_filter_prepared(&other_key, &other_lines)
                .is_none()
        );

        // Font/theme/ligatures change clears filter cache.
        cache.sync_style(15.0f32.to_bits(), "dark", &font_fam, true);
        assert!(cache.get_filter_prepared(&key, &lines).is_none());
    }

    #[test]
    fn cursor_cell_hit_requires_same_snapshot_position_and_style() {
        let spec = CursorPaintSpec {
            row: 1,
            col: 2,
            kind: CursorPaintKind::Block,
        };
        let mut cache = PaneLineCache {
            cursor_cell: Some((42, spec, 2, false)),
            ..Default::default()
        };
        assert_eq!(cache.cached_cursor_cell(42, spec).unwrap().0, 2);
        assert!(cache.cached_cursor_cell(43, spec).is_none());
        assert!(
            cache
                .cached_cursor_cell(42, CursorPaintSpec { col: 3, ..spec })
                .is_none()
        );
        cache.sync_style(
            16.0_f32.to_bits(),
            "test",
            &SharedString::from("mono"),
            false,
        );
        assert!(cache.cached_cursor_cell(42, spec).is_none());
    }

    #[test]
    fn cursor_glyph_cache_and_cell_width_handle_all_cursor_shapes_and_style_resets() {
        let mut cache = PaneLineCache::default();
        let font_fam = SharedString::from("monospace");
        cache.sync_style(14.0f32.to_bits(), "dark", &font_fam, true);

        let shaped = ShapedLine::default();
        cache.store_cursor_glyph("A".to_owned(), false, false, shaped);
        assert!(cache.get_cursor_glyph("A", false, false).is_some());
        assert!(cache.get_cursor_glyph("B", false, false).is_none());
        assert!(cache.get_cursor_glyph("A", true, false).is_none());
        assert!(cache.get_cursor_glyph("A", false, true).is_none());

        // Style/theme/ligature change invalidates cached cursor glyph.
        cache.sync_style(14.0f32.to_bits(), "light", &font_fam, true);
        assert!(cache.get_cursor_glyph("A", false, false).is_none());

        // cursor_cell_width_and_glyph_key resolves width_cells for every cursor kind,
        // and only requests glyph caching for non-space Block cursors.
        let lines = vec![make_line(&[("中 ", true, false)])];
        assert_eq!(
            cursor_cell_width_and_glyph_key(
                &lines,
                CursorPaintSpec {
                    row: 0,
                    col: 0,
                    kind: CursorPaintKind::Block,
                },
            ),
            Some((2, Some(("中".to_owned(), true, false))))
        );
        assert_eq!(
            cursor_cell_width_and_glyph_key(
                &lines,
                CursorPaintSpec {
                    row: 0,
                    col: 2,
                    kind: CursorPaintKind::Block,
                },
            ),
            Some((1, None))
        );
        assert_eq!(
            cursor_cell_width_and_glyph_key(
                &lines,
                CursorPaintSpec {
                    row: 0,
                    col: 0,
                    kind: CursorPaintKind::HollowBlock,
                },
            ),
            Some((2, None))
        );
        assert_eq!(
            cursor_cell_width_and_glyph_key(
                &lines,
                CursorPaintSpec {
                    row: 0,
                    col: 0,
                    kind: CursorPaintKind::Underline,
                },
            ),
            Some((2, None))
        );
        assert_eq!(
            cursor_cell_width_and_glyph_key(
                &lines,
                CursorPaintSpec {
                    row: 0,
                    col: 0,
                    kind: CursorPaintKind::Beam,
                },
            ),
            Some((2, None))
        );
        assert_eq!(
            cursor_cell_width_and_glyph_key(
                &lines,
                CursorPaintSpec {
                    row: 1,
                    col: 0,
                    kind: CursorPaintKind::Block,
                },
            ),
            None
        );
    }

    #[test]
    fn align_to_grid_snaps_cluster_base_and_preserves_secondary_x_offset() {
        let text = "e\u{0301}x";
        let mut shaped = ShapedLine::default();
        shaped.text = SharedString::from(text);
        *shaped = Arc::new(gpui::LineLayout {
            font_size: px(14.0),
            width: px(20.0),
            ascent: px(12.0),
            descent: px(3.0),
            len: text.len(),
            runs: vec![gpui::ShapedRun {
                font_id: gpui::FontId(0),
                glyphs: vec![
                    gpui::ShapedGlyph {
                        id: gpui::GlyphId(1),
                        position: point(px(1.5), px(0.0)),
                        index: 0,
                        is_emoji: false,
                    },
                    gpui::ShapedGlyph {
                        id: gpui::GlyphId(2),
                        position: point(px(4.75), px(-1.0)),
                        index: 1,
                        is_emoji: false,
                    },
                    gpui::ShapedGlyph {
                        id: gpui::GlyphId(3),
                        position: point(px(10.5), px(0.0)),
                        index: 3,
                        is_emoji: false,
                    },
                ],
            }],
        });

        let aligned = align_to_grid(shaped, 8.0);
        let glyphs = &aligned.runs[0].glyphs;
        assert_eq!(f32::from(glyphs[0].position.x), 0.0);
        assert!((f32::from(glyphs[1].position.x) - 3.25).abs() < 1e-4);
        assert_eq!(f32::from(glyphs[2].position.x), 8.0);
        assert_eq!(f32::from(aligned.width), 16.0);
    }
}
