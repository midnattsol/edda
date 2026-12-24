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

mod paint;
pub(super) use paint::{
    CanvasFont, FilterContent, TerminalOverlay, render_live_filter_canvas, render_terminal_canvas,
};
#[cfg(test)]
mod tests;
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
