use super::*;

pub(in crate::ui::terminal_view) struct CanvasFont {
    pub(in crate::ui::terminal_view) font_family: SharedString,
    pub(in crate::ui::terminal_view) font_size_px: f32,
    pub(in crate::ui::terminal_view) cell_w: f32,
    pub(in crate::ui::terminal_view) ligatures: bool,
    pub(in crate::ui::terminal_view) line_h: f32,
}

pub(in crate::ui::terminal_view) struct FilterContent {
    pub(in crate::ui::terminal_view) lines: Rc<Vec<TermLine>>,
    pub(in crate::ui::terminal_view) visible: std::ops::Range<usize>,
    pub(in crate::ui::terminal_view) query_lower: String,
    pub(in crate::ui::terminal_view) compiled_regex: Option<regex::Regex>,
}

fn paint_rows(
    bounds: Bounds<Pixels>,
    prepared: &[PreparedRow],
    cell_w: f32,
    line_h: f32,
    window: &mut gpui::Window,
    cx: &mut gpui::App,
) -> usize {
    let line_h_px = px(line_h);
    let max_x = f32::from(bounds.right());
    let mut errors = 0;
    for (row_idx, (shaped_opt, decors)) in prepared.iter().enumerate() {
        let origin = point(
            bounds.origin.x,
            bounds.origin.y + px(row_idx as f32 * line_h),
        );
        if let Some(shaped) = shaped_opt {
            let background =
                shaped.paint_background(origin, line_h_px, TextAlign::Left, None, window, cx);
            let text = shaped.paint(origin, line_h_px, TextAlign::Left, None, window, cx);
            errors += usize::from(background.is_err() || text.is_err());
        }
        if !decors.is_empty() {
            decor::paint_line_decors(origin, max_x, cell_w, line_h, decors, window);
        }
    }
    errors
}

/// High-performance GPU canvas renderer for Live Filter mode, reusing `PaneLineCache`'s
/// content-addressed `row_pool` so Live Filter avoids per-row `Div`/`StyledText` Taffy trees.
pub(in crate::ui::terminal_view) fn render_live_filter_canvas(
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
    use crate::ui::terminal_view::lines::find_line_query_matches;

    canvas(
        move |_bounds: Bounds<Pixels>, window, _| {
            let font_size_bits = font_size_px.to_bits();
            let mut caches = render_caches.borrow_mut();
            let cache = caches.entry(pane_id).or_default();
            cache.sync_style(font_size_bits, &t, &font_family, ligatures);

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
            let errors = paint_rows(bounds, &prepared, cell_w, line_h, window, cx);
            if errors > 0 {
                crate::pty::trace_frame(|| {
                    format!("filter pane={} failed_rows={errors}", pane_id.0)
                });
            }
        },
    )
    .flex_1()
    .w_full()
    .min_h(px(0.0))
    .overflow_hidden()
    .into_any_element()
}

pub(in crate::ui::terminal_view) struct TerminalOverlay<'a> {
    pub(in crate::ui::terminal_view) cursor: Option<CursorPaintSpec>,
    pub(in crate::ui::terminal_view) hover_link: Option<(usize, usize, usize)>,
    pub(in crate::ui::terminal_view) active_sel: Option<TextSelection>,
    pub(in crate::ui::terminal_view) search_matches: &'a [SearchMatch],
    pub(in crate::ui::terminal_view) active_match: Option<SearchMatch>,
}

pub(in crate::ui::terminal_view) fn render_terminal_canvas(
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
    let generation = snap.generation;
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
            cache.sync_style(font_size_bits, &t, &font_family, ligatures);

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

            let plain =
                active_sel.is_none() && visible_matches.is_empty() && active_match.is_none();
            let shift = cache.align_rows(viewport_top_abs, row_count, plain);
            for (row_idx, line) in snap.lines.iter().enumerate() {
                if plain && let Some(hit) = cache.reuse_row(row_idx, line, shift) {
                    prepared.push(hit);
                    continue;
                }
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
            let row_count = prepared.len();
            let errors = paint_rows(bounds, &prepared, cell_w, line_h, window, cx);
            crate::pty::trace_frame(|| {
                format!(
                    "paint pane={} gen={generation} rows={row_count} failed_rows={errors}",
                    pane_id.0
                )
            });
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
