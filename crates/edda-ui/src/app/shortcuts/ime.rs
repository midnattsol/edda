use super::*;

pub(crate) fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

pub(crate) fn utf16_range_to_byte_range(s: &str, range: Range<usize>) -> Range<usize> {
    let mut utf16_offset = 0usize;
    let mut start_byte = None;
    let mut end_byte = None;
    for (byte_idx, ch) in s.char_indices() {
        if start_byte.is_none() && utf16_offset >= range.start {
            start_byte = Some(byte_idx);
        }
        if end_byte.is_none() && utf16_offset >= range.end {
            end_byte = Some(byte_idx);
        }
        utf16_offset += ch.len_utf16();
    }
    let start = start_byte.unwrap_or(s.len());
    let end = end_byte.unwrap_or(s.len()).max(start);
    start..end
}

pub(crate) fn ime_marked_range_utf16(marked: Option<&str>) -> Option<Range<usize>> {
    marked.filter(|s| !s.is_empty()).map(|s| 0..utf16_len(s))
}

pub(crate) fn ime_text_for_range(
    marked: Option<&str>,
    range_utf16: Range<usize>,
    adjusted_range: &mut Option<Range<usize>>,
) -> Option<String> {
    let cur = marked?;
    let max_utf16 = utf16_len(cur);
    let start = range_utf16.start.min(max_utf16);
    let end = range_utf16.end.clamp(start, max_utf16);
    let bytes = utf16_range_to_byte_range(cur, start..end);
    *adjusted_range = Some(start..end);
    Some(cur[bytes].to_string())
}

pub(crate) fn apply_ime_replace_text(
    marked: &mut Option<String>,
    range_utf16: Option<Range<usize>>,
    text: &str,
) -> Option<String> {
    let committed = match (marked.take(), range_utf16) {
        (Some(mut cur), Some(r)) => {
            let bytes = utf16_range_to_byte_range(&cur, r);
            cur.replace_range(bytes, text);
            cur
        }
        _ => text.to_string(),
    };
    if committed.is_empty() {
        None
    } else {
        Some(committed)
    }
}

pub(crate) fn apply_ime_marked_text(
    marked: &mut Option<String>,
    range_utf16: Option<Range<usize>>,
    new_text: &str,
) {
    if new_text.is_empty() && range_utf16.is_none() {
        *marked = None;
        return;
    }
    if let (Some(r), Some(cur)) = (range_utf16, marked.as_mut()) {
        let bytes = utf16_range_to_byte_range(cur, r);
        cur.replace_range(bytes, new_text);
        if cur.is_empty() {
            *marked = None;
        }
    } else if new_text.is_empty() {
        *marked = None;
    } else {
        *marked = Some(new_text.to_string());
    }
}

pub(crate) fn ime_cursor_cell_bounds(
    pane_rect: Option<Bounds<Pixels>>,
    painted: Option<&PanePaintedLayout>,
    cursor_col: usize,
    cursor_row: usize,
    fallback_cell_w: f32,
    fallback_line_h: f32,
) -> Bounds<Pixels> {
    let (origin_x, origin_y, cell_w, line_h) = if let Some(p) = painted.filter(|p| p.line_h > 0.0) {
        (
            p.origin_x,
            p.origin_y,
            p.cell_w.unwrap_or(fallback_cell_w).max(1.0),
            p.line_h.max(1.0),
        )
    } else {
        let origin = pane_rect.map_or(Point::default(), |r| r.origin);
        (
            f32::from(origin.x),
            f32::from(origin.y),
            fallback_cell_w.max(1.0),
            fallback_line_h.max(1.0),
        )
    };
    let x = origin_x + cursor_col as f32 * cell_w;
    let y = origin_y + cursor_row as f32 * line_h;
    Bounds::new(Point::new(px(x), px(y)), Size::new(px(cell_w), px(line_h)))
}

impl EddaApp {
    fn active_ime_pane(&self) -> Option<PaneId> {
        if self.has_active_overlay() || self.renaming.is_some() {
            return None;
        }
        let id = self.active_pane_id()?;
        if self.panes.get(&id).is_some_and(PtySession::is_exited) {
            return None;
        }
        Some(id)
    }
}

impl EntityInputHandler for EddaApp {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        adjusted_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        ime_text_for_range(self.ime_marked_text.as_deref(), range_utf16, adjusted_range)
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        self.active_ime_pane()?;
        let len = self.ime_marked_text.as_deref().map_or(0, utf16_len);
        Some(UTF16Selection {
            range: len..len,
            reversed: false,
        })
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.active_ime_pane()?;
        ime_marked_range_utf16(self.ime_marked_text.as_deref())
    }

    fn unmark_text(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        if self.ime_marked_text.take().is_some() {
            cx.notify();
        }
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        text: &str,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key_at = std::time::Instant::now();
        let had_marked = self.ime_marked_text.is_some();
        let committed = apply_ime_replace_text(&mut self.ime_marked_text, range_utf16, text);
        if let Some(committed) = committed
            && self.active_ime_pane().is_some()
        {
            self.selection.take();
            self.write_to_active_targets(committed.as_bytes(), Some(key_at));
            self.reset_cursor_blink(cx);
            cx.notify();
        } else if had_marked {
            cx.notify();
        }
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        _new_selected_range: Option<Range<usize>>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.active_ime_pane().is_none() {
            return;
        }
        let prev = self.ime_marked_text.clone();
        apply_ime_marked_text(&mut self.ime_marked_text, range_utf16, new_text);
        if self.ime_marked_text != prev {
            cx.notify();
        }
    }

    fn bounds_for_range(
        &mut self,
        _range_utf16: Range<usize>,
        element_bounds: Bounds<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let id = self.active_ime_pane()?;
        let snap = self.snapshots.get(&id)?;
        let font_size_px = self.font_size * crate::app::layout::PT_TO_PX;
        let cell_w =
            crate::app::layout::measure_cell_width(self.font_family.as_ref(), font_size_px, cx);
        let line_h = (font_size_px * self.config.font.line_height)
            .round()
            .max(1.0);
        let _ = window;
        let rect = self
            .pane_rects
            .get(&id)
            .map(|&(x, y, w, h)| Bounds::new(Point::new(px(x), px(y)), Size::new(px(w), px(h))))
            .or(Some(element_bounds));
        let painted = self.painted_layouts.borrow();
        Some(ime_cursor_cell_bounds(
            rect,
            painted.get(&id),
            snap.cursor_col,
            snap.cursor_row,
            cell_w,
            line_h,
        ))
    }

    fn character_index_for_point(
        &mut self,
        _point: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        self.active_ime_pane()?;
        Some(self.ime_marked_text.as_deref().map_or(0, utf16_len))
    }

    fn accepts_text_input(&self, _window: &mut Window, _cx: &mut Context<Self>) -> bool {
        self.active_ime_pane().is_some()
    }
}
