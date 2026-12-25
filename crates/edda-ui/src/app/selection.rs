//! A press belongs to a buffer row. The moving endpoint follows the pointer
//! through scrolls, including those that do not generate a mouse-move event.

use super::*;
use crate::selection::TuiSelection;

#[cfg(test)]
mod tests;

const SCROLL_RESPONSE: Duration = Duration::from_millis(400);

pub(super) struct PaneSelection {
    cells: TextSelection,
    anchor_top: usize,
    head_top: usize,
    columns: usize,
    alternate: bool,
    epoch: u64,
    committed: Option<Arc<str>>,
    deferred_click: Option<(usize, usize)>,
    wheel: Option<(Instant, bool)>,
    tui: TuiSelection,
    edge: i32,
    edge_pending: Option<Instant>,
    timer: Option<gpui::Task<()>>,
}

impl PaneSelection {
    fn new(cells: TextSelection, snap: &TermSnapshot, click: Option<(usize, usize)>) -> Self {
        let top = snap.viewport_rows().start;
        Self {
            cells,
            anchor_top: top,
            head_top: top,
            columns: snap.columns,
            alternate: snap.alternate_screen,
            epoch: snap.history_epoch,
            committed: None,
            deferred_click: click,
            wheel: None,
            tui: TuiSelection::default(),
            edge: 0,
            edge_pending: None,
            timer: None,
        }
    }

    pub(super) fn pane_id(&self) -> PaneId {
        self.cells.pane_id
    }

    pub(super) fn is_dragging(&self) -> bool {
        self.cells.dragging
    }

    pub(super) fn matches(&self, snap: &TermSnapshot) -> bool {
        self.columns == snap.columns
            && self.alternate == snap.alternate_screen
            && self.epoch == snap.history_epoch
    }

    fn absolute(&self, snap: &TermSnapshot) -> TextSelection {
        let mut range = self.cells;
        range.anchor.0 += self.anchor_top;
        range.head.0 += if range.dragging {
            snap.viewport_rows().start
        } else {
            self.head_top
        };
        range
    }

    fn visible(&self, snap: &TermSnapshot) -> Option<TextSelection> {
        if self.tui.is_active() {
            self.tui.visible(self.cells)
        } else {
            self.absolute(snap).in_rows(snap.viewport_rows())
        }
    }

    fn non_empty(&self, snap: &TermSnapshot) -> bool {
        if self.committed.is_some() {
            true
        } else if self.tui.is_active() {
            self.tui.visible(self.cells).is_some()
        } else {
            self.absolute(snap).is_non_empty()
        }
    }

    fn freeze(&mut self, snap: &TermSnapshot) {
        self.head_top = snap.viewport_rows().start;
        if let Some(visible) = self.tui.visible(self.cells) {
            self.cells = visible;
            self.anchor_top = self.head_top;
        }
        self.tui = TuiSelection::default();
        self.cells.dragging = false;
        self.timer = None;
        self.wheel = None;
        self.deferred_click = None;
    }

    pub(super) fn frame_changed(&mut self, old: &TermSnapshot, new: &TermSnapshot) {
        if !self.cells.dragging {
            // A full-screen app may replace the rows under a finished selection.
            // Keep the copied text, but don't paint the old highlight over new text.
            if self.alternate && self.cells.is_non_empty() {
                let ((first, _), (last, _)) = self.cells.ordered();
                if (first..=last).any(|row| match (old.lines.get(row), new.lines.get(row)) {
                    (Some(a), Some(b)) => a != b && a.plain_text() != b.plain_text(),
                    _ => true,
                }) {
                    self.cells.head = self.cells.anchor;
                }
            }
            return;
        }
        if let Some((at, up)) = self.wheel
            && at.elapsed() < SCROLL_RESPONSE
            && old.viewport_top_abs == new.viewport_top_abs
            && self
                .tui
                .advance(self.cells.anchor.0, &old.lines, &new.lines, up)
        {
            self.edge_pending = None;
        }
    }
}

impl EddaApp {
    fn selection_in(&self, id: PaneId) -> Option<(&PaneSelection, &TermSnapshot)> {
        let sel = self.selection.as_ref().filter(|s| s.pane_id() == id)?;
        let snap = self.snapshots.get(&id)?;
        (sel.matches(snap) && self.active_filter(id).is_none()).then_some((sel, snap))
    }

    pub(crate) fn visible_selection(&self, id: PaneId) -> Option<TextSelection> {
        let (sel, snap) = self.selection_in(id)?;
        sel.visible(snap)
    }

    pub(crate) fn has_selection(&self, id: PaneId) -> bool {
        self.selection_in(id)
            .is_some_and(|(sel, snap)| sel.non_empty(snap))
    }

    pub(super) fn selected_text(&self, id: PaneId) -> Option<String> {
        let (sel, snap) = self.selection_in(id)?;
        if let Some(text) = &sel.committed {
            return Some(text.to_string());
        }
        if sel.tui.is_active() {
            return sel.tui.text(sel.cells);
        }
        self.panes
            .get(&id)?
            .selection_text(sel.absolute(snap), snap)
    }

    pub(crate) fn begin_selection(
        &mut self,
        cells: TextSelection,
        click: Option<(usize, usize)>,
        cx: &mut Context<Self>,
    ) {
        self.selection = self
            .snapshots
            .get(&cells.pane_id)
            .map(|snap| PaneSelection::new(cells, snap, click));
        if !cells.dragging {
            self.commit_selection(cells.pane_id, cx);
        }
        cx.notify();
    }

    pub(crate) fn clear_selection(&mut self, cx: &mut Context<Self>) {
        if self.selection.take().is_some() {
            cx.notify();
        }
    }

    fn commit_selection(&mut self, id: PaneId, cx: &mut Context<Self>) {
        // A subsequent TUI redraw must not change what Copy puts on the clipboard.
        let text = self.selected_text(id).map(Arc::<str>::from);
        let Some(sel) = self.selection.as_mut() else {
            return;
        };
        sel.freeze(&self.snapshots[&id]);
        if let Some(text) = text {
            sel.committed = Some(Arc::clone(&text));
            self.set_primary(text, cx);
        }
    }

    fn dragging_pane(&self) -> Option<PaneId> {
        self.selection
            .as_ref()
            .filter(|s| s.is_dragging())
            .map(PaneSelection::pane_id)
    }

    pub(super) fn move_selection(&mut self, event: &gpui::MouseMoveEvent, cx: &mut Context<Self>) {
        let Some(id) = self.dragging_pane() else {
            return;
        };
        if event.pressed_button != Some(gpui::MouseButton::Left) {
            self.finish_selection(false, cx);
            return;
        }
        let position = event.position;
        let Some(cell) = self.point_to_cell(id, position) else {
            return;
        };
        if let Some(sel) = self.selection.as_mut()
            && cell != sel.cells.head
        {
            sel.cells.head = cell;
            sel.deferred_click = None;
            cx.notify();
        }
        self.update_selection_scroll(id, f32::from(position.y), cx);
    }

    pub(super) fn finish_selection(&mut self, release: bool, cx: &mut Context<Self>) {
        let Some(id) = self.dragging_pane() else {
            return;
        };
        if self.has_selection(id) {
            self.commit_selection(id, cx);
        } else if let Some(sel) = self.selection.take()
            && release
            && let Some((row, col)) = sel.deferred_click
            && self.active_pane_id() == Some(id)
            && self
                .snapshots
                .get(&id)
                .is_some_and(|snap| sel.matches(snap))
            && let Some(session) = self.panes.get(&id)
        {
            // An unmodified click on an agent still belongs to the application.
            for pressed in [true, false] {
                session.send_mouse_event(
                    0,
                    col,
                    row,
                    pressed,
                    false,
                    crate::pty::MouseModifiers {
                        alt: false,
                        ctrl: false,
                        shift: false,
                    },
                );
            }
        }
        cx.notify();
    }
}

impl EddaApp {
    pub(crate) fn scroll_terminal(
        &mut self,
        id: PaneId,
        delta: i32,
        position: Point<Pixels>,
        modifiers: gpui::Modifiers,
        cx: &mut Context<Self>,
    ) {
        let cell = self.point_to_cell_click(id, position);
        if let Some(sel) = self.selection.as_mut().filter(|s| s.pane_id() == id) {
            sel.deferred_click = None;
            sel.edge_pending = None;
        }
        self.scroll_at_cell(id, delta, cell, modifiers, cx);
    }

    fn scroll_at_cell(
        &mut self,
        id: PaneId,
        delta: i32,
        cell: Option<(usize, usize)>,
        modifiers: gpui::Modifiers,
        cx: &mut Context<Self>,
    ) {
        let Some(session) = self.panes.get(&id) else {
            return;
        };
        let local = self.dragging_pane() == Some(id);
        let alt_screen = session.alt_screen_active();
        let snap = self.snapshots.get(&id);
        let in_history = snap.is_some_and(|s| s.display_offset > 0);
        let mouse = session.mouse_reporting_active();
        let native_scroll = in_history
            || !mouse
            || (local && snap.is_some_and(|s| s.history_size > 0))
            || (!local && modifiers.shift);
        if !alt_screen && native_scroll {
            self.scroll_pane_lines(id, delta, cx);
            return;
        }

        // The alternate screen has no terminal scrollback. Keep the drag local,
        // but let the application scroll its own view with unmodified wheel events.
        let up = delta > 0;
        if local && let Some(sel) = self.selection.as_mut() {
            if sel
                .tui
                .at_limit(up, self.config.terminal.effective_scrollback_lines())
            {
                return;
            }
            sel.wheel = Some((Instant::now(), up));
        }
        let steps = delta.unsigned_abs().clamp(1, 5);
        if mouse {
            let Some((row, col)) = cell else { return };
            for _ in 0..steps {
                session.send_mouse_event(
                    if up { 64 } else { 65 },
                    col,
                    row,
                    true,
                    false,
                    crate::pty::MouseModifiers {
                        shift: false,
                        alt: !local && modifiers.alt,
                        ctrl: !local && modifiers.control,
                    },
                );
            }
        } else {
            let seq: &[u8] = match (session.app_cursor_mode(), up) {
                (true, true) => b"\x1bOA",
                (true, false) => b"\x1bOB",
                (false, true) => b"\x1b[A",
                (false, false) => b"\x1b[B",
            };
            for _ in 0..steps {
                session.write_input(seq);
            }
        }
    }

    fn update_selection_scroll(&mut self, id: PaneId, y: f32, cx: &mut Context<Self>) {
        let edge = self.painted_layouts.borrow().get(&id).map_or(0, |layout| {
            let top = layout.origin_y;
            let bottom = top + layout.line_h * layout.row_count as f32;
            edge_scroll_delta(y, top, bottom, layout.line_h)
        });
        let Some(sel) = self.selection.as_mut() else {
            return;
        };
        if sel.edge.signum() != edge.signum() {
            sel.timer = None;
            sel.edge_pending = None;
        }
        sel.edge = edge;
        if edge == 0 || sel.timer.is_some() || sel.deferred_click.is_some() {
            return;
        }
        sel.timer = Some(cx.spawn(async move |this, cx| {
            // Give the user time to select the first or last row without scrolling.
            cx.background_executor()
                .timer(Duration::from_millis(240))
                .await;
            loop {
                let keep_going = this.update(cx, |app, cx| app.scroll_selection_edge(id, cx));
                if !matches!(keep_going, Ok(true)) {
                    break;
                }
                cx.background_executor()
                    .timer(Duration::from_millis(65))
                    .await;
            }
        }));
    }

    fn scroll_selection_edge(&mut self, id: PaneId, cx: &mut Context<Self>) -> bool {
        if !self.window_active
            || self.active_pane_id() != Some(id)
            || self.has_active_overlay()
            || self.dragging_pane() != Some(id)
        {
            return false;
        }
        let Some((sel, snap)) = self.selection_in(id) else {
            return false;
        };
        let delta = sel.edge;
        let head = sel.cells.head;
        if delta == 0 {
            return false;
        }
        if snap.alternate_screen {
            // Never synthesize keystrokes just because the pointer hit an edge.
            if !self
                .panes
                .get(&id)
                .is_some_and(PtySession::mouse_reporting_active)
                || sel
                    .tui
                    .at_limit(delta > 0, self.config.terminal.effective_scrollback_lines())
            {
                return false;
            }
            // Don't flood a busy application or keep scrolling past its boundary.
            if let Some(at) = sel.edge_pending {
                return at.elapsed() < SCROLL_RESPONSE;
            }
            if let Some(sel) = self.selection.as_mut() {
                sel.edge_pending = Some(Instant::now());
            }
        } else if (delta > 0 && snap.display_offset >= snap.history_size)
            || (delta < 0 && snap.display_offset == 0)
        {
            return false;
        }
        self.scroll_at_cell(id, delta, Some(head), gpui::Modifiers::default(), cx);
        true
    }
}

fn edge_scroll_delta(y: f32, top: f32, bottom: f32, line_h: f32) -> i32 {
    let edge = line_h * 0.5;
    if y <= top + edge {
        1 + ((top - y) / line_h).clamp(0., 4.) as i32
    } else if y >= bottom - edge {
        -1 - ((y - bottom) / line_h).clamp(0., 4.) as i32
    } else {
        0
    }
}
