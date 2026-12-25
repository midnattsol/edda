use super::*;

impl EddaApp {
    pub(crate) fn sync_titlebar(&mut self, cx: &mut Context<Self>) {
        // A titlebar listener may still hold the view while it changes the layout.
        // Publish the final state once GPUI has released the listener's borrow.
        if self.titlebar_sync_pending {
            return;
        }
        self.titlebar_sync_pending = true;
        self.request_workspace_checkpoint();
        let app = cx.weak_entity();
        cx.defer(move |cx| {
            let _ = app.update(cx, |app, cx| {
                app.titlebar_sync_pending = false;
                let next = crate::ui::titlebar::TitlebarSnapshot::from_app(app, cx);
                app.titlebar
                    .update(cx, |tb, cx| tb.apply_snapshot(next, cx));
            });
        });
    }

    pub(crate) fn is_window_active(&self) -> bool {
        self.window_active
    }

    pub(crate) fn prefers_ime_for_printable_keys(&self) -> bool {
        self.has_active_overlay() || self.renaming.is_some()
    }

    pub(crate) fn watch_keyboard_focus(&self, window: &mut Window, cx: &mut Context<Self>) {
        cx.observe_window_activation(window, |app, window, cx| {
            app.window_active = window.is_window_active();
            if !window.is_window_active() {
                app.finish_selection(false, cx);
                app.terminal_keys.clear();
                app.clicked_tab_id = None;
            }
            app.sync_titlebar(cx);
            cx.notify();
        })
        .detach();
    }

    pub fn focus_handle(&self) -> FocusHandle {
        self.focus.clone()
    }

    pub(super) fn pty_events(&self) -> crate::pty::PtyEvents {
        crate::pty::PtyEvents {
            wake_tx: self.wake_tx.clone(),
            palette: self.terminal_palette.clone(),
        }
    }

    pub fn theme(&self) -> Theme {
        THEMES[self.theme_idx]
    }

    /// Terminal font size converted from typographic points (`pt`, matching Ghostty/Alacritty)
    /// into integer CSS pixels (`px` at 96 DPI) for crisp pixel-snapped GPUI glyph rendering.
    pub fn font_size_px(&self) -> f32 {
        (self.font_size * PT_TO_PX).round().max(8.0)
    }

    pub fn line_height_px(&self) -> f32 {
        (self.font_size_px() * self.config.font.line_height)
            .round()
            .max(10.0)
    }

    pub fn cell_width_px(&self) -> f32 {
        self.cell_width.max(4.0)
    }

    pub(super) fn alloc_id(&mut self) -> u64 {
        // All windows route pane requests through one Tieline endpoint.
        // Never reuse a number when a window closes or control restarts.
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        NEXT.fetch_add(1, Ordering::Relaxed)
    }

    pub(super) fn update_cell_width(&mut self, cx: &App) {
        self.cell_width = measure_cell_width(&self.font_family, self.font_size_px(), cx);
    }

    pub(super) fn bump_layout_version(&mut self) {
        self.layout_version = self.layout_version.wrapping_add(1);
        self.request_workspace_checkpoint();
        if self.broadcast != BroadcastMode::Off {
            self.terminal_keys.clear();
        }
    }

    pub fn active_pane_id(&self) -> Option<PaneId> {
        self.tabs.get(self.active_tab).map(|t| t.focused_pane)
    }

    /// Only windows in this GPUI application share the control endpoint.
    /// Skip our handle before asking GPUI for its root. The current window
    /// is borrowed during input dispatch and GPUI cannot read it then.
    pub(crate) fn other_windows<'a>(
        &self,
        cx: &'a Context<Self>,
    ) -> Vec<(gpui::WindowHandle<Self>, &'a Self)> {
        let mut windows: Vec<_> = cx
            .windows()
            .into_iter()
            .filter(|handle| handle.window_id() != self.gpui_window_id)
            .filter_map(|handle| {
                let handle = handle.downcast::<Self>()?;
                let entity = handle.entity(&**cx).ok()?;
                Some((handle, entity.read(cx)))
            })
            .collect();
        windows.sort_by_key(|(_, app)| app.window_id);
        windows
    }

    pub(crate) fn window_label(&self) -> String {
        format!("{} {}", self.ui_strings().window_label, self.window_id)
    }

    pub(crate) fn pane_hint(&self, id: PaneId) -> String {
        format!("{} · #{}", self.window_label(), id.0)
    }

    pub(crate) fn go_to_pane(&mut self, id: PaneId, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(idx) = self.tabs.iter().position(|tab| tab.root.contains(id)) {
            self.focus_tab_and_pane(idx, id, window, cx);
            return;
        }
        let handle = self
            .other_windows(cx)
            .into_iter()
            .find_map(|(handle, app)| app.panes.contains_key(&id).then_some(handle));
        if let Some(handle) = handle {
            let _ = handle.update(cx, |app, window, cx| {
                if let Some(idx) = app.tabs.iter().position(|tab| tab.root.contains(id)) {
                    if app.mission_control.is_some() && app.context_menu.is_none() {
                        app.toggle_mission_control(cx);
                    }
                    app.focus_tab_and_pane(idx, id, window, cx);
                    window.activate_window();
                }
            });
        }
    }

    pub(crate) fn control_socket_path(&self) -> Option<&std::path::Path> {
        self.control_server.as_ref().map(ControlServer::socket_path)
    }

    pub fn set_theme_index(&mut self, idx: usize, cx: &mut Context<Self>) {
        if let Some(theme) = THEMES.get(idx) {
            self.theme_idx = idx;
            self.theme().sync_terminal_palette(&self.terminal_palette);
            self.config.theme = theme.id.to_owned();
            self.save_config_debounced(cx);
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    pub(super) fn ui_strings(&self) -> &'static crate::i18n::UiStrings {
        crate::i18n::strings(self.language())
    }

    pub fn show_toast(&mut self, message: String, cx: &mut Context<Self>) {
        self.toast = Some((message, Instant::now() + Duration::from_millis(2_400)));
        let _ = self.wake_tx.try_send(());
        cx.notify();
    }

    pub fn scroll_pane_lines(&mut self, pane_id: PaneId, delta: i32, cx: &mut Context<Self>) {
        if let Some(session) = self.panes.get(&pane_id)
            && let Some(snap) = session.scroll_lines(delta)
        {
            self.snapshots.insert(pane_id, Arc::new(snap));
            cx.notify();
        }
    }

    pub fn scroll_pane_page(&mut self, pane_id: PaneId, up: bool, cx: &mut Context<Self>) {
        if let Some(session) = self.panes.get(&pane_id)
            && let Some(snap) = session.scroll_page(up)
        {
            self.snapshots.insert(pane_id, Arc::new(snap));
            cx.notify();
        }
    }

    pub fn clear_pane(&self, pane_id: PaneId) {
        if let Some(session) = self.panes.get(&pane_id) {
            session.clear_screen();
        }
    }

    /// Writes `bytes` to the active pane, or to all broadcast targets when Broadcast is active.
    pub(super) fn write_to_active_targets(&self, bytes: &[u8], key_at: Option<std::time::Instant>) {
        let write = |session: &PtySession| match key_at {
            Some(at) => session.write_keyboard_input(bytes, at),
            None => session.write_input(bytes),
        };
        match self.broadcast {
            BroadcastMode::Off => {
                if let Some(id) = self.active_pane_id()
                    && let Some(session) = self.panes.get(&id)
                {
                    write(session);
                }
            }
            BroadcastMode::Tab | BroadcastMode::Group(_) | BroadcastMode::All => {
                for (&id, session) in &self.panes {
                    if self.is_pane_broadcast_target(id) {
                        write(session);
                    }
                }
            }
        }
    }

    pub fn adjust_font_size(&mut self, delta_pt: f32, window: &Window, cx: &mut Context<Self>) {
        let next = (self.font_size + delta_pt).clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
        if (next - self.font_size).abs() > f32::EPSILON {
            self.set_font_size(next, window, cx);
        }
    }

    pub(super) fn set_font_size(&mut self, size: f32, window: &Window, cx: &mut Context<Self>) {
        self.font_size = size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
        self.update_cell_width(cx);
        self.commit_layout_change(window, cx);
    }

    pub(super) fn focus_direction(&mut self, dir: Direction, cx: &mut Context<Self>) {
        if let Some(tab) = self.tabs.get_mut(self.active_tab)
            && !tab.zoomed
            && let Some(next) = tab.root.navigate(tab.focused_pane, dir)
        {
            tab.focused_pane = next;
            self.ime_marked_text = None;
            if self.live_filter.as_ref().is_some_and(|f| f.pane_id != next) {
                self.clear_live_filter();
            }
            if self.search.is_some() {
                self.refresh_search(cx);
            }
            self.reset_cursor_blink(cx);
            self.sync_titlebar(cx);
        }
    }

    pub(super) fn finish_tui_mouse_up(&mut self, event: &MouseUpEvent) {
        self.last_tui_drag = None;
        if let Some((pane_id, btn)) = self.tui_mouse_down.take()
            && let Some(session) = self.panes.get(&pane_id)
            && let Some((row, col)) = self.point_to_cell_click(pane_id, event.position)
        {
            let m = &event.modifiers;
            session.send_mouse_event(
                btn,
                col,
                row,
                false,
                false,
                crate::pty::MouseModifiers {
                    shift: m.shift,
                    alt: m.alt,
                    ctrl: m.control,
                },
            );
        }
    }
}
