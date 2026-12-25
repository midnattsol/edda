use super::*;

impl EddaApp {
    pub(super) fn handle_key_down_inner(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let key_at = std::time::Instant::now();
        // Check the window at dispatch time, before any overlay can forward
        // a key to a live PTY. The last painted frame may predate a focus change.
        if !window.is_window_active() {
            return false;
        }
        self.terminal_keys.begin_key(event);
        let clicked_tab_id = self.clicked_tab_id.take();
        if let Some(pending) = self.pending_protection_confirm.as_ref() {
            let can_authorize = self
                .active_pending_op_id
                .and_then(|id| self.pending_operations.get(&id))
                .is_none_or(|op| {
                    op.verdict.decision != edda::execution::ExecutionDecision::Deny
                        && op.display.can_authorize
                });
            let action = evaluate_protection_confirm_key_with_auth(
                event.keystroke.key.as_str(),
                event.is_held,
                pending.confirm_focused,
                pending.opened_at.elapsed(),
                can_authorize,
            );
            match action {
                ProtectionConfirmKeyAction::Cancel => {
                    self.dismiss_pending_protection(cx);
                }
                ProtectionConfirmKeyAction::FocusCancel => {
                    self.set_protection_confirm_focus(false, cx);
                }
                ProtectionConfirmKeyAction::FocusConfirm if can_authorize => {
                    self.set_protection_confirm_focus(true, cx);
                }
                ProtectionConfirmKeyAction::FocusConfirm => {
                    self.set_protection_confirm_focus(false, cx);
                }
                ProtectionConfirmKeyAction::Confirm if can_authorize => {
                    self.confirm_pending_protection(cx);
                }
                ProtectionConfirmKeyAction::Confirm | ProtectionConfirmKeyAction::Ignore => {}
            }
            return true;
        }
        if self.pending_close.is_some() {
            let opened_at = self.pending_close_opened_at();
            let confirm_focused =
                crate::ui::modals::close_confirm::close_confirm_is_confirm_focused(opened_at);
            let elapsed = opened_at.map_or(Duration::ZERO, |opened| opened.elapsed());
            match evaluate_close_confirm_key(
                event.keystroke.key.as_str(),
                event.is_held,
                confirm_focused,
                elapsed,
            ) {
                ProtectionConfirmKeyAction::Cancel => {
                    self.pending_close = None;
                    self.pending_close_protection = None;
                    self.pending_close_opened_at = None;
                    self.pending_close_revalidation = None;
                    crate::ui::modals::close_confirm::set_close_confirm_focus(None, false);
                    self.prune_exited_panes(window, cx);
                    cx.notify();
                }
                ProtectionConfirmKeyAction::FocusCancel => {
                    crate::ui::modals::close_confirm::set_close_confirm_focus(opened_at, false);
                    cx.notify();
                }
                ProtectionConfirmKeyAction::FocusConfirm => {
                    crate::ui::modals::close_confirm::set_close_confirm_focus(opened_at, true);
                    cx.notify();
                }
                ProtectionConfirmKeyAction::Confirm => {
                    crate::ui::modals::close_confirm::set_close_confirm_focus(None, false);
                    self.confirm_pending_close(window, cx);
                }
                ProtectionConfirmKeyAction::Ignore => {}
            }
            return true;
        }

        if self.handle_access_key(event, window, cx) {
            return true;
        }

        // An open menu owns the keyboard even before its first item gets focus.
        let copy_target = if let Some(menu) = &self.context_menu {
            match menu.target {
                crate::ui::context_menu::ContextMenuTarget::Pane(id) if !menu.has_submenu() => {
                    Some(id)
                }
                _ => None,
            }
        } else {
            self.mission_control
                .as_ref()
                .and_then(|mc| mc.card_menu.as_ref())
                .map(|m| m.pane_id)
        };
        if let Some(id) = copy_target
            && matches_shortcut(event, &self.config.keybindings.copy)
        {
            self.context_menu = None;
            if let Some(mc) = self.mission_control.as_mut() {
                mc.card_menu = None;
            }
            window.focus(&self.focus, cx);
            if !event.is_held {
                self.copy_plain_text(id, cx);
            }
            cx.notify();
            return true;
        }
        if self.context_menu.is_some()
            || self
                .mission_control
                .as_ref()
                .is_some_and(|m| m.card_menu.is_some())
        {
            match event.keystroke.key.as_str() {
                "escape" => {
                    if !self
                        .context_menu
                        .as_mut()
                        .is_some_and(|menu| menu.go_back())
                    {
                        self.context_menu = None;
                    }
                    if let Some(mc) = self.mission_control.as_mut() {
                        mc.card_menu = None;
                    }
                    window.focus(&self.focus, cx);
                    cx.notify();
                }
                "up" | "left" => window.focus_prev(cx),
                "tab" if event.keystroke.modifiers.shift => window.focus_prev(cx),
                "down" | "right" | "tab" => window.focus_next(cx),
                _ => return true,
            }
            if let Some(menu) = &self.context_menu {
                let scroll = if menu.has_submenu() {
                    &menu.submenu_scroll
                } else {
                    &menu.scroll
                };
                crate::ui::ds::surface::follow_focus(scroll, window, cx);
            } else if let Some(mc) = &self.mission_control {
                crate::ui::ds::surface::follow_focus(&mc.menu_scroll, window, cx);
            }
            return true;
        }

        if self.handle_mission_control_key(event, window, cx) {
            return true;
        }

        if self.handle_ssh_key(event, window, cx) {
            return true;
        }

        if self.diff_modal.is_some() {
            if event.keystroke.key == "escape"
                || matches_shortcut(event, &self.config.keybindings.toggle_diff)
            {
                self.diff_modal = None;
                cx.notify();
                return true;
            }
            if let Some(diff) = self.diff_modal.as_mut() {
                let moved = match event.keystroke.key.as_str() {
                    "up" | "k" => diff.scroll_by(-1),
                    "down" | "j" => diff.scroll_by(1),
                    "pageup" => diff.scroll_by(-((diff.visible_rows as isize / 2).max(1))),
                    "pagedown" => diff.scroll_by((diff.visible_rows as isize / 2).max(1)),
                    "home" => {
                        let was = diff.scroll_offset;
                        diff.scroll_offset = 0;
                        was != 0
                    }
                    "end" => {
                        let max = diff.max_scroll();
                        let was = diff.scroll_offset;
                        diff.scroll_offset = max;
                        was != max
                    }
                    _ => false,
                };
                if moved {
                    cx.notify();
                }
            }
            return true;
        }

        if self.handle_tab_rename_key(event, cx) {
            return true;
        }

        if matches_shortcut(event, &self.config.keybindings.open_settings) {
            window.focus(&self.focus, cx);
            self.toggle_settings(cx);
            return true;
        }

        if self.handle_settings_key(event, window, cx) {
            return true;
        }

        if matches_shortcut(event, &self.config.keybindings.command_palette) {
            self.toggle_palette(false, cx);
            return true;
        }

        if matches_shortcut(event, &self.config.keybindings.snippets) {
            self.toggle_palette(true, cx);
            return true;
        }

        if matches_shortcut(event, &self.config.keybindings.mission_control) {
            self.toggle_mission_control(cx);
            return true;
        }

        if matches_shortcut(event, &self.config.keybindings.ssh_connect) {
            self.open_ssh_overlay(cx);
            return true;
        }

        if self.handle_palette_key(event, window, cx) {
            return true;
        }

        if self.handle_history_key(event, window, cx) {
            return true;
        }

        if self.handle_audit_history_key(event, window, cx) {
            return true;
        }

        if matches_shortcut(event, &self.config.keybindings.history_search) {
            let in_alt_screen = self
                .active_pane_id()
                .and_then(|id| self.panes.get(&id))
                .is_some_and(PtySession::alt_screen_active);
            if !in_alt_screen {
                self.open_history(cx);
                return true;
            }
        }

        if matches_shortcut(event, &self.config.keybindings.rename_tab) {
            let in_alt_screen = self
                .active_pane_id()
                .and_then(|id| self.panes.get(&id))
                .is_some_and(PtySession::alt_screen_active);
            let clicked_active_tab = clicked_tab_id.is_some_and(|id| {
                self.tabs
                    .get(self.active_tab)
                    .is_some_and(|tab| tab.id == id)
            });
            if !in_alt_screen || clicked_active_tab {
                self.start_tab_rename(self.active_tab, cx);
                return true;
            }
        }

        if matches_shortcut(event, &self.config.keybindings.live_filter) {
            self.open_live_filter(cx);
            return true;
        }

        if matches_shortcut(event, &self.config.keybindings.toggle_diff) {
            self.toggle_diff_smart(cx);
            return true;
        }

        // A selected search query keeps its normal copy shortcut. Otherwise
        // copy the terminal selection or the currently visible filter results.
        if (self.live_filter.is_some() || self.search.is_some())
            && matches_shortcut(event, &self.config.keybindings.copy)
            && self
                .live_filter
                .as_ref()
                .is_none_or(|f| f.input.selected_str().is_none())
            && self
                .search
                .as_ref()
                .is_none_or(|s| s.input.selected_str().is_none())
        {
            if !event.is_held {
                self.perform_shortcut(ShortcutAction::Copy, window, cx);
            }
            return true;
        }

        if self.handle_live_filter_key(event, cx) {
            return true;
        }

        if matches_shortcut(event, &self.config.keybindings.search) {
            self.open_search(cx);
            return true;
        }

        if self.handle_search_key(event, cx) {
            return true;
        }

        if event.keystroke.modifiers.control
            && event.keystroke.modifiers.shift
            && !event.keystroke.modifiers.alt
            && !event.keystroke.modifiers.platform
            && event.keystroke.key == "a"
        {
            self.open_audit_history(cx);
            return true;
        }

        if let Some(action) = resolve_shortcut(event, &self.config.keybindings) {
            if event.is_held
                && matches!(
                    action,
                    ShortcutAction::ToggleBroadcast
                        | ShortcutAction::Copy
                        | ShortcutAction::CopyForLlm
                )
            {
                return true;
            }
            self.perform_shortcut(action, window, cx);
            return true;
        }

        let ks = &event.keystroke;
        let ctrl = ks.modifiers.control;
        let shift = ks.modifiers.shift;
        let alt = ks.modifiers.alt;

        if self.tabs.is_empty()
            && !self.has_active_overlay()
            && !shift
            && !alt
            && !event.is_held
            && ((ks.key == "enter" && !ctrl && !ks.modifiers.platform)
                || (ks.key == "n" && ctrl && !ks.modifiers.platform))
        {
            self.new_tab(window, cx);
            return true;
        }

        // Reopen last closed tab (Ctrl+Shift+U on Linux/Windows, Cmd+Shift+U on macOS)
        let primary_mod = if cfg!(target_os = "macos") {
            ks.modifiers.platform && !ctrl
        } else {
            ctrl && !ks.modifiers.platform
        };
        if primary_mod && shift && !alt && ks.key.eq_ignore_ascii_case("u") {
            self.reopen_closed_tab(window, cx);
            return true;
        }

        // Resize active split with Alt+Shift+Arrow (5% increments)
        if alt && shift && !ctrl && !ks.modifiers.platform {
            let resize = match ks.key.as_str() {
                "left" => Some((SplitAxis::Horizontal, -0.05)),
                "right" => Some((SplitAxis::Horizontal, 0.05)),
                "up" => Some((SplitAxis::Vertical, -0.05)),
                "down" => Some((SplitAxis::Vertical, 0.05)),
                _ => None,
            };
            if let Some((axis, delta)) = resize
                && let Some(tab) = self.tabs.get_mut(self.active_tab)
                && !tab.zoomed
                && tab.root.adjust_split_near(tab.focused_pane, axis, delta)
            {
                self.commit_layout_change(window, cx);
                return true;
            }
        }

        // OSC 133 prompt navigation (Ctrl+Shift+Up/Down, Cmd+Shift+Up/Down on macOS) & tab reordering
        if primary_mod && shift && !alt {
            match ks.key.as_str() {
                "up" => {
                    if let Some(id) = self.active_pane_id()
                        && let Some(session) = self.panes.get(&id)
                        && let Some(snap) = session.scroll_to_prompt(false)
                    {
                        self.snapshots.insert(id, std::sync::Arc::new(snap));
                        cx.notify();
                    }
                    return true;
                }
                "down" => {
                    if let Some(id) = self.active_pane_id()
                        && let Some(session) = self.panes.get(&id)
                        && let Some(snap) = session.scroll_to_prompt(true)
                    {
                        self.snapshots.insert(id, std::sync::Arc::new(snap));
                        cx.notify();
                    }
                    return true;
                }
                "pageup" => {
                    self.move_active_tab(-1, cx);
                    return true;
                }
                "pagedown" => {
                    self.move_active_tab(1, cx);
                    return true;
                }
                _ => {}
            }
        }

        if ctrl && !shift && !alt && !ks.modifiers.platform {
            match ks.key.as_str() {
                "pageup" => {
                    self.select_tab_relative(-1, window, cx);
                    return true;
                }
                "pagedown" => {
                    self.select_tab_relative(1, window, cx);
                    return true;
                }
                _ => {}
            }
        }

        // Font zoom (Cmd+=/−/0 on macOS, Ctrl+=/−/0 on Linux & Windows)
        if primary_mod && !shift && !alt {
            match ks.key.as_str() {
                "=" | "+" => {
                    self.adjust_font_size(1.0, window, cx);
                    return true;
                }
                "-" => {
                    self.adjust_font_size(-1.0, window, cx);
                    return true;
                }
                "0" => {
                    let default_size = self.config.font.size;
                    self.set_font_size(default_size, window, cx);
                    return true;
                }
                _ => {}
            }
        }

        // Direct tab jump: Cmd+1..9 on macOS (preserves Option+1..4 for '|', '@', '#', '~'),
        // Alt+1..9 on Linux & Windows.
        let tab_jump_mod = if cfg!(target_os = "macos") {
            ks.modifiers.platform && !ctrl && !alt && !shift
        } else {
            alt && !ctrl && !shift && !ks.modifiers.platform && !event.prefer_character_input
        };
        if tab_jump_mod && ks.key.len() == 1 {
            let b = ks.key.as_bytes()[0];
            if (b'1'..=b'9').contains(&b) {
                let target = usize::from(b - b'1');
                if target < self.tabs.len() {
                    self.select_tab(target, window, cx);
                }
                return true;
            }
        }

        if shift && !ctrl && !alt {
            match ks.key.as_str() {
                "insert" => {
                    if let Some(id) = self.active_pane_id() {
                        if cfg!(any(target_os = "windows", target_os = "macos")) {
                            self.paste_clipboard(id, cx);
                        } else {
                            self.paste_primary(id, cx);
                        }
                    }
                    return true;
                }
                "pageup" => {
                    if let Some(id) = self.active_pane_id() {
                        self.scroll_pane_page(id, true, cx);
                    }
                    return true;
                }
                "pagedown" => {
                    if let Some(id) = self.active_pane_id() {
                        self.scroll_pane_page(id, false, cx);
                    }
                    return true;
                }
                _ => {}
            }
        }

        if event.keystroke.key_char.is_some() && self.ime_marked_text.take().is_some() {
            cx.notify();
        }

        if let Some(id) = self.active_pane_id() {
            let (kitty_flags, app_cursor) = self
                .panes
                .get(&id)
                .map_or((KittyKeyboardFlags::NONE, false), |p| {
                    (p.kitty_keyboard_flags(), p.app_cursor_mode())
                });
            if let Some(bytes) = key_event_to_bytes_for_mode(event, kitty_flags, app_cursor) {
                if self.selection.take().is_some() {
                    cx.notify();
                }
                if self.panes.get(&id).is_some_and(PtySession::is_exited) {
                    if self.pane_ssh.contains_key(&id) && event.keystroke.key == "enter" {
                        self.reconnect_ssh_pane(id, window, cx);
                    } else {
                        self.close_pane(id, window, cx);
                    }
                } else if self
                    .terminal_keys
                    .press_event(event, (id, self.broadcast, false), &bytes)
                {
                    self.write_to_active_targets(&bytes, Some(key_at));
                    self.reset_cursor_blink(cx);
                }
                return true;
            }
        }
        false
    }
}
