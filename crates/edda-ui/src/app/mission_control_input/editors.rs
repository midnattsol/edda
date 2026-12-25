use super::*;

impl EddaApp {
    /// Live panes, replies and text editors take precedence over grid shortcuts.
    pub(super) fn handle_mission_editor_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let key = event.keystroke.key.as_str();
        // Live interactive PTY passthrough inside Mission Control.
        let live_pane = self
            .mission_control
            .as_ref()
            .filter(|mc| {
                !mc.more_open
                    && !mc.filter_focused
                    && !mc.broadcast_mode
                    && mc.replying_pane.is_none()
            })
            .and_then(|mc| mc.interactive_pane)
            .filter(|pid| self.panes.contains_key(pid));
        if let Some(pane_id) = live_pane {
            if matches_shortcut(event, &self.config.keybindings.mission_control) {
                self.mission_control = None;
                self.sync_titlebar(cx);
                window.focus(&self.focus, cx);
                cx.notify();
                return true;
            }
            if key == "escape" {
                if event.keystroke.modifiers.shift {
                    if let Some(session) = self.panes.get(&pane_id) {
                        session.write_input(b"\x1b");
                    }
                } else if let Some(mc) = self.mission_control.as_mut() {
                    mc.exit_live();
                }
                cx.notify();
                return true;
            }
            if matches_shortcut(event, &self.config.keybindings.copy) {
                if !event.is_held {
                    self.copy_plain_text(pane_id, cx);
                }
                return true;
            }
            if let Some(mc) = self.mission_control.as_mut()
                && mc.history.remove(&pane_id).is_some()
            {
                cx.notify();
            }
            if matches_shortcut(event, &self.config.keybindings.paste) {
                self.paste_clipboard(pane_id, cx);
                return true;
            }
            if matches_shortcut(event, &self.config.keybindings.paste_redacted) {
                self.paste_redacted(pane_id, cx);
                return true;
            }
            let (kitty_flags, app_cursor) = self
                .panes
                .get(&pane_id)
                .map_or((KittyKeyboardFlags::NONE, false), |p| {
                    (p.kitty_keyboard_flags(), p.app_cursor_mode())
                });
            if let Some(bytes) = key_event_to_bytes_for_mode(event, kitty_flags, app_cursor) {
                if self.panes.get(&pane_id).is_some_and(PtySession::is_exited) {
                    if let Some(mc) = self.mission_control.as_mut() {
                        mc.exit_live();
                    }
                    self.close_pane(pane_id, window, cx);
                } else if let Some(session) = self.panes.get(&pane_id)
                    && self.terminal_keys.press_event(
                        event,
                        (pane_id, crate::app::BroadcastMode::Off, true),
                        &bytes,
                    )
                {
                    if let Some(mc) = self.mission_control.as_mut() {
                        mc.last_edit =
                            (key != "enter").then(|| (pane_id, std::time::Instant::now()));
                    }
                    session.write_input(&bytes);
                }
                cx.notify();
            }
            return true;
        }

        let replying = self
            .mission_control
            .as_ref()
            .and_then(|mc| mc.replying_pane);

        if let Some(target_pane) = replying {
            match key {
                "escape" => {
                    if let Some(mc) = self.mission_control.as_mut() {
                        mc.replying_pane = None;
                        mc.reply_input.clear();
                    }
                    cx.notify();
                    return true;
                }
                "enter" => {
                    let text = self
                        .mission_control
                        .as_mut()
                        .map(|mc| {
                            mc.replying_pane = None;
                            std::mem::take(&mut mc.reply_input.text)
                        })
                        .unwrap_or_default();
                    if let Some(mc) = self.mission_control.as_mut() {
                        mc.reply_input.clear();
                    }
                    let mut payload = text.into_bytes();
                    payload.push(b'\r');
                    self.mc_quick_write(target_pane, &payload, cx);
                    cx.notify();
                    return true;
                }
                _ => {
                    if let Some(mc) = self.mission_control.as_mut() {
                        match mc.reply_input.handle_key(event, cx) {
                            TextInputOutcome::TextChanged | TextInputOutcome::Updated => {
                                cx.notify();
                            }
                            TextInputOutcome::Ignored => {}
                        }
                    }
                    return true;
                }
            }
        }

        // Editors own their keys before grid shortcuts (including Ctrl+Y/K/W).
        // Avoid collecting and sorting every pane just to edit a string.
        if let Some(mc) = self.mission_control.as_mut() {
            if mc.broadcast_mode && key != "enter" {
                self.broadcast_guard.pending = None;
            }
            if mc.broadcast_mode && !matches!(key, "enter" | "escape") {
                if mc.broadcast_input.handle_key(event, cx).is_handled() {
                    cx.notify();
                }
                return true;
            }
            if mc.status_filter == StatusFilter::Detached
                && !mc.filter_focused
                && !event.keystroke.modifiers.control
                && !event.keystroke.modifiers.platform
                && !event.keystroke.modifiers.alt
                && !matches!(key, "/" | "?")
                && event
                    .keystroke
                    .key_char
                    .as_deref()
                    .is_some_and(|c| c.chars().any(|ch| !ch.is_control() && !ch.is_whitespace()))
            {
                mc.filter_focused = true;
            }
            if mc.filter_focused
                && !mc.broadcast_mode
                && !matches!(key, "enter" | "escape" | "tab" | "up" | "down")
                && !matches_shortcut(event, &self.config.keybindings.mission_control)
            {
                match mc.filter.handle_key(event, cx) {
                    TextInputOutcome::TextChanged => {
                        mc.reset_view();
                        cx.notify();
                    }
                    TextInputOutcome::Updated => cx.notify(),
                    TextInputOutcome::Ignored => {}
                }
                return true;
            }
        }

        false
    }
}
