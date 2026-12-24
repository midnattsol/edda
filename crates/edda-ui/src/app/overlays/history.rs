use super::*;

impl EddaApp {
    pub fn open_history(&mut self, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        self.close_overlays(cx);
        self.history_load_gen = self.history_load_gen.wrapping_add(1);
        let req_gen = self.history_load_gen;
        self.history = Some(HistoryOverlayState::loading());
        cx.notify();
        cx.spawn(async move |this, cx| {
            let entries = cx
                .background_executor()
                .spawn(async move { crate::history::load_shell_history() })
                .await;
            let _ = this.update(cx, |app, cx| {
                if app.history_load_gen != req_gen {
                    return;
                }
                if let Some(h) = app.history.as_mut() {
                    h.set_entries(entries);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub fn apply_history_command(
        &mut self,
        cmd: &str,
        execute: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.history = None;
        self.write_paste_or_execute_to_active_targets(
            cmd,
            execute,
            edda::policy::WriteSource::History,
            cx,
        );
        window.focus(&self.focus, cx);
        cx.notify();
    }

    pub(in crate::app) fn handle_history_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.history.is_none() {
            return false;
        }
        let ks = &event.keystroke;
        if ks.modifiers.control && !ks.modifiers.alt && !ks.modifiers.platform {
            match ks.key.as_str() {
                "p" | "k" => {
                    if let Some(st) = self.history.as_mut()
                        && st.move_selection(-1, true)
                    {
                        cx.notify();
                    }
                    return true;
                }
                "n" | "j" | "r" => {
                    if let Some(st) = self.history.as_mut()
                        && st.move_selection(1, true)
                    {
                        cx.notify();
                    }
                    return true;
                }
                "g" => {
                    self.history = None;
                    cx.notify();
                    return true;
                }
                "c" if self
                    .history
                    .as_ref()
                    .is_none_or(|st| st.input.selection_chars().is_none()) =>
                {
                    self.history = None;
                    cx.notify();
                    return true;
                }
                _ => {}
            }
        }

        match ks.key.as_str() {
            "escape" => {
                self.history = None;
                cx.notify();
                return true;
            }
            "up" => {
                if let Some(st) = self.history.as_mut()
                    && st.move_selection(-1, true)
                {
                    cx.notify();
                }
                return true;
            }
            "down" => {
                if let Some(st) = self.history.as_mut()
                    && st.move_selection(1, true)
                {
                    cx.notify();
                }
                return true;
            }
            "pageup" => {
                if let Some(st) = self.history.as_mut()
                    && st.move_selection(-8, false)
                {
                    cx.notify();
                }
                return true;
            }
            "pagedown" => {
                if let Some(st) = self.history.as_mut()
                    && st.move_selection(8, false)
                {
                    cx.notify();
                }
                return true;
            }
            "enter" | "tab" => {
                let execute = ks.key == "enter" && ks.modifiers.control;
                let cmd = self
                    .history
                    .as_ref()
                    .and_then(|st| st.selected_command().map(str::to_owned));
                if let Some(cmd) = cmd {
                    self.apply_history_command(&cmd, execute, window, cx);
                } else {
                    self.history = None;
                    cx.notify();
                }
                return true;
            }
            _ => {}
        }

        if let Some(st) = self.history.as_mut() {
            match st.input.handle_key(event, cx) {
                TextInputOutcome::TextChanged => {
                    st.refilter();
                    cx.notify();
                }
                TextInputOutcome::Updated => {
                    cx.notify();
                }
                TextInputOutcome::Ignored => {}
            }
        }
        true
    }
}
