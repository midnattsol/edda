use super::*;

impl EddaApp {
    pub fn apply_settings_theme(&mut self, idx: usize, cx: &mut Context<Self>) {
        self.set_theme_index(idx, cx);
    }

    pub fn apply_settings_language(&mut self, lang: Language, cx: &mut Context<Self>) {
        self.set_language(lang, cx);
    }

    pub fn apply_settings_font_family(
        &mut self,
        family: String,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        self.config.font.family = family.clone();
        self.font_family = crate::app::layout::terminal_font(&family, cx);
        self.update_cell_width(cx);
        self.bump_layout_version();
        self.sync_pane_sizes(window);
        self.save_config_debounced(cx);
        cx.notify();
    }

    pub fn apply_settings_ligatures(&mut self, enabled: bool, cx: &mut Context<Self>) {
        self.config.font.ligatures = enabled;
        self.save_config_debounced(cx);
        cx.notify();
    }

    pub fn apply_settings_close_on_exit(&mut self, enabled: bool, cx: &mut Context<Self>) {
        self.config.window.close_on_exit = enabled;
        self.save_config_debounced(cx);
        cx.notify();
    }

    pub fn apply_settings_font_delta(
        &mut self,
        delta_pt: f32,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        self.adjust_font_size(delta_pt, window, cx);
        self.config.font.size = self.font_size;
        self.save_config_debounced(cx);
    }

    pub fn apply_settings_line_height_delta(
        &mut self,
        delta: f32,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        self.config.font.line_height =
            ((self.config.font.line_height + delta) * 100.0).round() / 100.0;
        self.config.font.line_height = self
            .config
            .font
            .line_height
            .clamp(MIN_LINE_HEIGHT, MAX_LINE_HEIGHT);
        self.bump_layout_version();
        self.sync_pane_sizes(window);
        self.save_config_debounced(cx);
        cx.notify();
    }

    pub fn apply_settings_opacity(
        &mut self,
        opacity: f32,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        self.config.window.opacity = clamp_window_opacity(opacity);
        window.set_background_appearance(self.config.window.background_appearance());
        self.save_config_debounced(cx);
        self.sync_titlebar(cx);
        cx.notify();
    }

    pub fn apply_settings_blur(&mut self, enabled: bool, window: &Window, cx: &mut Context<Self>) {
        self.config.window.blur = enabled;
        window.set_background_appearance(self.config.window.background_appearance());
        self.save_config_debounced(cx);
        cx.notify();
    }

    pub fn apply_settings_shell(&mut self, shell: Option<String>, cx: &mut Context<Self>) {
        self.config.terminal.shell = shell;
        self.save_config_debounced(cx);
        cx.notify();
    }

    pub fn apply_settings_cursor_blink(&mut self, mode: CursorBlinkConfig, cx: &mut Context<Self>) {
        self.config.terminal.cursor_blink = mode;
        self.reset_cursor_blink(cx);
        self.save_config_debounced(cx);
        cx.notify();
    }

    pub fn apply_settings_scrollback(&mut self, lines: usize, cx: &mut Context<Self>) {
        self.config.terminal.scrollback_lines = lines;
        let effective = self.config.terminal.effective_scrollback_lines();
        for session in self.panes.values() {
            session.set_scrollback_lines(effective);
        }
        self.save_config_debounced(cx);
        cx.notify();
    }

    pub fn apply_settings_shell_integration(&mut self, enabled: bool, cx: &mut Context<Self>) {
        self.config.terminal.shell_integration = enabled;
        self.save_config_debounced(cx);
        cx.notify();
    }

    pub fn apply_settings_restore_session(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if self.config.window.restore_session && !enabled {
            self.clear_workspace_checkpoint();
        }
        self.config.window.restore_session = enabled;
        self.request_workspace_checkpoint();
        self.save_config_debounced(cx);
        cx.notify();
    }

    pub fn apply_settings_confirm_close(&mut self, enabled: bool, cx: &mut Context<Self>) {
        self.config.window.confirm_close_running = enabled;
        self.save_config_debounced(cx);
        cx.notify();
    }

    pub fn apply_settings_notify_secs(&mut self, secs: u64, cx: &mut Context<Self>) {
        self.config.terminal.notify_long_command_secs = secs;
        self.save_config_debounced(cx);
        cx.notify();
    }

    pub fn apply_settings_control_enabled(&mut self, enabled: bool, cx: &mut Context<Self>) {
        self.config.control.enabled = enabled;
        if enabled && self.control_server.is_none() {
            self.start_control_server(cx);
        } else if !enabled {
            self.control_server = None;
        }
        self.save_config_debounced(cx);
        cx.notify();
    }

    pub fn apply_settings_allow_read(&mut self, scope: ControlScope, cx: &mut Context<Self>) {
        self.config.control.allow_read = scope;
        self.sync_event_access(None);
        self.save_config_debounced(cx);
        cx.notify();
    }

    pub fn apply_settings_allow_send(&mut self, scope: ControlScope, cx: &mut Context<Self>) {
        self.config.control.allow_send = scope;
        self.save_config_debounced(cx);
        cx.notify();
    }

    pub fn apply_settings_allow_spawn(&mut self, enabled: bool, cx: &mut Context<Self>) {
        self.config.control.allow_spawn = enabled;
        self.save_config_debounced(cx);
        cx.notify();
    }
}
