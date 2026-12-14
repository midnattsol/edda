//! Application settings helpers: UI language synchronization, window opacity, overlay state,
//! and live-applying mutations from the interactive Settings modal (`Ctrl+,` / `Cmd+,`).

use gpui::{Context, KeyDownEvent, Window, WindowBackgroundAppearance};

use crate::config::{
    ControlScope, CursorBlinkConfig, EddaConfig, MAX_LINE_HEIGHT, MAX_WINDOW_OPACITY,
    MIN_LINE_HEIGHT, MIN_WINDOW_OPACITY,
};
use crate::i18n::Language;
use crate::theme::THEMES;
use crate::ui::settings::{
    CONTROL_SCOPE_OPTIONS, CURSOR_BLINK_OPTIONS, NOTIFY_SECS_OPTIONS, OPACITY_STOPS,
    SCROLLBACK_OPTIONS, SettingsDropdown, SettingsOverlayState,
};

use super::EddaApp;

pub(super) fn clamp_window_opacity(opacity: f32) -> f32 {
    if opacity.is_finite() {
        opacity.clamp(MIN_WINDOW_OPACITY, MAX_WINDOW_OPACITY)
    } else {
        MAX_WINDOW_OPACITY
    }
}

/// Collects installed monospace / developer fonts from GPUI's text system, always including `current`.
pub(super) fn collect_monospace_fonts(current: &str, cx: &gpui::App) -> Vec<String> {
    let mut fonts: Vec<String> = cx
        .text_system()
        .all_font_names()
        .into_iter()
        .filter(|name| {
            let lower = name.to_ascii_lowercase();
            lower.contains("mono")
                || lower.contains("code")
                || lower.contains("nerd")
                || lower.contains(" nf")
                || lower.ends_with("nf")
                || lower.contains("consola")
                || lower.contains("menlo")
                || lower.contains("meslo")
                || lower.contains("hack")
                || lower.contains("iosevka")
                || lower.contains("inconsolata")
                || lower.contains("courier")
                || lower.contains("fira")
                || lower.contains("cascadia")
                || lower.contains("jetbrains")
                || lower.contains("victor")
                || lower.contains("geist")
                || lower.contains("sf mono")
                || lower.contains("ubuntu")
        })
        .collect();
    if !current.is_empty() && !fonts.iter().any(|f| f == current) {
        fonts.push(current.to_owned());
    }
    fonts.sort_by_key(|f| f.to_ascii_lowercase());
    fonts.dedup();
    fonts
}

impl EddaApp {
    pub(crate) fn language(&self) -> Language {
        self.language
    }

    pub(crate) fn window_opacity(&self) -> f32 {
        clamp_window_opacity(self.config.window.opacity)
    }

    pub(crate) fn flush_pending_config_save(&mut self) {
        self.config_save_task = None;
        self.config_save_gen = self.config_save_gen.wrapping_add(1);
        if self.config_dirty {
            self.config.save();
            self.config_dirty = false;
        }
    }

    pub(crate) fn discard_pending_config_save(&mut self) {
        self.config_save_task = None;
        self.config_save_gen = self.config_save_gen.wrapping_add(1);
        self.config_dirty = false;
    }

    pub(crate) fn save_config_debounced(&mut self, cx: &mut Context<Self>) {
        self.config_dirty = true;
        self.config_save_gen = self.config_save_gen.wrapping_add(1);
        let req_gen = self.config_save_gen;
        let cfg = self.config.clone();
        self.config_save_task = Some(cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(std::time::Duration::from_millis(200))
                .await;
            cx.background_executor()
                .spawn(async move {
                    cfg.save();
                })
                .await;
            let _ = this.update(cx, |app, _| {
                if app.config_save_gen == req_gen {
                    app.config_dirty = false;
                }
            });
        }));
    }

    pub(crate) fn set_language(&mut self, lang: Language, cx: &mut Context<Self>) {
        if self.language != lang {
            self.language = lang;
            self.config.language = lang;
            self.save_config_debounced(cx);
            cx.notify();
        }
    }

    pub(crate) fn has_active_overlay(&self) -> bool {
        self.context_menu.is_some()
            || self.search.is_some()
            || self.live_filter.is_some()
            || self.history.is_some()
            || self.palette.is_some()
            || self.diff_modal.is_some()
            || self.mission_control.is_some()
            || self.settings_overlay.is_some()
            || self.ssh_overlay.is_some()
            || self.pending_close.is_some()
            || self.renaming.is_some()
    }

    pub fn toggle_settings(&mut self, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        if self.settings_overlay.is_some() {
            self.settings_overlay = None;
        } else {
            self.close_overlays(cx);
            if self.available_fonts.is_empty() {
                self.available_fonts = collect_monospace_fonts(&self.config.font.family, cx);
            }
            self.settings_overlay = Some(SettingsOverlayState::default());
        }
        cx.notify();
    }

    pub(super) fn handle_settings_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.settings_overlay.is_none() {
            return false;
        }
        let open_dd = self.settings_overlay.and_then(|st| st.open_dropdown);
        match event.keystroke.key.as_str() {
            "escape" => {
                if let Some(st) = self.settings_overlay.as_mut()
                    && st.open_dropdown.take().is_some()
                {
                    cx.notify();
                    return true;
                }
                self.settings_overlay = None;
                window.focus(&self.focus, cx);
                cx.notify();
            }
            "enter" if open_dd.is_some() => {
                if let Some(st) = self.settings_overlay.as_mut() {
                    st.open_dropdown = None;
                    cx.notify();
                }
            }
            "up" | "down" if open_dd.is_some() => {
                let forward = event.keystroke.key.as_str() == "down";
                if let Some(dd) = open_dd {
                    match dd {
                        SettingsDropdown::Theme => {
                            let cur = THEMES
                                .iter()
                                .position(|th| th.id == self.theme().id)
                                .unwrap_or(0);
                            let next = if forward {
                                (cur + 1) % THEMES.len()
                            } else {
                                (cur + THEMES.len() - 1) % THEMES.len()
                            };
                            self.apply_settings_theme(next, cx);
                        }
                        SettingsDropdown::Language => {
                            let next = match self.language {
                                Language::Es => Language::En,
                                Language::En => Language::Es,
                            };
                            self.apply_settings_language(next, cx);
                        }
                        SettingsDropdown::FontFamily => {
                            if !self.available_fonts.is_empty() {
                                let cur = self
                                    .available_fonts
                                    .iter()
                                    .position(|f| f == &self.config.font.family)
                                    .unwrap_or(0);
                                let next = if forward {
                                    (cur + 1) % self.available_fonts.len()
                                } else {
                                    (cur + self.available_fonts.len() - 1)
                                        % self.available_fonts.len()
                                };
                                let family = self.available_fonts[next].clone();
                                self.apply_settings_font_family(family, window, cx);
                            }
                        }
                        SettingsDropdown::Opacity => {
                            let cur_pct = (self.window_opacity() * 100.0).round() as u32;
                            let idx = OPACITY_STOPS.iter().position(|&p| p == cur_pct).unwrap_or(0);
                            let next = if forward { (idx + 1).min(OPACITY_STOPS.len() - 1) } else { idx.saturating_sub(1) };
                            self.apply_settings_opacity(OPACITY_STOPS[next] as f32 / 100.0, window, cx);
                        }
                        SettingsDropdown::Shell => {
                            let is_en = self.language == Language::En;
                            let opts = crate::ui::settings::shell_profile_options(is_en);
                            if !opts.is_empty() {
                                let cur = opts
                                    .iter()
                                    .position(|(spec, _)| spec.as_deref() == self.config.terminal.shell.as_deref())
                                    .unwrap_or(0);
                                let next = if forward {
                                    (cur + 1) % opts.len()
                                } else {
                                    (cur + opts.len() - 1) % opts.len()
                                };
                                self.apply_settings_shell(opts[next].0.clone(), cx);
                            }
                        }
                        SettingsDropdown::CursorBlink => {
                            let cur = CURSOR_BLINK_OPTIONS.iter().position(|&m| m == self.config.terminal.cursor_blink).unwrap_or(0);
                            let next = if forward { (cur + 1) % CURSOR_BLINK_OPTIONS.len() } else { (cur + CURSOR_BLINK_OPTIONS.len() - 1) % CURSOR_BLINK_OPTIONS.len() };
                            self.apply_settings_cursor_blink(CURSOR_BLINK_OPTIONS[next], cx);
                        }
                        SettingsDropdown::Scrollback => {
                            let cur = SCROLLBACK_OPTIONS.iter().position(|&n| n == self.config.terminal.scrollback_lines).unwrap_or(1);
                            let next = if forward { (cur + 1).min(SCROLLBACK_OPTIONS.len() - 1) } else { cur.saturating_sub(1) };
                            self.apply_settings_scrollback(SCROLLBACK_OPTIONS[next], cx);
                        }
                        SettingsDropdown::NotifyLongCommand => {
                            let cur = NOTIFY_SECS_OPTIONS.iter().position(|&s| s == self.config.terminal.notify_long_command_secs).unwrap_or(0);
                            let next = if forward { (cur + 1).min(NOTIFY_SECS_OPTIONS.len() - 1) } else { cur.saturating_sub(1) };
                            self.apply_settings_notify_secs(NOTIFY_SECS_OPTIONS[next], cx);
                        }
                        SettingsDropdown::AllowRead | SettingsDropdown::AllowSend => {
                            let cur_val = if dd == SettingsDropdown::AllowRead { self.config.control.allow_read } else { self.config.control.allow_send };
                            let cur = CONTROL_SCOPE_OPTIONS.iter().position(|&s| s == cur_val).unwrap_or(1);
                            let next = if forward { (cur + 1) % CONTROL_SCOPE_OPTIONS.len() } else { (cur + CONTROL_SCOPE_OPTIONS.len() - 1) % CONTROL_SCOPE_OPTIONS.len() };
                            if dd == SettingsDropdown::AllowRead {
                                self.apply_settings_allow_read(CONTROL_SCOPE_OPTIONS[next], cx);
                            } else {
                                self.apply_settings_allow_send(CONTROL_SCOPE_OPTIONS[next], cx);
                            }
                        }
                    }
                }
            }
            "tab" => {
                if let Some(st) = self.settings_overlay.as_mut() {
                    st.active_tab = if event.keystroke.modifiers.shift {
                        st.active_tab.prev()
                    } else {
                        st.active_tab.next()
                    };
                    st.open_dropdown = None;
                    cx.notify();
                }
            }
            "up" => {
                if let Some(st) = self.settings_overlay.as_mut() {
                    st.active_tab = st.active_tab.prev();
                    st.open_dropdown = None;
                    cx.notify();
                }
            }
            "down" => {
                if let Some(st) = self.settings_overlay.as_mut() {
                    st.active_tab = st.active_tab.next();
                    st.open_dropdown = None;
                    cx.notify();
                }
            }
            _ => {}
        }
        true
    }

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
        self.font_family = family.into();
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
        self.config.font.line_height =
            self.config.font.line_height.clamp(MIN_LINE_HEIGHT, MAX_LINE_HEIGHT);
        self.bump_layout_version();
        self.sync_pane_sizes(window);
        self.save_config_debounced(cx);
        cx.notify();
    }

    pub(crate) fn window_background_appearance(&self) -> WindowBackgroundAppearance {
        if self.window_opacity() < 1.0 {
            if self.config.window.blur {
                WindowBackgroundAppearance::Blurred
            } else {
                WindowBackgroundAppearance::Transparent
            }
        } else {
            WindowBackgroundAppearance::Opaque
        }
    }

    pub fn apply_settings_opacity(
        &mut self,
        opacity: f32,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        self.config.window.opacity = clamp_window_opacity(opacity);
        window.set_background_appearance(self.window_background_appearance());
        self.save_config_debounced(cx);
        cx.notify();
    }

    pub fn apply_settings_blur(
        &mut self,
        enabled: bool,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        self.config.window.blur = enabled;
        window.set_background_appearance(self.window_background_appearance());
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
        self.config.window.restore_session = enabled;
        self.save_config_debounced(cx);
        cx.notify();
    }

    pub fn apply_settings_persist_sessions(&mut self, enabled: bool, cx: &mut Context<Self>) {
        self.config.window.persist_sessions = enabled;
        self.save_config_debounced(cx);
        self.refresh_detached_sessions(cx);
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

    pub fn open_config_file_in_editor(&mut self, cx: &mut Context<Self>) {
        let Some(path) = EddaConfig::config_path() else {
            return;
        };
        self.flush_pending_config_save();
        if !path.exists() {
            self.config.save();
        }
        crate::platform::open_url(&path.to_string_lossy());
        let msg = match self.language {
            Language::En => format!("Opened {}", path.display()),
            Language::Es => format!("Abriendo {}", path.display()),
        };
        self.show_toast(msg, cx);
    }

    pub(super) fn spawn_update_check(&self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(crate::update::STARTUP_DELAY)
                .await;
            let newer = cx
                .background_executor()
                .spawn(async { crate::update::check_for_newer_release_blocking() })
                .await;
            if let Some(tag) = newer {
                let _ = this.update(cx, |app, cx| {
                    let msg = match app.language {
                        Language::En => format!("Update available: {tag}"),
                        Language::Es => format!("Nueva versión disponible: {tag}"),
                    };
                    app.show_toast(msg, cx);
                });
            }
        })
        .detach();
    }
}
