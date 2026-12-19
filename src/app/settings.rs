//! Application settings helpers: UI language synchronization, window opacity, overlay state,
//! and live-applying mutations from the interactive Settings modal (`Ctrl+,` / `Cmd+,`).

use gpui::{Context, KeyDownEvent, Window, WindowBackgroundAppearance};

use crate::config::{
    ControlScope, CursorBlinkConfig, EddaConfig, MAX_LINE_HEIGHT, MAX_WINDOW_OPACITY,
    MIN_LINE_HEIGHT, MIN_WINDOW_OPACITY, RightClick, SessionPersistence,
};
use crate::i18n::Language;
use crate::theme::THEMES;
use crate::ui::settings::{
    CONTROL_SCOPE_OPTIONS, CURSOR_BLINK_OPTIONS, NOTIFY_SECS_OPTIONS, OPACITY_STOPS,
    SCROLLBACK_OPTIONS, SettingsDropdown, SettingsOverlayState,
};

use super::EddaApp;

impl crate::config::WindowConfig {
    pub(crate) fn blur_supported() -> bool {
        #[cfg(target_os = "linux")]
        {
            gpui_linux::background_blur_available()
        }
        #[cfg(not(target_os = "linux"))]
        {
            cfg!(any(target_os = "macos", target_os = "windows"))
        }
    }

    pub(crate) fn background_appearance(&self) -> WindowBackgroundAppearance {
        self.appearance_for(Self::blur_supported())
    }

    fn appearance_for(&self, supported: bool) -> WindowBackgroundAppearance {
        if clamp_window_opacity(self.opacity) >= 1.0 {
            WindowBackgroundAppearance::Opaque
        } else if supported && self.blur {
            WindowBackgroundAppearance::Blurred
        } else {
            WindowBackgroundAppearance::Transparent
        }
    }
}

#[test]
fn blur_requires_a_translucent_window_and_compositor_support() {
    use WindowBackgroundAppearance::*;
    let mut config = crate::config::WindowConfig {
        blur: true,
        ..Default::default()
    };
    assert_eq!(config.appearance_for(true), Opaque);
    config.opacity = 0.85;
    assert_eq!(config.appearance_for(false), Transparent);
    assert_eq!(config.appearance_for(true), Blurred);
    config.blur = false;
    assert_eq!(config.appearance_for(true), Transparent);
}

pub(super) fn apply_dropdown_config_choice(
    config: &mut EddaConfig,
    kind: SettingsDropdown,
    idx: usize,
) -> bool {
    match kind {
        SettingsDropdown::Theme => {
            if let Some(theme) = THEMES.get(idx) {
                config.theme = theme.id.to_owned();
                true
            } else {
                false
            }
        }
        SettingsDropdown::Language => {
            if let Some(&lang) = [Language::Es, Language::En].get(idx) {
                config.language = lang;
                true
            } else {
                false
            }
        }
        SettingsDropdown::Opacity => {
            if let Some(&stop) = OPACITY_STOPS.get(idx) {
                config.window.opacity = clamp_window_opacity(stop as f32 / 100.);
                true
            } else {
                false
            }
        }
        SettingsDropdown::Persistence => {
            if let Some(&mode) = SessionPersistence::OPTIONS.get(idx) {
                config.window.persist_sessions = mode;
                true
            } else {
                false
            }
        }
        SettingsDropdown::RightClick => {
            if let Some(&mode) = RightClick::OPTIONS.get(idx) {
                config.terminal.right_click = mode;
                true
            } else {
                false
            }
        }
        SettingsDropdown::CursorBlink => {
            if let Some(&mode) = CURSOR_BLINK_OPTIONS.get(idx) {
                config.terminal.cursor_blink = mode;
                true
            } else {
                false
            }
        }
        SettingsDropdown::Scrollback => {
            if let Some(&lines) = SCROLLBACK_OPTIONS.get(idx) {
                config.terminal.scrollback_lines = lines;
                true
            } else {
                false
            }
        }
        SettingsDropdown::NotifyLongCommand => {
            if let Some(&secs) = NOTIFY_SECS_OPTIONS.get(idx) {
                config.terminal.notify_long_command_secs = secs;
                true
            } else {
                false
            }
        }
        SettingsDropdown::AllowRead => {
            if let Some(&scope) = CONTROL_SCOPE_OPTIONS.get(idx) {
                config.control.allow_read = scope;
                true
            } else {
                false
            }
        }
        SettingsDropdown::AllowSend => {
            if let Some(&scope) = CONTROL_SCOPE_OPTIONS.get(idx) {
                config.control.allow_send = scope;
                true
            } else {
                false
            }
        }
        SettingsDropdown::FontFamily | SettingsDropdown::Shell | SettingsDropdown::Security(_) => {
            false
        }
    }
}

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
            #[cfg(target_os = "macos")]
            super::mac_menu::refresh(lang, cx);
            self.save_config_debounced(cx);
            self.sync_titlebar(cx);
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
            || self.pending_protection_confirm.is_some()
            || self.renaming.is_some()
    }

    pub fn toggle_settings(&mut self, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        if let Some(st) = &self.settings_overlay {
            if st.is_saving() {
                return;
            }
            self.settings_overlay = None;
        } else {
            self.close_overlays(cx);
            if self.available_fonts.is_empty() {
                self.available_fonts = collect_monospace_fonts(&self.font_family, cx);
            }
            self.settings_overlay = Some(SettingsOverlayState::default());
        }
        self.sync_titlebar(cx);
        cx.notify();
    }

    pub fn open_settings_dropdown(&mut self, kind: SettingsDropdown, cx: &mut Context<Self>) {
        let (index, _) = self.dropdown_position(kind);
        if let Some(st) = &mut self.settings_overlay {
            st.open_dropdown = (st.open_dropdown != Some(kind)).then_some(kind);
            st.highlighted = index;
            st.option_scroll = gpui::ScrollHandle::new();
            st.option_scroll.scroll_to_item(index);
            cx.notify();
        }
    }

    fn dropdown_position(&self, kind: SettingsDropdown) -> (usize, usize) {
        fn pos<T: PartialEq>(list: &[T], value: &T) -> (usize, usize) {
            (
                list.iter().position(|v| v == value).unwrap_or(0),
                list.len(),
            )
        }
        let terminal = &self.config.terminal;
        match kind {
            SettingsDropdown::Security(menu) => menu.position(&self.config.security),
            SettingsDropdown::Theme => (
                crate::theme::Theme::index_by_name(self.theme().id),
                THEMES.len(),
            ),
            SettingsDropdown::Language => (usize::from(self.language == Language::En), 2),
            SettingsDropdown::FontFamily => {
                pos(&self.available_fonts, &self.font_family.to_string())
            }
            SettingsDropdown::Opacity => pos(
                &OPACITY_STOPS,
                &((self.window_opacity() * 100.).round() as u32),
            ),
            SettingsDropdown::Shell => {
                let opts =
                    crate::ui::settings::shell_profile_options(self.language == Language::En);
                (
                    opts.iter()
                        .position(|(spec, _)| spec == &terminal.shell)
                        .unwrap_or(0),
                    opts.len(),
                )
            }
            SettingsDropdown::Persistence => pos(
                &SessionPersistence::OPTIONS,
                &self.config.window.persist_sessions,
            ),
            SettingsDropdown::RightClick => pos(&RightClick::OPTIONS, &terminal.right_click),
            SettingsDropdown::CursorBlink => pos(&CURSOR_BLINK_OPTIONS, &terminal.cursor_blink),
            SettingsDropdown::Scrollback => pos(&SCROLLBACK_OPTIONS, &terminal.scrollback_lines),
            SettingsDropdown::NotifyLongCommand => {
                pos(&NOTIFY_SECS_OPTIONS, &terminal.notify_long_command_secs)
            }
            SettingsDropdown::AllowRead => {
                pos(&CONTROL_SCOPE_OPTIONS, &self.config.control.allow_read)
            }
            SettingsDropdown::AllowSend => {
                pos(&CONTROL_SCOPE_OPTIONS, &self.config.control.allow_send)
            }
        }
    }

    pub fn choose_settings_option(
        &mut self,
        kind: SettingsDropdown,
        idx: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(st) = &mut self.settings_overlay else {
            return;
        };
        if st.open_dropdown != Some(kind) {
            return;
        }
        st.open_dropdown = None;
        match kind {
            SettingsDropdown::Security(menu) => menu.choose(idx, self, cx),
            SettingsDropdown::Theme => self.apply_settings_theme(idx, cx),
            SettingsDropdown::Language => {
                if let Some(&lang) = [Language::Es, Language::En].get(idx) {
                    self.apply_settings_language(lang, cx);
                }
            }
            SettingsDropdown::FontFamily => {
                if let Some(f) = self.available_fonts.get(idx) {
                    self.apply_settings_font_family(f.clone(), window, cx);
                }
            }
            SettingsDropdown::Opacity => {
                if let Some(&stop) = OPACITY_STOPS.get(idx) {
                    self.apply_settings_opacity(stop as f32 / 100., window, cx);
                }
            }
            SettingsDropdown::Shell => {
                let opts =
                    crate::ui::settings::shell_profile_options(self.language == Language::En);
                if let Some((spec, _)) = opts.get(idx) {
                    self.apply_settings_shell(spec.clone(), cx);
                }
            }
            SettingsDropdown::Persistence => {
                if apply_dropdown_config_choice(&mut self.config, kind, idx) {
                    self.save_config_debounced(cx);
                    self.sync_titlebar(cx);
                    cx.notify();
                }
            }
            SettingsDropdown::RightClick => {
                if let Some(&mode) = RightClick::OPTIONS.get(idx) {
                    self.config.terminal.right_click = mode;
                    self.save_config_debounced(cx);
                    cx.notify();
                }
            }
            SettingsDropdown::CursorBlink => {
                if let Some(&mode) = CURSOR_BLINK_OPTIONS.get(idx) {
                    self.apply_settings_cursor_blink(mode, cx);
                }
            }
            SettingsDropdown::Scrollback => {
                if let Some(&lines) = SCROLLBACK_OPTIONS.get(idx) {
                    self.apply_settings_scrollback(lines, cx);
                }
            }
            SettingsDropdown::NotifyLongCommand => {
                if let Some(&secs) = NOTIFY_SECS_OPTIONS.get(idx) {
                    self.apply_settings_notify_secs(secs, cx);
                }
            }
            SettingsDropdown::AllowRead => {
                if let Some(&scope) = CONTROL_SCOPE_OPTIONS.get(idx) {
                    self.apply_settings_allow_read(scope, cx);
                }
            }
            SettingsDropdown::AllowSend => {
                if let Some(&scope) = CONTROL_SCOPE_OPTIONS.get(idx) {
                    self.apply_settings_allow_send(scope, cx);
                }
            }
        }
        cx.notify();
    }

    pub(super) fn handle_settings_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if crate::ui::settings::profiles::handle_key(self, event, cx) {
            return true;
        }
        let Some(st) = &self.settings_overlay else {
            return false;
        };
        let key = event.keystroke.key.as_str();
        if let Some(kind) = st.open_dropdown {
            let count = self.dropdown_position(kind).1;
            let Some(st) = self.settings_overlay.as_mut() else {
                return true;
            };
            match key {
                "escape" | "tab" => st.open_dropdown = None,
                "enter" | "space" if count > 0 => {
                    let idx = st.highlighted.min(count - 1);
                    // Do not let the key release reopen the trigger.
                    window.focus(&self.focus, cx);
                    self.choose_settings_option(kind, idx, window, cx);
                }
                "up" | "down" | "home" | "end" if count > 0 => {
                    st.highlighted = match key {
                        "home" => 0,
                        "end" => count - 1,
                        "up" => (st.highlighted + count - 1) % count,
                        _ => (st.highlighted + 1) % count,
                    };
                    st.option_scroll.scroll_to_item(st.highlighted);
                }
                _ => {}
            }
            cx.notify();
            return true;
        }
        match key {
            "escape" => {
                self.settings_overlay = None;
                window.focus(&self.focus, cx);
                self.sync_titlebar(cx);
                cx.notify();
            }
            "tab" => {
                if event.keystroke.modifiers.shift {
                    window.focus_prev(cx);
                } else {
                    window.focus_next(cx);
                }
                crate::ui::ds::surface::follow_focus(&st.page_scroll.handle, window, cx);
            }
            "pageup" | "pagedown" => {
                let mut offset = st.page_scroll.handle.offset();
                let delta = st.page_scroll.handle.bounds().size.height * 0.8;
                offset.y += if key == "pageup" { delta } else { -delta };
                st.page_scroll.handle.set_offset(offset);
                cx.notify();
            }
            "up" | "down" => {
                let Some(st) = self.settings_overlay.as_mut() else {
                    return true;
                };
                st.active_tab = if key == "up" {
                    st.active_tab.prev()
                } else {
                    st.active_tab.next()
                };
                st.nav_scroll.handle.scroll_to_item(st.active_tab as usize);
                st.page_scroll.handle.set_offset(Default::default());
                window.focus(&self.focus, cx);
                cx.notify();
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
        self.font_family = super::layout::terminal_font(&family, cx);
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
        self.config.window.restore_session = enabled;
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

    pub fn open_config_file_in_editor(&mut self, cx: &mut Context<Self>) {
        let Some(path) = EddaConfig::config_path() else {
            return;
        };
        self.flush_pending_config_save();
        if !path.exists() {
            self.config.save();
        }
        cx.open_with_system(&path);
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
