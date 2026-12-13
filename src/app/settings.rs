//! Application settings helpers: UI language synchronization, window opacity, and overlay state.

use gpui::Context;

use crate::config::EddaConfig;
use crate::i18n::{Language, set_current_language};

use super::EddaApp;

pub(super) fn clamp_window_opacity(opacity: f32) -> f32 {
    if opacity.is_finite() {
        opacity.clamp(0.2, 1.0)
    } else {
        1.0
    }
}

impl EddaApp {
    pub(crate) fn language(&self) -> Language {
        self.language
    }

    pub(crate) fn window_opacity(&self) -> f32 {
        clamp_window_opacity(self.config.window.opacity)
    }

    pub(crate) fn set_language(&mut self, lang: Language, cx: &mut Context<Self>) {
        if self.language != lang {
            self.language = lang;
            EddaConfig::save_language(lang);
            self.sync_ui_language();
            cx.notify();
        }
    }

    pub(crate) fn sync_ui_language(&self) {
        set_current_language(self.language);
    }

    pub(crate) fn has_active_overlay(&self) -> bool {
        self.context_menu.is_some()
            || self.search.is_some()
            || self.live_filter.is_some()
            || self.history.is_some()
            || self.palette.is_some()
            || self.diff_modal.is_some()
            || self.mission_control.is_some()
            || self.ssh_overlay.is_some()
            || self.pending_close.is_some()
            || self.renaming.is_some()
    }
}
