//! Keyboard navigation and command routing inside Mission Control.

use gpui::{Context, KeyDownEvent, Window};

use crate::config::matches_shortcut;
use crate::keys::{KittyKeyboardFlags, key_event_to_bytes_for_mode};
use crate::pane::PaneId;
use crate::pty::PtySession;
use crate::ui::mission_control::{StatusFilter, collect_mission_cards_with_counts};
use crate::ui::text_input::TextInputOutcome;

use super::EddaApp;

mod editors;

mod overlays;

impl EddaApp {
    pub(super) fn handle_mission_control_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.mission_control.is_none() {
            return false;
        }

        let key = event.keystroke.key.as_str();
        if self.coordination_key(event, cx) {
            return true;
        }
        if self.dismiss_mission_overlay(event, cx) {
            return true;
        }

        if self.handle_mission_editor_key(event, window, cx) {
            return true;
        }

        let t = self.theme();
        let (cards, _) = match self.mission_control.as_ref() {
            Some(mc) => collect_mission_cards_with_counts(self, mc, t),
            None => return false,
        };
        let total = cards.len();

        let in_broadcast = self
            .mission_control
            .as_ref()
            .is_some_and(|mc| mc.broadcast_mode);
        if in_broadcast {
            if key == "enter" && event.is_held {
                return true;
            }
            if key == "enter" {
                let all_panes: Vec<PaneId> = cards.iter().map(|card| card.pane_id).collect();
                let targets: Vec<PaneId> = all_panes
                    .iter()
                    .copied()
                    .filter(|&id| self.is_mc_broadcast_pane_eligible(id, &all_panes))
                    .collect();
                if let Some(mc) = self.mission_control.as_mut()
                    && (targets.is_empty() || mc.targets_changed(&targets))
                {
                    self.broadcast_guard.pending = None;
                    mc.broadcast_targets = targets;
                    let message = if self.language() == crate::i18n::Language::En {
                        "Recipients changed. Review them before sending again."
                    } else {
                        "Los destinatarios cambiaron. Revísalos antes de volver a enviar."
                    };
                    self.show_toast(message.to_owned(), cx);
                    return true;
                }
                if !self.confirm_broadcast(None, targets, cx) {
                    return true;
                }
            }
            match key {
                "escape" => {
                    if let Some(mc) = self.mission_control.as_mut() {
                        mc.broadcast_mode = false;
                        mc.broadcast_input.clear();
                    }
                    self.revoke_mc_broadcast_protected_opt_in(cx);
                    cx.notify();
                    return true;
                }
                "enter" => {
                    let all_targets: Vec<PaneId> = cards.iter().map(|card| card.pane_id).collect();
                    let raw_text = self
                        .mission_control
                        .as_mut()
                        .map(|mc| {
                            mc.broadcast_mode = false;
                            std::mem::take(&mut mc.broadcast_input.text)
                        })
                        .unwrap_or_default();
                    if let Some(mc) = self.mission_control.as_mut() {
                        mc.broadcast_input.clear();
                    }
                    let _ = self.mc_broadcast_write(all_targets, raw_text, cx);
                    return true;
                }
                _ => return true,
            }
        }

        if matches_shortcut(event, &self.config.keybindings.mission_control) {
            self.mission_control = None;
            self.sync_titlebar(cx);
            window.focus(&self.focus, cx);
            cx.notify();
            return true;
        }

        if key == "escape" {
            if let Some(mc) = self.mission_control.as_mut() {
                if mc.card_menu.take().is_some() {
                    cx.notify();
                    return true;
                }
                if mc.filter_focused {
                    mc.filter_focused = false;
                    if mc.filter.clear() {
                        mc.reset_view();
                    }
                    cx.notify();
                    return true;
                }
            }
            self.mission_control = None;
            self.sync_titlebar(cx);
            window.focus(&self.focus, cx);
            cx.notify();
            return true;
        }

        let filter_focused = self
            .mission_control
            .as_ref()
            .is_some_and(|mc| mc.filter_focused);

        let is_detached_view = self
            .mission_control
            .as_ref()
            .is_some_and(|mc| mc.status_filter == StatusFilter::Detached);
        if !is_detached_view
            && !filter_focused
            && matches_shortcut(event, &self.config.keybindings.copy)
        {
            if !event.is_held
                && let Some(mc) = &self.mission_control
                && let Some(card) = cards.get(mc.selected)
            {
                self.copy_plain_text(card.pane_id, cx);
            }
            return true;
        }
        if is_detached_view
            && !event.keystroke.modifiers.alt
            && !event.keystroke.modifiers.control
            && !event.keystroke.modifiers.platform
        {
            let filter_q = self
                .mission_control
                .as_ref()
                .map(|mc| mc.filter.text.as_str())
                .unwrap_or("");
            let det_ids: Vec<u64> = crate::ui::mission_control::filter_detached_sessions(
                &self.detached_sessions,
                filter_q,
            )
            .into_iter()
            .map(|d| d.daemon_pane_id)
            .collect();
            let det_len = det_ids.len();
            match key {
                "up" | "down" | "tab" | "left" | "right" | "home" | "end" | "pageup"
                | "pagedown" => {
                    if det_len > 0
                        && let Some(mc) = self.mission_control.as_mut()
                    {
                        let last = det_len - 1;
                        let current = mc.selected.min(last);
                        let (cols, rows) = mc.grid(det_len);
                        let page = cols * rows;
                        mc.selected = match key {
                            "home" => 0,
                            "end" => last,
                            "pageup" => current.saturating_sub(page),
                            "pagedown" => (current + page).min(last),
                            "up" => current.saturating_sub(cols),
                            "down" => (current + cols).min(last),
                            "left" => current.saturating_sub(1),
                            "tab" if event.keystroke.modifiers.shift => current.saturating_sub(1),
                            _ => (current + 1).min(last),
                        };
                        mc.clamp_selection(det_len);
                        cx.notify();
                    }
                    return true;
                }
                "enter" => {
                    if det_len > 0 {
                        let sel = self
                            .mission_control
                            .as_ref()
                            .map_or(0, |mc| mc.selected.min(det_len - 1));
                        let daemon_id = det_ids[sel];
                        self.reattach_detached_session(daemon_id, window, cx);
                    }
                    return true;
                }
                "backspace" | "delete" if !filter_focused => {
                    if det_len > 0 {
                        let sel = self
                            .mission_control
                            .as_ref()
                            .map_or(0, |mc| mc.selected.min(det_len - 1));
                        let daemon_id = det_ids[sel];
                        self.request_terminate_detached(Some(daemon_id), cx);
                    }
                    return true;
                }
                _ => {}
            }
        }

        let cols = self
            .mission_control
            .as_ref()
            .map_or(1, |mc| mc.grid(total).0) as isize;
        if !is_detached_view {
            match key {
                "pageup" | "pagedown" if !filter_focused => {
                    if let Some(mc) = self.mission_control.as_mut() {
                        let rows = mc.grid(total).1 as isize;
                        if mc.scroll_rows(if key == "pageup" { -rows } else { rows }, total) {
                            cx.notify();
                        }
                    }
                    return true;
                }
                "left" if !filter_focused => {
                    if let Some(mc) = self.mission_control.as_mut()
                        && mc.move_selection(-1, total)
                    {
                        cx.notify();
                    }
                    return true;
                }
                "right" if !filter_focused => {
                    if let Some(mc) = self.mission_control.as_mut()
                        && mc.move_selection(1, total)
                    {
                        cx.notify();
                    }
                    return true;
                }
                "tab" => {
                    let delta = if event.keystroke.modifiers.shift {
                        -1
                    } else {
                        1
                    };
                    if let Some(mc) = self.mission_control.as_mut()
                        && mc.move_selection(delta, total)
                    {
                        cx.notify();
                    }
                    return true;
                }
                "up" => {
                    if let Some(mc) = self.mission_control.as_mut()
                        && mc.move_selection(-cols, total)
                    {
                        cx.notify();
                    }
                    return true;
                }
                "down" => {
                    if let Some(mc) = self.mission_control.as_mut()
                        && mc.move_selection(cols, total)
                    {
                        cx.notify();
                    }
                    return true;
                }
                "enter" => {
                    let sel = self.mission_control.as_ref().map_or(0, |mc| mc.selected);
                    if let Some(card) = cards.get(sel) {
                        let tab_idx = card.tab_idx;
                        let pane_id = card.pane_id;
                        self.mission_control = None;
                        self.focus_tab_and_pane(tab_idx, pane_id, window, cx);
                    }
                    return true;
                }
                _ => {}
            }
        }

        // Alt+0..7 quick status filters inside Mission Control (skipped while typing in filter
        // so macOS Option+1..4 can type '|', '@', '#', '~').
        if !filter_focused
            && event.keystroke.modifiers.alt
            && !event.keystroke.modifiers.control
            && !event.keystroke.modifiers.platform
            && !event.prefer_character_input
        {
            let target = match key {
                "0" => Some(StatusFilter::All),
                "1" => Some(StatusFilter::Working),
                "2" => Some(StatusFilter::NeedsInput),
                "3" => Some(StatusFilter::Failed),
                "4" => Some(StatusFilter::Done),
                "5" => Some(StatusFilter::Shared),
                "6" => Some(StatusFilter::Proposals),
                "7" => Some(StatusFilter::Detached),
                _ => None,
            };
            if let Some(sf) = target {
                let mut need_detached_refresh = false;
                if let Some(mc) = self.mission_control.as_mut() {
                    if sf == StatusFilter::All {
                        mc.status_filter = StatusFilter::All;
                    } else {
                        mc.status_filter.toggle(sf);
                    }
                    need_detached_refresh = mc.status_filter == StatusFilter::Detached;
                    mc.reset_view();
                    cx.notify();
                }
                if need_detached_refresh {
                    self.refresh_detached_sessions(cx);
                }
                return true;
            }
        }

        // Grid-mode single-key shortcuts (only when filter input is NOT focused).
        if !filter_focused
            && !event.keystroke.modifiers.control
            && !event.keystroke.modifiers.alt
            && !event.keystroke.modifiers.platform
        {
            let key_char = event.keystroke.key_char.as_deref();
            if key == "?" || key_char == Some("?") {
                if let Some(mc) = self.mission_control.as_mut() {
                    mc.show_shortcuts = !mc.show_shortcuts;
                    cx.notify();
                }
                return true;
            }
            if key == "/" || key_char == Some("/") {
                if let Some(mc) = self.mission_control.as_mut() {
                    mc.filter_focused = true;
                    mc.card_menu = None;
                    cx.notify();
                }
                return true;
            }
            if !is_detached_view && key == "p" {
                let sel = self.mission_control.as_ref().map_or(0, |mc| mc.selected);
                if let Some(card) = cards.get(sel) {
                    if !event.keystroke.modifiers.shift {
                        self.toggle_tab_protection(card.tab_idx, cx);
                    } else if let Some(gid) = self.tabs.get(card.tab_idx).and_then(|t| t.group_id) {
                        match self.group_protection_summary(gid) {
                            edda::protection::GroupProtectionSummary::Full { .. } => {
                                self.unprotect_group_and_inherited_tabs(gid, cx);
                            }
                            edda::protection::GroupProtectionSummary::None
                            | edda::protection::GroupProtectionSummary::Partial { .. } => {
                                self.protect_all_tabs_in_group(gid, cx);
                            }
                        }
                    }
                }
                return true;
            }
            if !is_detached_view && key == "o" {
                let sel = self.mission_control.as_ref().map_or(0, |mc| mc.selected);
                if let Some(card) = cards.get(sel)
                    && let Some(gid) = self.tabs.get(card.tab_idx).and_then(|t| t.group_id)
                {
                    let cur = self.tab_group(gid).is_some_and(|g| g.default_protected);
                    self.set_group_default_protected(gid, !cur, cx);
                }
                return true;
            }
            if !is_detached_view && key == "i" {
                let sel = self.mission_control.as_ref().map_or(0, |mc| mc.selected);
                if let Some(card) = cards.get(sel)
                    && let Some(mc) = self.mission_control.as_mut()
                {
                    mc.enter_live(card.pane_id);
                    cx.notify();
                }
                return true;
            }
            if !is_detached_view && key == "space" {
                let sel = self.mission_control.as_ref().map_or(0, |mc| mc.selected);
                if let Some(card) = cards.get(sel)
                    && let Some(mc) = self.mission_control.as_mut()
                {
                    mc.toggle_pin(card.pane_id);
                    cx.notify();
                }
                return true;
            }
            if !is_detached_view && key == "f" {
                let sel = self.mission_control.as_ref().map_or(0, |mc| mc.selected);
                let fallback = cards.get(sel).map(|c| c.pane_id);
                if let Some(mc) = self.mission_control.as_mut() {
                    mc.toggle_focus_mode(fallback);
                    cx.notify();
                }
                return true;
            }
            if !is_detached_view
                && key.len() == 1
                && let Some(d) = key.chars().next().and_then(|c| c.to_digit(10))
                && d >= 1
                && let Some(card) = cards.get((d - 1) as usize)
            {
                let tab_idx = card.tab_idx;
                let pane_id = card.pane_id;
                self.mission_control = None;
                self.focus_tab_and_pane(tab_idx, pane_id, window, cx);
                return true;
            }
        }

        // Control shortcuts inside Mission Control.
        if event.keystroke.modifiers.control && !event.keystroke.modifiers.alt {
            let sel = self.mission_control.as_ref().map_or(0, |mc| mc.selected);
            match key {
                "f" => {
                    if let Some(mc) = self.mission_control.as_mut() {
                        mc.filter_focused = true;
                        mc.card_menu = None;
                        cx.notify();
                    }
                    return true;
                }
                "r" => {
                    if !is_detached_view
                        && let Some(card) = cards.get(sel)
                        && let Some(mc) = self.mission_control.as_mut()
                    {
                        mc.broadcast_mode = false;
                        mc.replying_pane = Some(card.pane_id);
                        mc.reply_input.clear();
                        cx.notify();
                    }
                    return true;
                }
                "b" => {
                    if !is_detached_view && total > 0 {
                        let all_panes: Vec<PaneId> =
                            cards.iter().map(|card| card.pane_id).collect();
                        let targets: Vec<PaneId> = all_panes
                            .iter()
                            .copied()
                            .filter(|&id| self.is_mc_broadcast_pane_eligible(id, &all_panes))
                            .collect();
                        if targets.is_empty() {
                            self.request_mc_broadcast_protected_opt_in(cx);
                        } else if let Some(mc) = self.mission_control.as_mut() {
                            mc.start_broadcast(targets);
                        }
                        cx.notify();
                    }
                    return true;
                }
                "s" => {
                    if let Some(mc) = self.mission_control.as_mut() {
                        mc.sort_mode.toggle();
                        mc.reset_view();
                        cx.notify();
                    }
                    return true;
                }
                "g" => {
                    if let Some(mc) = self.mission_control.as_mut() {
                        mc.density.toggle();
                        mc.reset_view();
                        cx.notify();
                    }
                    return true;
                }
                "n" => {
                    let gf = self.mission_control.as_ref().and_then(|mc| mc.group_filter);
                    if let Some(gid) = gf {
                        self.new_tab_in_group(gid, window, cx);
                    } else {
                        self.new_tab(window, cx);
                    }
                    cx.notify();
                    return true;
                }
                "w" => {
                    if !is_detached_view && let Some(card) = cards.get(sel) {
                        self.close_pane(card.pane_id, window, cx);
                    }
                    return true;
                }
                "l" => {
                    if !is_detached_view && let Some(card) = cards.get(sel) {
                        self.copy_pane_for_llm(card.pane_id, cx);
                    }
                    return true;
                }
                "d" => {
                    if !is_detached_view && let Some(card) = cards.get(sel) {
                        self.toggle_pane_diff_baseline(card.pane_id, cx);
                    }
                    return true;
                }
                "m" => {
                    if !is_detached_view && let Some(card) = cards.get(sel) {
                        self.open_pane_access(card.pane_id, window, cx);
                    }
                    return true;
                }
                "y" => {
                    if !is_detached_view && let Some(card) = cards.get(sel) {
                        if card.proposal.is_some() {
                            self.approve_pane_proposal(card.pane_id, cx);
                        } else {
                            self.mc_quick_write(card.pane_id, b"y\r", cx);
                            if self.pending_protection_confirm.is_none() {
                                let s = crate::i18n::strings(self.language());
                                self.show_toast(
                                    format!("{} {}", s.mc_toast_sent_y, card.title),
                                    cx,
                                );
                            }
                        }
                    }
                    return true;
                }
                "x" => {
                    if !is_detached_view
                        && let Some(card) = cards.get(sel)
                        && card.proposal.is_some()
                    {
                        self.reject_pane_proposal(card.pane_id, cx);
                    }
                    return true;
                }
                "k" => {
                    if !is_detached_view {
                        if event.keystroke.modifiers.shift {
                            let all_panes: Vec<PaneId> =
                                cards.iter().map(|card| card.pane_id).collect();
                            self.mc_stop_panes(all_panes, false, cx);
                        } else if let Some(card) = cards.get(sel) {
                            self.mc_quick_write(card.pane_id, b"\x03", cx);
                            if self.pending_protection_confirm.is_none() {
                                let s = crate::i18n::strings(self.language());
                                self.show_toast(
                                    format!("{} {}", s.mc_toast_ctrlc_sent, card.title),
                                    cx,
                                );
                            }
                        }
                    }
                    return true;
                }
                _ => {}
            }
        }

        true
    }
}
