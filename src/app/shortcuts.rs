//! Global keyboard shortcut resolution and primary `handle_key_down` router.

use std::ops::Range;
use std::time::{Duration, Instant};

use gpui::{
    Bounds, ClipboardItem, Context, EntityInputHandler, KeyDownEvent, KeyUpEvent, Pixels, Point,
    Size, UTF16Selection, Window, px,
};

use crate::config::matches_shortcut;
use crate::keys::{KittyKeyboardFlags, key_event_to_bytes_for_mode, key_up_event_to_bytes};
use crate::pane::{Direction, SplitAxis};
use crate::pty::PtySession;

use super::state::PanePaintedLayout;
use super::{BroadcastMode, EddaApp};
use crate::pane::PaneId;
use smallvec::SmallVec;

// A release or repeat belongs only to a key the same terminal actually received.
// Inline storage covers ordinary keys and simultaneous presses without allocation.
#[derive(Default)]
pub(super) struct TerminalKeys {
    target: Option<(PaneId, BroadcastMode, bool)>,
    tilde_at: Option<Instant>,
    down: SmallVec<[SmallVec<[u8; 16]>; 4]>,
}

impl TerminalKeys {
    pub(super) fn clear(&mut self) {
        self.tilde_at = None;
        self.down.clear();
        self.target = None;
    }

    fn begin_key(&mut self, event: &KeyDownEvent) {
        let ks = &event.keystroke;
        if !event.is_held {
            self.remove(&ks.key);
        }
        // Even a key consumed by an overlay or shortcut ends composition.
        if event.is_held || ks.key != "space" || ks.modifiers != gpui::Modifiers::default() {
            self.tilde_at = None;
        }
    }

    pub(super) fn press_event(
        &mut self,
        event: &KeyDownEvent,
        target: (PaneId, BroadcastMode, bool),
        bytes: &[u8],
    ) -> bool {
        self.press_for_platform(event, target, bytes, cfg!(target_os = "macos"))
    }

    fn press_for_platform(
        &mut self,
        event: &KeyDownEvent,
        target: (PaneId, BroadcastMode, bool),
        bytes: &[u8],
        macos: bool,
    ) -> bool {
        // Only a separate, immediate confirmation Space can reach here with
        // tilde_at set. Skip registration too, so Kitty gets no orphan release.
        if self
            .tilde_at
            .take()
            .is_some_and(|at| at.elapsed() < Duration::from_millis(500))
            && self.target == Some(target)
        {
            return false;
        }
        if !self.press(&event.keystroke.key, event.is_held, target) {
            return false;
        }
        if macos && bytes == b"~" && crate::keys::mac_tilde_chord(&event.keystroke) {
            self.tilde_at = Some(Instant::now());
        }
        true
    }

    fn remove(&mut self, key: &str) -> bool {
        if let Some(i) = self
            .down
            .iter()
            .position(|k| k.as_slice() == key.as_bytes())
        {
            self.down.swap_remove(i);
            return true;
        }
        false
    }

    pub(super) fn press(
        &mut self,
        key: &str,
        held: bool,
        target: (PaneId, BroadcastMode, bool),
    ) -> bool {
        if self.target != Some(target) {
            self.clear();
            self.target = Some(target);
        }
        if held {
            return self.down.iter().any(|k| k.as_slice() == key.as_bytes());
        }
        self.down.push(SmallVec::from_slice(key.as_bytes()));
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProtectionConfirmKeyAction {
    Cancel,
    FocusCancel,
    FocusConfirm,
    Confirm,
    Ignore,
}

/// Evaluates keyboard input when `PendingProtectionConfirm` is open:
/// - `Escape` ALWAYS cancels.
/// - Default focus is Cancel (`confirm_focused = false`).
/// - Held `Enter`, `<300ms` post-open rapid `Enter`, or `Enter` while Cancel is focused are rejected.
/// - `Tab`, `Left`, `Right` explicitly move focus between Cancel (`false`) and Confirm (`true`).
#[cfg(test)]
pub(crate) fn evaluate_protection_confirm_key(
    key: &str,
    is_held: bool,
    confirm_focused: bool,
    elapsed: Duration,
) -> ProtectionConfirmKeyAction {
    evaluate_protection_confirm_key_with_auth(key, is_held, confirm_focused, elapsed, true)
}

/// Evaluates keyboard input for R6 protection confirmation modals while enforcing
/// `can_authorize` (`ExecutionDecision::Deny` has zero confirm path).
pub(crate) fn evaluate_protection_confirm_key_with_auth(
    key: &str,
    is_held: bool,
    confirm_focused: bool,
    elapsed: Duration,
    can_authorize: bool,
) -> ProtectionConfirmKeyAction {
    match key {
        "escape" => ProtectionConfirmKeyAction::Cancel,
        "left" => ProtectionConfirmKeyAction::FocusCancel,
        "right" => {
            if can_authorize {
                ProtectionConfirmKeyAction::FocusConfirm
            } else {
                ProtectionConfirmKeyAction::FocusCancel
            }
        }
        "tab" => {
            if can_authorize && !confirm_focused {
                ProtectionConfirmKeyAction::FocusConfirm
            } else {
                ProtectionConfirmKeyAction::FocusCancel
            }
        }
        "enter" if !is_held => {
            if can_authorize
                && confirm_focused
                && elapsed >= super::PendingProtectionConfirm::ARM_DELAY
            {
                ProtectionConfirmKeyAction::Confirm
            } else {
                ProtectionConfirmKeyAction::Ignore
            }
        }
        _ => ProtectionConfirmKeyAction::Ignore,
    }
}

pub(crate) fn evaluate_close_confirm_key(
    key: &str,
    is_held: bool,
    confirm_focused: bool,
    elapsed: Duration,
) -> ProtectionConfirmKeyAction {
    evaluate_protection_confirm_key_with_auth(key, is_held, confirm_focused, elapsed, true)
}

impl EddaApp {
    pub(super) fn handle_key_up(
        &mut self,
        event: &KeyUpEvent,
        window: &mut Window,
        _cx: &mut Context<Self>,
    ) {
        if !self.terminal_keys.remove(&event.keystroke.key) || !window.is_window_active() {
            return;
        }
        let Some((id, mode, live)) = self.terminal_keys.target else {
            return;
        };
        if live {
            if !self.mission_control.as_ref().is_some_and(|mc| {
                mc.interactive_pane == Some(id) && mc.card_menu.is_none() && !mc.more_open
            }) || self.pending_close.is_some()
                || self.context_menu.is_some()
            {
                return;
            }
        } else if self.has_active_overlay()
            || self.active_pane_id() != Some(id)
            || self.broadcast != mode
        {
            return;
        }
        let Some(session) = self.panes.get(&id) else {
            return;
        };
        let flags = session.kitty_keyboard_flags();
        if let Some(bytes) = key_up_event_to_bytes(event, flags) {
            if live {
                session.write_input(&bytes);
            } else {
                self.write_to_active_targets(&bytes);
            }
        }
    }

    pub(super) fn handle_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.handle_key_down_inner(event, window, cx) {
            cx.stop_propagation();
        }
    }

    fn handle_key_down_inner(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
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

        // An open menu owns the keyboard even before its first item gets focus.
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
            if event.is_held && matches!(action, ShortcutAction::ToggleBroadcast) {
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
                    self.write_to_active_targets(&bytes);
                    self.reset_cursor_blink(cx);
                }
                return true;
            }
        }
        false
    }

    pub(super) fn perform_shortcut(
        &mut self,
        action: ShortcutAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match action {
            ShortcutAction::NewWindow => cx.defer(crate::open_window),
            ShortcutAction::NewTab => self.new_tab(window, cx),
            ShortcutAction::ClosePane => {
                if let Some(id) = self.active_pane_id() {
                    self.close_pane(id, window, cx);
                }
            }
            ShortcutAction::SplitRight => {
                self.split_active(SplitAxis::Horizontal, window, cx);
            }
            ShortcutAction::SplitDown => {
                self.split_active(SplitAxis::Vertical, window, cx);
            }
            ShortcutAction::ToggleZoom => self.toggle_zoom(window, cx),
            ShortcutAction::ToggleBroadcast => self.toggle_broadcast(cx),
            ShortcutAction::JumpAttention => self.jump_to_next_attention(window, cx),
            ShortcutAction::CopyForLlm => self.copy_for_llm(cx),
            ShortcutAction::FocusLeft => {
                self.focus_direction(Direction::Left, cx);
                cx.notify();
            }
            ShortcutAction::FocusRight => {
                self.focus_direction(Direction::Right, cx);
                cx.notify();
            }
            ShortcutAction::FocusUp => {
                self.focus_direction(Direction::Up, cx);
                cx.notify();
            }
            ShortcutAction::FocusDown => {
                self.focus_direction(Direction::Down, cx);
                cx.notify();
            }
            ShortcutAction::NextTab => self.select_tab_relative(1, window, cx),
            ShortcutAction::PrevTab => self.select_tab_relative(-1, window, cx),
            ShortcutAction::Copy => {
                if self.copy_selection_to_clipboard(cx) {
                    cx.notify();
                } else if let Some(id) = self.active_pane_id()
                    && let Some(session) = self.panes.get(&id)
                {
                    let text = session.visible_plain_text();
                    if !text.is_empty() {
                        cx.write_to_clipboard(ClipboardItem::new_string(text));
                    }
                }
            }
            ShortcutAction::Paste => {
                if let Some(id) = self.active_pane_id() {
                    self.paste_clipboard(id, cx);
                }
            }
            ShortcutAction::PasteRedacted => {
                if let Some(id) = self.active_pane_id() {
                    self.paste_redacted(id, cx);
                }
            }
            ShortcutAction::ReloadConfig => self.reload_config(window, cx),
            ShortcutAction::CycleTheme => self.cycle_theme(cx),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum ShortcutAction {
    NewWindow,
    NewTab,
    ClosePane,
    SplitRight,
    SplitDown,
    ToggleZoom,
    ToggleBroadcast,
    JumpAttention,
    CopyForLlm,
    FocusLeft,
    FocusRight,
    FocusUp,
    FocusDown,
    NextTab,
    PrevTab,
    Copy,
    Paste,
    PasteRedacted,
    ReloadConfig,
    CycleTheme,
}

fn resolve_shortcut(
    event: &KeyDownEvent,
    kb: &crate::config::KeybindingsConfig,
) -> Option<ShortcutAction> {
    let table = [
        (&kb.new_window, ShortcutAction::NewWindow),
        (&kb.new_tab, ShortcutAction::NewTab),
        (&kb.close_pane, ShortcutAction::ClosePane),
        (&kb.split_right, ShortcutAction::SplitRight),
        (&kb.split_down, ShortcutAction::SplitDown),
        (&kb.toggle_zoom, ShortcutAction::ToggleZoom),
        (&kb.toggle_broadcast, ShortcutAction::ToggleBroadcast),
        (&kb.jump_attention, ShortcutAction::JumpAttention),
        (&kb.copy_for_llm, ShortcutAction::CopyForLlm),
        (&kb.focus_left, ShortcutAction::FocusLeft),
        (&kb.focus_right, ShortcutAction::FocusRight),
        (&kb.focus_up, ShortcutAction::FocusUp),
        (&kb.focus_down, ShortcutAction::FocusDown),
        (&kb.next_tab, ShortcutAction::NextTab),
        (&kb.prev_tab, ShortcutAction::PrevTab),
        (&kb.copy, ShortcutAction::Copy),
        (&kb.paste, ShortcutAction::Paste),
        (&kb.paste_redacted, ShortcutAction::PasteRedacted),
        (&kb.reload_config, ShortcutAction::ReloadConfig),
        (&kb.cycle_theme, ShortcutAction::CycleTheme),
    ];
    for (spec, action) in table {
        if matches_shortcut(event, spec) {
            return Some(action);
        }
    }
    None
}

pub(crate) fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

pub(crate) fn utf16_range_to_byte_range(s: &str, range: Range<usize>) -> Range<usize> {
    let mut utf16_offset = 0usize;
    let mut start_byte = None;
    let mut end_byte = None;
    for (byte_idx, ch) in s.char_indices() {
        if start_byte.is_none() && utf16_offset >= range.start {
            start_byte = Some(byte_idx);
        }
        if end_byte.is_none() && utf16_offset >= range.end {
            end_byte = Some(byte_idx);
        }
        utf16_offset += ch.len_utf16();
    }
    let start = start_byte.unwrap_or(s.len());
    let end = end_byte.unwrap_or(s.len()).max(start);
    start..end
}

pub(crate) fn ime_marked_range_utf16(marked: Option<&str>) -> Option<Range<usize>> {
    marked.filter(|s| !s.is_empty()).map(|s| 0..utf16_len(s))
}

pub(crate) fn ime_text_for_range(
    marked: Option<&str>,
    range_utf16: Range<usize>,
    adjusted_range: &mut Option<Range<usize>>,
) -> Option<String> {
    let cur = marked?;
    let max_utf16 = utf16_len(cur);
    let start = range_utf16.start.min(max_utf16);
    let end = range_utf16.end.clamp(start, max_utf16);
    let bytes = utf16_range_to_byte_range(cur, start..end);
    *adjusted_range = Some(start..end);
    Some(cur[bytes].to_string())
}

pub(crate) fn apply_ime_replace_text(
    marked: &mut Option<String>,
    range_utf16: Option<Range<usize>>,
    text: &str,
) -> Option<String> {
    let committed = match (marked.take(), range_utf16) {
        (Some(mut cur), Some(r)) => {
            let bytes = utf16_range_to_byte_range(&cur, r);
            cur.replace_range(bytes, text);
            cur
        }
        _ => text.to_string(),
    };
    if committed.is_empty() {
        None
    } else {
        Some(committed)
    }
}

pub(crate) fn apply_ime_marked_text(
    marked: &mut Option<String>,
    range_utf16: Option<Range<usize>>,
    new_text: &str,
) {
    if new_text.is_empty() && range_utf16.is_none() {
        *marked = None;
        return;
    }
    if let (Some(r), Some(cur)) = (range_utf16, marked.as_mut()) {
        let bytes = utf16_range_to_byte_range(cur, r);
        cur.replace_range(bytes, new_text);
        if cur.is_empty() {
            *marked = None;
        }
    } else if new_text.is_empty() {
        *marked = None;
    } else {
        *marked = Some(new_text.to_string());
    }
}

pub(crate) fn ime_cursor_cell_bounds(
    pane_rect: Option<Bounds<Pixels>>,
    painted: Option<&PanePaintedLayout>,
    cursor_col: usize,
    cursor_row: usize,
    fallback_cell_w: f32,
    fallback_line_h: f32,
) -> Bounds<Pixels> {
    let (origin_x, origin_y, cell_w, line_h) = if let Some(p) = painted.filter(|p| p.line_h > 0.0) {
        (
            p.origin_x,
            p.origin_y,
            p.cell_w.unwrap_or(fallback_cell_w).max(1.0),
            p.line_h.max(1.0),
        )
    } else {
        let origin = pane_rect.map_or(Point::default(), |r| r.origin);
        (
            f32::from(origin.x),
            f32::from(origin.y),
            fallback_cell_w.max(1.0),
            fallback_line_h.max(1.0),
        )
    };
    let x = origin_x + cursor_col as f32 * cell_w;
    let y = origin_y + cursor_row as f32 * line_h;
    Bounds::new(Point::new(px(x), px(y)), Size::new(px(cell_w), px(line_h)))
}

impl EddaApp {
    fn active_ime_pane(&self) -> Option<PaneId> {
        if self.has_active_overlay() || self.renaming.is_some() {
            return None;
        }
        let id = self.active_pane_id()?;
        if self.panes.get(&id).is_some_and(PtySession::is_exited) {
            return None;
        }
        Some(id)
    }
}

impl EntityInputHandler for EddaApp {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        adjusted_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        ime_text_for_range(self.ime_marked_text.as_deref(), range_utf16, adjusted_range)
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        self.active_ime_pane()?;
        let len = self.ime_marked_text.as_deref().map_or(0, utf16_len);
        Some(UTF16Selection {
            range: len..len,
            reversed: false,
        })
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.active_ime_pane()?;
        ime_marked_range_utf16(self.ime_marked_text.as_deref())
    }

    fn unmark_text(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        if self.ime_marked_text.take().is_some() {
            cx.notify();
        }
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        text: &str,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let had_marked = self.ime_marked_text.is_some();
        let committed = apply_ime_replace_text(&mut self.ime_marked_text, range_utf16, text);
        if let Some(committed) = committed
            && self.active_ime_pane().is_some()
        {
            self.selection.take();
            self.write_to_active_targets(committed.as_bytes());
            self.reset_cursor_blink(cx);
            cx.notify();
        } else if had_marked {
            cx.notify();
        }
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        _new_selected_range: Option<Range<usize>>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.active_ime_pane().is_none() {
            return;
        }
        let prev = self.ime_marked_text.clone();
        apply_ime_marked_text(&mut self.ime_marked_text, range_utf16, new_text);
        if self.ime_marked_text != prev {
            cx.notify();
        }
    }

    fn bounds_for_range(
        &mut self,
        _range_utf16: Range<usize>,
        element_bounds: Bounds<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let id = self.active_ime_pane()?;
        let snap = self.snapshots.get(&id)?;
        let font_size_px = self.font_size * super::layout::PT_TO_PX;
        let cell_w = super::layout::measure_cell_width(self.font_family.as_ref(), font_size_px, cx);
        let line_h = (font_size_px * self.config.font.line_height)
            .round()
            .max(1.0);
        let _ = window;
        let rect = self
            .pane_rects
            .get(&id)
            .map(|&(x, y, w, h)| Bounds::new(Point::new(px(x), px(y)), Size::new(px(w), px(h))))
            .or(Some(element_bounds));
        let painted = self.painted_layouts.borrow();
        Some(ime_cursor_cell_bounds(
            rect,
            painted.get(&id),
            snap.cursor_col,
            snap.cursor_row,
            cell_w,
            line_h,
        ))
    }

    fn character_index_for_point(
        &mut self,
        _point: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        self.active_ime_pane()?;
        Some(self.ime_marked_text.as_deref().map_or(0, utf16_len))
    }

    fn accepts_text_input(&self, _window: &mut Window, _cx: &mut Context<Self>) -> bool {
        self.active_ime_pane().is_some()
    }
}

#[cfg(test)]
mod key_tests {
    use super::*;

    #[test]
    fn mac_tilde_confirmation_is_scoped_to_the_next_key_and_terminal() {
        use gpui::{Keystroke, Modifiers};
        let plain = Modifiers::default();
        let event = |key: &str, text: Option<&str>, modifiers| KeyDownEvent {
            keystroke: Keystroke {
                key: key.into(),
                key_char: text.map(str::to_owned),
                modifiers,
            },
            is_held: false,
            prefer_character_input: false,
        };
        let cmd = event(
            "ñ",
            None,
            Modifiers {
                platform: true,
                ..plain
            },
        );
        let option = event("ñ", Some("~"), Modifiers { alt: true, ..plain });
        let space = event("space", Some(" "), plain);
        let slash = event("/", Some("/"), plain);
        let target = (PaneId(1), BroadcastMode::Off, false);
        let mut keys = TerminalKeys::default();
        let send = |keys: &mut TerminalKeys, e: &KeyDownEvent, bytes: &[u8], dest| {
            keys.begin_key(e);
            keys.press_for_platform(e, dest, bytes, true)
        };
        for chord in [&cmd, &option] {
            assert!(send(&mut keys, chord, b"~", target));
            assert!(keys.remove("ñ"));
            assert!(!send(&mut keys, &space, b" ", target));
            assert!(!keys.remove("space"));
            assert!(send(&mut keys, &slash, b"/", target));
            assert!(send(&mut keys, &space, b" ", target));
            assert!(send(&mut keys, chord, b"~", target));
            assert!(send(&mut keys, &slash, b"/", target));
            assert!(send(&mut keys, &space, b" ", target));
        }
        assert!(send(&mut keys, &event("~", Some("~"), plain), b"~", target));
        assert!(send(&mut keys, &space, b" ", target));
        assert!(send(&mut keys, &cmd, b"~", target));
        keys.tilde_at = Some(Instant::now() - Duration::from_secs(1));
        assert!(send(&mut keys, &space, b" ", target));
        assert!(send(&mut keys, &cmd, b"~", target));
        assert!(send(
            &mut keys,
            &space,
            b" ",
            (PaneId(2), BroadcastMode::Off, false)
        ));
        keys.begin_key(&option);
        assert!(keys.press_for_platform(&option, target, b"~", false));
        assert!(send(&mut keys, &space, b" ", target));
    }

    #[test]
    fn held_keys_cannot_cross_terminal_or_broadcast_boundaries() {
        let mut keys = TerminalKeys::default();
        let initial = (PaneId(1), BroadcastMode::Off, false);
        for other in [
            (PaneId(2), BroadcastMode::Off, false),
            (PaneId(1), BroadcastMode::All, false),
            (PaneId(1), BroadcastMode::Off, true),
        ] {
            assert!(keys.press("a", false, initial));
            assert!(keys.press("a", true, initial));
            assert!(!keys.press("a", true, other));
            assert!(!keys.remove("a"));
        }
    }

    #[test]
    fn release_requires_a_matching_press_since_activation() {
        let mut keys = TerminalKeys::default();
        let target = (PaneId(1), BroadcastMode::Off, false);
        assert!(keys.press("enter", false, target));
        assert!(keys.press("b", false, target));
        assert!(keys.remove("enter"));
        assert!(!keys.remove("enter"));
        keys.clear();
        assert!(!keys.remove("b"));
        assert!(!keys.press("b", true, target));
    }

    #[test]
    fn ime_utf8_commit_clears_marked_text_and_handles_delete_text() {
        let mut marked = Some("nihao".to_string());
        // Direct CommitString without range replaces preedit and commits UTF-8 text.
        let committed = apply_ime_replace_text(&mut marked, None, "你好世界");
        assert_eq!(committed.as_deref(), Some("你好世界"));
        assert_eq!(marked, None);

        // Wayland ImeInput::DeleteText sends replace_text_in_range(Some(marked_range), "").
        let mut marked = Some("nihao".to_string());
        let range = ime_marked_range_utf16(marked.as_deref()).unwrap();
        assert_eq!(range, 0..5);
        let committed = apply_ime_replace_text(&mut marked, Some(range), "");
        assert_eq!(committed, None);
        assert_eq!(marked, None);
    }

    #[test]
    fn ime_marked_text_lifecycle_and_utf16_ranges() {
        let mut marked = None;
        // Surrogate-pair emoji (2 UTF-16 code units, 4 UTF-8 bytes) + CJK char (1 UTF-16 unit, 3 bytes).
        apply_ime_marked_text(&mut marked, None, "😀中");
        assert_eq!(marked.as_deref(), Some("😀中"));
        assert_eq!(ime_marked_range_utf16(marked.as_deref()), Some(0..3));

        let mut adjusted = None;
        assert_eq!(
            ime_text_for_range(marked.as_deref(), 0..2, &mut adjusted).as_deref(),
            Some("😀")
        );
        assert_eq!(adjusted, Some(0..2));
        assert_eq!(
            ime_text_for_range(marked.as_deref(), 2..3, &mut adjusted).as_deref(),
            Some("中")
        );
        assert_eq!(adjusted, Some(2..3));

        // Partial update via range replaces only the addressed UTF-16 slice.
        apply_ime_marked_text(&mut marked, Some(2..3), "文");
        assert_eq!(marked.as_deref(), Some("😀文"));

        // Empty replacement clears preedit cleanly.
        apply_ime_marked_text(&mut marked, None, "");
        assert_eq!(marked, None);
        assert_eq!(ime_marked_range_utf16(marked.as_deref()), None);
    }

    #[test]
    fn ime_cursor_cell_bounds_uses_cursor_and_cell_metrics() {
        let rect = Bounds::new(
            Point::new(px(100.0), px(50.0)),
            Size::new(px(800.0), px(480.0)),
        );
        let painted = PanePaintedLayout {
            origin_x: 112.0,
            origin_y: 58.0,
            cell_w: Some(9.5),
            line_h: 19.0,
            row_count: 24,
        };
        let bounds = ime_cursor_cell_bounds(Some(rect), Some(&painted), 4, 2, 8.0, 16.0);
        assert_eq!(bounds.origin.x, px(112.0 + 4.0 * 9.5));
        assert_eq!(bounds.origin.y, px(58.0 + 2.0 * 19.0));
        assert_eq!(bounds.size.width, px(9.5));
        assert_eq!(bounds.size.height, px(19.0));

        // Without painted layout, falls back cleanly to pane_rect + fallback metrics.
        let fallback = ime_cursor_cell_bounds(Some(rect), None, 4, 2, 8.0, 16.0);
        assert_eq!(fallback.origin.x, px(100.0 + 4.0 * 8.0));
        assert_eq!(fallback.origin.y, px(50.0 + 2.0 * 16.0));
        assert_eq!(fallback.size.width, px(8.0));
        assert_eq!(fallback.size.height, px(16.0));
    }

    #[test]
    fn r6_protection_confirm_keys_enforce_cooldown_held_and_deny_lockout() {
        // Default Cancel focus: Enter does nothing even after 500ms.
        assert_eq!(
            evaluate_protection_confirm_key_with_auth(
                "enter",
                false,
                false,
                Duration::from_millis(500),
                true,
            ),
            ProtectionConfirmKeyAction::Ignore
        );
        // 300ms arming cooldown blocks early Enter even when Confirm is focused.
        assert_eq!(
            evaluate_protection_confirm_key_with_auth(
                "enter",
                false,
                true,
                Duration::from_millis(299),
                true,
            ),
            ProtectionConfirmKeyAction::Ignore
        );
        // Held Enter is always rejected.
        assert_eq!(
            evaluate_protection_confirm_key_with_auth(
                "enter",
                true,
                true,
                Duration::from_millis(500),
                true,
            ),
            ProtectionConfirmKeyAction::Ignore
        );
        // Once >=300ms and Confirm focused and can_authorize=true, Confirm succeeds.
        assert_eq!(
            evaluate_protection_confirm_key_with_auth(
                "enter",
                false,
                true,
                Duration::from_millis(300),
                true,
            ),
            ProtectionConfirmKeyAction::Confirm
        );
        // ExecutionDecision::Deny (can_authorize=false): impossible to focus or confirm.
        assert_eq!(
            evaluate_protection_confirm_key_with_auth(
                "right",
                false,
                false,
                Duration::from_millis(500),
                false,
            ),
            ProtectionConfirmKeyAction::FocusCancel
        );
        assert_eq!(
            evaluate_protection_confirm_key_with_auth(
                "tab",
                false,
                false,
                Duration::from_millis(500),
                false,
            ),
            ProtectionConfirmKeyAction::FocusCancel
        );
        assert_eq!(
            evaluate_protection_confirm_key_with_auth(
                "enter",
                false,
                true,
                Duration::from_millis(500),
                false,
            ),
            ProtectionConfirmKeyAction::Ignore
        );
        // Escape always cancels.
        assert_eq!(
            evaluate_protection_confirm_key_with_auth(
                "escape",
                false,
                true,
                Duration::from_millis(10),
                false,
            ),
            ProtectionConfirmKeyAction::Cancel
        );
    }

    #[test]
    fn pending_close_keys_default_cancel_and_enforce_300ms_cooldown() {
        // Default Cancel focus rejects bare Enter even after 500ms.
        assert_eq!(
            evaluate_close_confirm_key("enter", false, false, Duration::from_millis(500)),
            ProtectionConfirmKeyAction::Ignore
        );
        // Tab / Right focus Confirm, Left focuses Cancel.
        assert_eq!(
            evaluate_close_confirm_key("tab", false, false, Duration::from_millis(50)),
            ProtectionConfirmKeyAction::FocusConfirm
        );
        assert_eq!(
            evaluate_close_confirm_key("right", false, false, Duration::from_millis(50)),
            ProtectionConfirmKeyAction::FocusConfirm
        );
        assert_eq!(
            evaluate_close_confirm_key("left", false, true, Duration::from_millis(50)),
            ProtectionConfirmKeyAction::FocusCancel
        );
        // <300ms arming cooldown blocks Enter even when Confirm is focused.
        assert_eq!(
            evaluate_close_confirm_key("enter", false, true, Duration::from_millis(299)),
            ProtectionConfirmKeyAction::Ignore
        );
        // Held Enter is rejected.
        assert_eq!(
            evaluate_close_confirm_key("enter", true, true, Duration::from_millis(500)),
            ProtectionConfirmKeyAction::Ignore
        );
        // >=300ms + Confirm focused + non-held Enter confirms.
        assert_eq!(
            evaluate_close_confirm_key("enter", false, true, Duration::from_millis(300)),
            ProtectionConfirmKeyAction::Confirm
        );
        // Escape always cancels.
        assert_eq!(
            evaluate_close_confirm_key("escape", false, true, Duration::from_millis(0)),
            ProtectionConfirmKeyAction::Cancel
        );
    }
}
