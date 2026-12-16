//! Global keyboard shortcut resolution and primary `handle_key_down` router.

use std::time::{Duration, Instant};

use gpui::{ClipboardItem, Context, KeyDownEvent, KeyUpEvent, Window};

use crate::config::matches_shortcut;
use crate::keys::{KittyKeyboardFlags, key_event_to_bytes_for_mode, key_up_event_to_bytes};
use crate::pane::{Direction, SplitAxis};
use crate::pty::PtySession;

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
        if self.tilde_at.take().is_some_and(|at| at.elapsed() < Duration::from_millis(500))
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
        if let Some(i) = self.down.iter().position(|k| k.as_slice() == key.as_bytes()) {
            self.down.swap_remove(i);
            return true;
        }
        false
    }

    pub(super) fn press(&mut self, key: &str, held: bool, target: (PaneId, BroadcastMode, bool)) -> bool {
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
        let Some((id, mode, live)) = self.terminal_keys.target else { return };
        if live {
            if !self.mission_control.as_ref().is_some_and(|mc| {
                mc.interactive_pane == Some(id) && mc.card_menu.is_none() && !mc.more_open
            })
                || self.pending_close.is_some() || self.context_menu.is_some()
            {
                return;
            }
        } else if self.has_active_overlay() || self.active_pane_id() != Some(id) || self.broadcast != mode {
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
        // Check the window at dispatch time, before any overlay can forward
        // a key to a live PTY. The last painted frame may predate a focus change.
        if !window.is_window_active() {
            return;
        }
        self.terminal_keys.begin_key(event);
        let clicked_tab_id = self.clicked_tab_id.take();
        if self.pending_close.is_some() {
            match event.keystroke.key.as_str() {
                "escape" => {
                    self.pending_close = None;
                    cx.notify();
                }
                "enter" if !event.is_held => {
                    self.confirm_pending_close(window, cx);
                }
                _ => {}
            }
            return;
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
                    if !self.context_menu.as_mut().is_some_and(|menu| menu.go_back()) {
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
                _ => return,
            }
            if let Some(menu) = &self.context_menu {
                crate::ui::ds::surface::follow_focus(&menu.scroll, window, cx);
            } else if let Some(mc) = &self.mission_control {
                crate::ui::ds::surface::follow_focus(&mc.menu_scroll, window, cx);
            }
            return;
        }

        if self.handle_mission_control_key(event, window, cx) {
            return;
        }

        if self.handle_ssh_key(event, window, cx) {
            return;
        }

        if self.diff_modal.is_some() {
            if event.keystroke.key == "escape"
                || matches_shortcut(event, &self.config.keybindings.toggle_diff)
            {
                self.diff_modal = None;
                cx.notify();
                return;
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
            return;
        }

        if self.handle_tab_rename_key(event, cx) {
            return;
        }

        if matches_shortcut(event, &self.config.keybindings.open_settings) {
            window.focus(&self.focus, cx);
            self.toggle_settings(cx);
            return;
        }

        if self.handle_settings_key(event, window, cx) {
            return;
        }

        if matches_shortcut(event, &self.config.keybindings.command_palette) {
            self.toggle_palette(false, cx);
            return;
        }

        if matches_shortcut(event, &self.config.keybindings.snippets) {
            self.toggle_palette(true, cx);
            return;
        }

        if matches_shortcut(event, &self.config.keybindings.mission_control) {
            self.toggle_mission_control(cx);
            return;
        }

        if matches_shortcut(event, &self.config.keybindings.ssh_connect) {
            self.open_ssh_overlay(cx);
            return;
        }

        if self.handle_palette_key(event, window, cx) {
            return;
        }

        if self.handle_history_key(event, window, cx) {
            return;
        }

        if matches_shortcut(event, &self.config.keybindings.history_search) {
            let in_alt_screen = self
                .active_pane_id()
                .and_then(|id| self.panes.get(&id))
                .is_some_and(PtySession::alt_screen_active);
            if !in_alt_screen {
                self.open_history(cx);
                return;
            }
        }

        if matches_shortcut(event, &self.config.keybindings.rename_tab) {
            let in_alt_screen = self
                .active_pane_id()
                .and_then(|id| self.panes.get(&id))
                .is_some_and(PtySession::alt_screen_active);
            let clicked_active_tab = clicked_tab_id
                .is_some_and(|id| self.tabs.get(self.active_tab).is_some_and(|tab| tab.id == id));
            if !in_alt_screen || clicked_active_tab {
                self.start_tab_rename(self.active_tab, cx);
                return;
            }
        }

        if matches_shortcut(event, &self.config.keybindings.live_filter) {
            self.open_live_filter(cx);
            return;
        }

        if matches_shortcut(event, &self.config.keybindings.toggle_diff) {
            self.toggle_diff_smart(cx);
            return;
        }

        if self.handle_live_filter_key(event, cx) {
            return;
        }

        if matches_shortcut(event, &self.config.keybindings.search) {
            self.open_search(cx);
            return;
        }

        if self.handle_search_key(event, cx) {
            return;
        }

        if let Some(action) = resolve_shortcut(event, &self.config.keybindings) {
            if event.is_held && matches!(action, ShortcutAction::ToggleBroadcast) {
                return;
            }
            self.perform_shortcut(action, window, cx);
            return;
        }

        let ks = &event.keystroke;
        let ctrl = ks.modifiers.control;
        let shift = ks.modifiers.shift;
        let alt = ks.modifiers.alt;

        if self.tabs.is_empty() && !self.has_active_overlay()
            && !shift && !alt && !event.is_held
            && ((ks.key == "enter" && !ctrl && !ks.modifiers.platform)
                || (ks.key == "n" && ctrl && !ks.modifiers.platform))
        {
            self.new_tab(window, cx);
            return;
        }

        // Reopen last closed tab (Ctrl+Shift+U on Linux/Windows, Cmd+Shift+U on macOS)
        let primary_mod = if cfg!(target_os = "macos") {
            ks.modifiers.platform && !ctrl
        } else {
            ctrl && !ks.modifiers.platform
        };
        if primary_mod && shift && !alt && ks.key.eq_ignore_ascii_case("u") {
            self.reopen_closed_tab(window, cx);
            return;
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
                return;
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
                    return;
                }
                "down" => {
                    if let Some(id) = self.active_pane_id()
                        && let Some(session) = self.panes.get(&id)
                        && let Some(snap) = session.scroll_to_prompt(true)
                    {
                        self.snapshots.insert(id, std::sync::Arc::new(snap));
                        cx.notify();
                    }
                    return;
                }
                "pageup" => {
                    self.move_active_tab(-1, cx);
                    return;
                }
                "pagedown" => {
                    self.move_active_tab(1, cx);
                    return;
                }
                _ => {}
            }
        }

        if ctrl && !shift && !alt && !ks.modifiers.platform {
            match ks.key.as_str() {
                "pageup" => {
                    self.select_tab_relative(-1, window, cx);
                    return;
                }
                "pagedown" => {
                    self.select_tab_relative(1, window, cx);
                    return;
                }
                _ => {}
            }
        }

        // Font zoom (Cmd+=/−/0 on macOS, Ctrl+=/−/0 on Linux & Windows)
        if primary_mod && !shift && !alt {
            match ks.key.as_str() {
                "=" | "+" => {
                    self.adjust_font_size(1.0, window, cx);
                    return;
                }
                "-" => {
                    self.adjust_font_size(-1.0, window, cx);
                    return;
                }
                "0" => {
                    let default_size = self.config.font.size;
                    self.set_font_size(default_size, window, cx);
                    return;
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
                return;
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
                    return;
                }
                "pageup" => {
                    if let Some(id) = self.active_pane_id() {
                        self.scroll_pane_page(id, true, cx);
                    }
                    return;
                }
                "pagedown" => {
                    if let Some(id) = self.active_pane_id() {
                        self.scroll_pane_page(id, false, cx);
                    }
                    return;
                }
                _ => {}
            }
        }

        if let Some(id) = self.active_pane_id() {
            let (kitty_flags, app_cursor) = self
                .panes
                .get(&id)
                .map_or((KittyKeyboardFlags::NONE, false), |p| (p.kitty_keyboard_flags(), p.app_cursor_mode()));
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
                } else if self.terminal_keys.press_event(event, (id, self.broadcast, false), &bytes) {
                    self.write_to_active_targets(&bytes);
                    self.reset_cursor_blink(cx);
                }
            }
        }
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
        let cmd = event("ñ", None, Modifiers { platform: true, ..plain });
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
        assert!(send(&mut keys, &space, b" ", (PaneId(2), BroadcastMode::Off, false)));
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
}
