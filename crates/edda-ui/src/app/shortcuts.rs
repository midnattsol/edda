//! Global keyboard shortcut resolution and primary `handle_key_down` router.

use std::ops::Range;
use std::time::Duration;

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
    composition: crate::keys::KeyComposition,
    down: SmallVec<[SmallVec<[u8; 16]>; 4]>,
}

impl TerminalKeys {
    pub(super) fn clear(&mut self) {
        self.composition.cancel();
        self.down.clear();
        self.target = None;
    }

    fn begin_key(&mut self, event: &KeyDownEvent) {
        let ks = &event.keystroke;
        if !event.is_held {
            self.remove(&ks.key);
        }
        self.composition.begin_key(event);
    }

    pub(super) fn press_event(
        &mut self,
        event: &KeyDownEvent,
        target: (PaneId, BroadcastMode, bool),
        bytes: &[u8],
    ) -> bool {
        if !self.press(&event.keystroke.key, event.is_held, target) {
            return false;
        }
        if !self.composition.accept_output(event, bytes) {
            // Do not send a Kitty release for a key the terminal never received.
            self.remove(&event.keystroke.key);
            return false;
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

mod dispatch;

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
                self.write_to_active_targets(&bytes, None);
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

mod ime;
#[cfg(test)]
use ime::*;

#[cfg(test)]
mod key_tests;
