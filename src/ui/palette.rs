//! Quick Command Palette (`Ctrl+Shift+P`) for actions and live theme switching.

use gpui::{
    BoxShadow, Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement,
    ScrollEvent, SharedString, Styled, Window, div, hsla, point, px,
};

use crate::app::{EddaApp, TITLEBAR_HEIGHT};
use crate::config::KeybindingsConfig;
use crate::pane::SplitAxis;
use crate::theme::{THEMES, Theme};
use crate::ui::text_input::TextInput;
use crate::ui::{format_shortcut, scroll_delta_steps, shortcut_badge};

const MAX_VISIBLE_ROWS: usize = 9;

#[derive(Debug, Clone)]
pub struct PaletteState {
    pub input: TextInput,
    pub selected: usize,
    entries: Vec<PaletteEntry>,
    filtered: Vec<usize>,
}

#[derive(Debug, Clone, Copy)]
pub enum PaletteAction {
    NewTab,
    NewWindow,
    SplitRight,
    SplitDown,
    ToggleZoom,
    ToggleBroadcast,
    ToggleBroadcastAll,
    JumpAttention,
    CopyForLlm,
    PasteRedacted,
    OpenSearch,
    OpenLiveFilter,
    TogglePaneDiff,
    ToggleSplitDiff,
    OpenHistory,
    ClearTerminal,
    ReloadConfig,
    MoveTabLeft,
    MoveTabRight,
    GroupActiveTab,
    ToggleActiveGroupCollapsed,
    UngroupActiveTab,
    ToggleMissionControl,
    OpenSshConnect,
    DetachTmux,
    SetTheme(usize),
}

#[derive(Debug, Clone)]
pub struct PaletteEntry {
    pub label: SharedString,
    pub hint: SharedString,
    search_key: String,
    pub action: PaletteAction,
}

impl PaletteEntry {
    fn new(label: impl Into<String>, hint: impl Into<String>, action: PaletteAction) -> Self {
        let label = label.into();
        let hint = hint.into();
        let mut search_key = String::with_capacity(label.len() + hint.len() + 1);
        search_key.push_str(&label.to_lowercase());
        search_key.push('\0');
        search_key.push_str(&hint.to_lowercase());
        Self {
            label: SharedString::from(label),
            hint: SharedString::from(hint),
            search_key,
            action,
        }
    }
}

impl PaletteState {
    pub fn new(kb: &KeybindingsConfig) -> Self {
        let mut entries = Vec::with_capacity(22 + THEMES.len());
        entries.extend([
            PaletteEntry::new(
                "Nueva pestaña",
                format_shortcut(&kb.new_tab),
                PaletteAction::NewTab,
            ),
            PaletteEntry::new(
                "Nueva ventana",
                format_shortcut(&kb.new_window),
                PaletteAction::NewWindow,
            ),
            PaletteEntry::new(
                "Dividir a la derecha",
                format_shortcut(&kb.split_right),
                PaletteAction::SplitRight,
            ),
            PaletteEntry::new(
                "Dividir abajo",
                format_shortcut(&kb.split_down),
                PaletteAction::SplitDown,
            ),
            PaletteEntry::new(
                "Zoom / Restaurar panel",
                format_shortcut(&kb.toggle_zoom),
                PaletteAction::ToggleZoom,
            ),
            PaletteEntry::new(
                "Broadcast (grupo / splits)",
                format_shortcut(&kb.toggle_broadcast),
                PaletteAction::ToggleBroadcast,
            ),
            PaletteEntry::new(
                "Broadcast a toda la ventana",
                "",
                PaletteAction::ToggleBroadcastAll,
            ),
            PaletteEntry::new(
                "Copiar para LLM (Secret Shield)",
                format_shortcut(&kb.copy_for_llm),
                PaletteAction::CopyForLlm,
            ),
            PaletteEntry::new(
                "Pegar redactado (Secret Shield)",
                format_shortcut(&kb.paste_redacted),
                PaletteAction::PasteRedacted,
            ),
            PaletteEntry::new(
                "Ir a pestaña esperando (Agent Radar)",
                format_shortcut(&kb.jump_attention),
                PaletteAction::JumpAttention,
            ),
            PaletteEntry::new(
                "Buscar en scrollback",
                format_shortcut(&kb.search),
                PaletteAction::OpenSearch,
            ),
            PaletteEntry::new(
                "Filtrar salida en vivo (Live Filter)",
                format_shortcut(&kb.live_filter),
                PaletteAction::OpenLiveFilter,
            ),
            PaletteEntry::new(
                "Diff Antes / Después (congelar referencia)",
                format_shortcut(&kb.toggle_diff),
                PaletteAction::TogglePaneDiff,
            ),
            PaletteEntry::new(
                "Comparar paneles (Split Diff)",
                "",
                PaletteAction::ToggleSplitDiff,
            ),
            PaletteEntry::new(
                "Mission Control (vista general en vivo)",
                format_shortcut(&kb.mission_control),
                PaletteAction::ToggleMissionControl,
            ),
            PaletteEntry::new(
                "Conectar por SSH (ControlMaster / auto tmux -CC)",
                format_shortcut(&kb.ssh_connect),
                PaletteAction::OpenSshConnect,
            ),
            PaletteEntry::new(
                "Desconectar sesión tmux -CC (detach)",
                "",
                PaletteAction::DetachTmux,
            ),
            PaletteEntry::new(
                "Buscar en historial (fuzzy)",
                format_shortcut(&kb.history_search),
                PaletteAction::OpenHistory,
            ),
            PaletteEntry::new("Limpiar terminal", "", PaletteAction::ClearTerminal),
            PaletteEntry::new(
                "Mover pestaña a la izquierda",
                "Ctrl+Shift+PgUp",
                PaletteAction::MoveTabLeft,
            ),
            PaletteEntry::new(
                "Mover pestaña a la derecha",
                "Ctrl+Shift+PgDn",
                PaletteAction::MoveTabRight,
            ),
            PaletteEntry::new(
                "Agrupar pestaña actual (nuevo grupo)",
                "",
                PaletteAction::GroupActiveTab,
            ),
            PaletteEntry::new(
                "Colapsar / Expandir grupo actual",
                "",
                PaletteAction::ToggleActiveGroupCollapsed,
            ),
            PaletteEntry::new(
                "Sacar pestaña actual del grupo",
                "",
                PaletteAction::UngroupActiveTab,
            ),
            PaletteEntry::new(
                "Recargar configuración",
                format_shortcut(&kb.reload_config),
                PaletteAction::ReloadConfig,
            ),
        ]);

        for (idx, theme) in THEMES.iter().enumerate() {
            entries.push(PaletteEntry::new(
                format!("Tema: {}", theme.label),
                theme.id,
                PaletteAction::SetTheme(idx),
            ));
        }

        let filtered = (0..entries.len()).collect();
        Self {
            input: TextInput::default(),
            selected: 0,
            entries,
            filtered,
        }
    }

    pub fn refilter(&mut self) {
        self.filtered.clear();
        let q = self.input.text.trim().to_lowercase();
        if q.is_empty() {
            self.filtered.extend(0..self.entries.len());
        } else {
            for (idx, entry) in self.entries.iter().enumerate() {
                if entry.search_key.contains(&q) {
                    self.filtered.push(idx);
                }
            }
        }
        self.selected = 0;
    }

    pub fn move_selection(&mut self, delta: isize, wrap: bool) -> bool {
        let count = self.filtered.len();
        if count == 0 || delta == 0 {
            return false;
        }
        let next = if wrap {
            (self.selected as isize + delta).rem_euclid(count as isize) as usize
        } else {
            (self.selected as isize + delta).clamp(0, (count - 1) as isize) as usize
        };
        if next != self.selected {
            self.selected = next;
            true
        } else {
            false
        }
    }

    pub fn selected_action(&self) -> Option<PaletteAction> {
        let idx = *self
            .filtered
            .get(self.selected.min(self.filtered.len().saturating_sub(1)))?;
        self.entries.get(idx).map(|e| e.action)
    }
}

pub fn execute_action(
    app: &mut EddaApp,
    action: PaletteAction,
    window: &mut Window,
    cx: &mut Context<EddaApp>,
) {
    match action {
        PaletteAction::NewTab => {
            app.new_tab(window, cx);
        }
        PaletteAction::NewWindow => {
            cx.defer(crate::open_window);
        }
        PaletteAction::SplitRight => {
            app.split_active(SplitAxis::Horizontal, window, cx);
        }
        PaletteAction::SplitDown => {
            app.split_active(SplitAxis::Vertical, window, cx);
        }
        PaletteAction::ToggleZoom => {
            app.toggle_zoom(window, cx);
        }
        PaletteAction::ToggleBroadcast => {
            app.toggle_broadcast(cx);
        }
        PaletteAction::ToggleBroadcastAll => {
            app.toggle_broadcast_all(cx);
        }
        PaletteAction::JumpAttention => {
            app.jump_to_next_attention(window, cx);
        }
        PaletteAction::CopyForLlm => {
            app.copy_for_llm(cx);
        }
        PaletteAction::PasteRedacted => {
            if let Some(id) = app.active_pane_id() {
                app.paste_redacted(id, cx);
            }
        }
        PaletteAction::OpenSearch => {
            app.open_search(cx);
        }
        PaletteAction::OpenLiveFilter => {
            app.open_live_filter(cx);
        }
        PaletteAction::TogglePaneDiff => {
            if let Some(id) = app.active_pane_id() {
                app.toggle_pane_diff_baseline(id, cx);
            }
        }
        PaletteAction::ToggleSplitDiff => {
            app.toggle_split_diff(cx);
        }
        PaletteAction::OpenHistory => {
            app.open_history(cx);
        }
        PaletteAction::ClearTerminal => {
            if let Some(id) = app.active_pane_id() {
                app.clear_pane(id);
            }
        }
        PaletteAction::ReloadConfig => {
            app.reload_config(window, cx);
        }
        PaletteAction::MoveTabLeft => {
            app.move_active_tab(-1, cx);
        }
        PaletteAction::MoveTabRight => {
            app.move_active_tab(1, cx);
        }
        PaletteAction::GroupActiveTab => {
            app.create_tab_group_for_tab(app.active_tab, false, cx);
        }
        PaletteAction::ToggleActiveGroupCollapsed => {
            if let Some(gid) = app.tabs.get(app.active_tab).and_then(|t| t.group_id) {
                app.toggle_tab_group_collapsed(gid, window, cx);
            }
        }
        PaletteAction::UngroupActiveTab => {
            app.assign_tab_to_group(app.active_tab, None, cx);
        }
        PaletteAction::ToggleMissionControl => {
            app.toggle_mission_control(cx);
        }
        PaletteAction::OpenSshConnect => {
            app.open_ssh_overlay(cx);
        }
        PaletteAction::DetachTmux => {
            app.detach_active_tmux(cx);
        }
        PaletteAction::SetTheme(idx) => {
            app.set_theme_index(idx, cx);
        }
    }
}

pub fn render(
    app: &EddaApp,
    state: &PaletteState,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let total = state.filtered.len();
    let selected = state.selected.min(total.saturating_sub(1));
    let mono_font = app.font_family.clone();

    // Sliding window so pressing Down scrolls smoothly through all commands & themes.
    let window_start = if selected >= MAX_VISIBLE_ROWS {
        selected + 1 - MAX_VISIBLE_ROWS
    } else {
        0
    };
    let window_end = (window_start + MAX_VISIBLE_ROWS).min(total);

    let mut list = div().flex().flex_col().gap(px(2.0)).overflow_hidden();

    for (vis_idx, &entry_idx) in state.filtered[window_start..window_end]
        .iter()
        .enumerate()
    {
        let idx = window_start + vis_idx;
        let entry = &state.entries[entry_idx];
        let is_sel = idx == selected;
        let action = entry.action;
        let mut row = div()
            .id(("edda-pal-item", idx))
            .h(px(34.0))
            .px(px(10.0))
            .rounded(px(6.0))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(12.0))
            .cursor_pointer()
            .bg(if is_sel {
                t.border_hsla()
            } else {
                hsla(0.0, 0.0, 0.0, 0.0)
            })
            .border_l_2()
            .border_color(if is_sel {
                t.accent_hsla()
            } else {
                hsla(0.0, 0.0, 0.0, 0.0)
            })
            .hover(move |s| s.bg(t.border_hsla()))
            .text_size(px(13.0))
            .font_weight(FontWeight::MEDIUM)
            .text_color(t.fg_hsla())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    this.palette = None;
                    execute_action(this, action, window, cx);
                    window.focus(&this.focus, cx);
                }),
            )
            .child(entry.label.clone());

        if !entry.hint.is_empty() {
            row = row.child(shortcut_badge(entry.hint.clone(), mono_font.clone(), true, t));
        }

        list = list.child(row);
    }

    let footer_text = if total == 0 {
        "Sin resultados · Esc cerrar".to_owned()
    } else {
        format!("{}/{total} · ↑↓ navegar · Enter ejecutar · Esc cerrar", selected + 1)
    };

    let modal = div()
        .id("edda-palette")
        .w(px(480.0))
        .p(px(10.0))
        .rounded(px(12.0))
        .bg(t.tab_active_hsla())
        .border_1()
        .border_color(t.border_hsla())
        .shadow(vec![
            BoxShadow {
                color: hsla(0.0, 0.0, 0.0, 0.55),
                offset: point(px(0.0), px(14.0)),
                blur_radius: px(32.0),
                spread_radius: px(0.0),
                inset: false,
            },
            BoxShadow {
                color: hsla(0.0, 0.0, 0.0, 0.28),
                offset: point(px(0.0), px(2.0)),
                blur_radius: px(6.0),
                spread_radius: px(0.0),
                inset: false,
            },
        ])
        .flex()
        .flex_col()
        .gap(px(8.0))
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
        .on_scroll(cx.listener(|this, event: &ScrollEvent, _, cx| {
            cx.stop_propagation();
            let delta = scroll_delta_steps(event.delta);
            if delta != 0
                && let Some(st) = this.palette.as_mut()
                && st.move_selection(delta, false)
            {
                cx.notify();
            }
        }))
        .child(
            div()
                .h(px(36.0))
                .px(px(10.0))
                .rounded(px(7.0))
                .bg(t.bar_hsla())
                .border_1()
                .border_color(t.accent_hsla().opacity(0.65))
                .flex()
                .items_center()
                .overflow_hidden()
                .text_size(px(13.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla())
                .child(state.input.render_styled(Some("Escribe un comando o tema..."), false, t)),
        )
        .child(list)
        .child(
            div()
                .pt(px(6.0))
                .px(px(4.0))
                .border_t_1()
                .border_color(t.border_hsla())
                .text_size(px(11.0))
                .text_color(t.muted_hsla())
                .child(SharedString::from(footer_text)),
        );

    div()
        .id("edda-palette-backdrop")
        .absolute()
        .inset_0()
        .pt(px(TITLEBAR_HEIGHT + 44.0))
        .flex()
        .justify_center()
        .items_start()
        .bg(hsla(0.0, 0.0, 0.0, 0.25))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                this.palette = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(|this, _, window, cx| {
                this.palette = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .on_scroll(|_, _, cx| cx.stop_propagation())
        .child(modal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palette_uses_dynamic_keybindings_and_caches_filter() {
        let kb = KeybindingsConfig {
            new_tab: "alt+t".to_owned(),
            ..Default::default()
        };
        let mut st = PaletteState::new(&kb);
        assert!(st.entries.iter().any(|e| e.hint.as_ref() == "Alt+T"));

        st.input.insert_str("alt+t");
        st.refilter();
        assert_eq!(st.filtered.len(), 1);
        assert!(matches!(st.selected_action(), Some(PaletteAction::NewTab)));

        st.input.clear();
        st.refilter();
        assert_eq!(st.filtered.len(), st.entries.len());
        assert!(st.move_selection(-1, true));
        assert_eq!(st.selected, st.entries.len() - 1);
    }
}
