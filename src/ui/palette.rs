//! Quick Command Palette (`Ctrl+Shift+P`) for actions and live theme switching.

use gpui::{
    BoxShadow, Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement,
    ScrollDelta, ScrollEvent, SharedString, Styled, Window, div, hsla, point, px,
};

use crate::app::{EddaApp, TITLEBAR_HEIGHT};
use crate::pane::SplitAxis;
use crate::theme::{THEMES, Theme};
use crate::ui::shortcut_badge;

const MAX_VISIBLE_ROWS: usize = 9;

#[derive(Debug, Clone, Default)]
pub struct PaletteState {
    pub query: String,
    pub selected: usize,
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
    ClearTerminal,
    ReloadConfig,
    MoveTabLeft,
    MoveTabRight,
    SetTheme(usize),
}

pub struct PaletteEntry {
    pub label: String,
    pub hint: &'static str,
    pub action: PaletteAction,
}

pub fn filtered_entries(query: &str) -> Vec<PaletteEntry> {
    let mut all = vec![
        PaletteEntry {
            label: "Nueva pestaña".to_owned(),
            hint: "Ctrl+Shift+T",
            action: PaletteAction::NewTab,
        },
        PaletteEntry {
            label: "Nueva ventana".to_owned(),
            hint: "Ctrl+Shift+N",
            action: PaletteAction::NewWindow,
        },
        PaletteEntry {
            label: "Dividir a la derecha".to_owned(),
            hint: "Ctrl+Shift+O",
            action: PaletteAction::SplitRight,
        },
        PaletteEntry {
            label: "Dividir abajo".to_owned(),
            hint: "Ctrl+Shift+E",
            action: PaletteAction::SplitDown,
        },
        PaletteEntry {
            label: "Zoom / Restaurar panel".to_owned(),
            hint: "Ctrl+Shift+Z",
            action: PaletteAction::ToggleZoom,
        },
        PaletteEntry {
            label: "Broadcast (grupo / splits)".to_owned(),
            hint: "Ctrl+Shift+B",
            action: PaletteAction::ToggleBroadcast,
        },
        PaletteEntry {
            label: "Broadcast a toda la ventana".to_owned(),
            hint: "",
            action: PaletteAction::ToggleBroadcastAll,
        },
        PaletteEntry {
            label: "Copiar para LLM (Secret Shield)".to_owned(),
            hint: "Ctrl+Shift+Y",
            action: PaletteAction::CopyForLlm,
        },
        PaletteEntry {
            label: "Pegar redactado (Secret Shield)".to_owned(),
            hint: "Ctrl+Alt+V",
            action: PaletteAction::PasteRedacted,
        },
        PaletteEntry {
            label: "Ir a pestaña esperando (Agent Radar)".to_owned(),
            hint: "Ctrl+Shift+Space",
            action: PaletteAction::JumpAttention,
        },
        PaletteEntry {
            label: "Buscar en scrollback".to_owned(),
            hint: "Ctrl+Shift+F",
            action: PaletteAction::OpenSearch,
        },
        PaletteEntry {
            label: "Limpiar terminal".to_owned(),
            hint: "",
            action: PaletteAction::ClearTerminal,
        },
        PaletteEntry {
            label: "Mover pestaña a la izquierda".to_owned(),
            hint: "Ctrl+Shift+PgUp",
            action: PaletteAction::MoveTabLeft,
        },
        PaletteEntry {
            label: "Mover pestaña a la derecha".to_owned(),
            hint: "Ctrl+Shift+PgDn",
            action: PaletteAction::MoveTabRight,
        },
        PaletteEntry {
            label: "Recargar configuración".to_owned(),
            hint: "Ctrl+Shift+,",
            action: PaletteAction::ReloadConfig,
        },
    ];

    for (idx, theme) in THEMES.iter().enumerate() {
        all.push(PaletteEntry {
            label: format!("Tema: {}", theme.label),
            hint: theme.id,
            action: PaletteAction::SetTheme(idx),
        });
    }

    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return all;
    }
    all.into_iter()
        .filter(|e| e.label.to_lowercase().contains(&q) || e.hint.to_lowercase().contains(&q))
        .collect()
}

pub fn execute_action(
    app: &mut EddaApp,
    action: PaletteAction,
    window: &mut Window,
    cx: &mut Context<EddaApp>,
) {
    match action {
        PaletteAction::NewTab => {
            app.new_tab();
            cx.notify();
        }
        PaletteAction::NewWindow => {
            cx.defer(|cx| crate::open_window(cx));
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
            app.toggle_broadcast();
            cx.notify();
        }
        PaletteAction::ToggleBroadcastAll => {
            app.toggle_broadcast_all();
            cx.notify();
        }
        PaletteAction::JumpAttention => {
            app.jump_to_next_attention(window, cx);
        }
        PaletteAction::CopyForLlm => {
            app.copy_for_llm(cx);
        }
        PaletteAction::PasteRedacted => {
            if let Some(id) = app.active_pane_id_pub() {
                app.paste_redacted(id, cx);
            }
        }
        PaletteAction::OpenSearch => {
            app.open_search(cx);
        }
        PaletteAction::ClearTerminal => {
            if let Some(id) = app.active_pane_id_pub() {
                app.clear_pane(id);
            }
        }
        PaletteAction::ReloadConfig => {
            app.reload_config_pub(cx);
            cx.notify();
        }
        PaletteAction::MoveTabLeft => {
            app.move_active_tab(-1, cx);
        }
        PaletteAction::MoveTabRight => {
            app.move_active_tab(1, cx);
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
    let entries = filtered_entries(&state.query);
    let total = entries.len();
    let selected = state.selected.min(total.saturating_sub(1));
    let mono_font: SharedString = app.config.font.family.clone().into();

    // Sliding window so pressing Down scrolls smoothly through all commands & themes.
    let window_start = if selected >= MAX_VISIBLE_ROWS {
        selected + 1 - MAX_VISIBLE_ROWS
    } else {
        0
    };
    let window_end = (window_start + MAX_VISIBLE_ROWS).min(total);

    let query_display = if state.query.is_empty() {
        "Escribe un comando o tema...".to_owned()
    } else {
        format!("{}│", state.query)
    };

    let mut list = div().flex().flex_col().gap(px(2.0)).overflow_hidden();

    for (idx, entry) in entries
        .into_iter()
        .enumerate()
        .skip(window_start)
        .take(window_end - window_start)
    {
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
            .child(SharedString::from(entry.label));

        if !entry.hint.is_empty() {
            row = row.child(shortcut_badge(entry.hint, mono_font.clone(), true, t));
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
        .on_scroll(cx.listener(|this, event: &ScrollEvent, _, cx| {
            cx.stop_propagation();
            let delta = match event.delta {
                ScrollDelta::Lines(pt) => -pt.y.round() as isize,
                ScrollDelta::Pixels(pt) => -(f32::from(pt.y) / 24.0).round() as isize,
            };
            if delta != 0
                && let Some(st) = this.palette.as_mut()
            {
                let total = filtered_entries(&st.query).len();
                if total > 0 {
                    st.selected =
                        (st.selected as isize + delta).clamp(0, (total - 1) as isize) as usize;
                    cx.notify();
                }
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
                .text_size(px(13.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(if state.query.is_empty() {
                    t.muted_hsla()
                } else {
                    t.fg_hsla()
                })
                .child(SharedString::from(query_display)),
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
            cx.listener(|this, _, _, cx| {
                this.palette = None;
                cx.notify();
            }),
        )
        .child(modal)
}
