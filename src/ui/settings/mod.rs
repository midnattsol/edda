//! Full-viewport Settings screen (`Ctrl+,` / `Cmd+,`) with a left-anchored navigation sidebar
//! and a clean hairline-divided content canvas.

mod agents_shortcuts;
mod controls;
mod sections;
mod terminal_section;

use gpui::{
    Context, Div, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement,
    StatefulInteractiveElement, Styled, div, px,
};

use crate::app::EddaApp;
use crate::config::{ControlScope, CursorBlinkConfig, EddaConfig};
use crate::i18n::Language;
use crate::theme::Theme;
use crate::ui::ds::{TITLEBAR_HEIGHT, backdrop, radius, space, text, tooltip};

use agents_shortcuts::{render_agents, render_shortcuts};
use sections::render_appearance;
use terminal_section::render_terminal;
pub(crate) use terminal_section::shell_profile_options;

pub(crate) const OPACITY_STOPS: [u32; 7] = [100, 95, 90, 85, 80, 75, 70];
pub(crate) const CURSOR_BLINK_OPTIONS: [CursorBlinkConfig; 3] = [
    CursorBlinkConfig::Auto,
    CursorBlinkConfig::On,
    CursorBlinkConfig::Off,
];
pub(crate) const SCROLLBACK_OPTIONS: [usize; 5] = [1_000, 5_000, 10_000, 25_000, 0];
pub(crate) const NOTIFY_SECS_OPTIONS: [u64; 4] = [0, 10, 30, 60];
pub(crate) const CONTROL_SCOPE_OPTIONS: [ControlScope; 3] =
    [ControlScope::None, ControlScope::Shared, ControlScope::All];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsTab {
    #[default]
    Appearance,
    Terminal,
    Agents,
    Shortcuts,
}

impl SettingsTab {
    pub const ALL: [Self; 4] = [
        Self::Appearance,
        Self::Terminal,
        Self::Agents,
        Self::Shortcuts,
    ];

    pub fn next(self) -> Self {
        match self {
            Self::Appearance => Self::Terminal,
            Self::Terminal => Self::Agents,
            Self::Agents => Self::Shortcuts,
            Self::Shortcuts => Self::Appearance,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Appearance => Self::Shortcuts,
            Self::Terminal => Self::Appearance,
            Self::Agents => Self::Terminal,
            Self::Shortcuts => Self::Agents,
        }
    }

    pub(super) fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Appearance, Language::En) => "Appearance",
            (Self::Appearance, Language::Es) => "Apariencia",
            (Self::Terminal, Language::En) => "Terminal",
            (Self::Terminal, Language::Es) => "Terminal",
            (Self::Agents, Language::En) => "AI & Agents",
            (Self::Agents, Language::Es) => "Agentes IA",
            (Self::Shortcuts, Language::En) => "Shortcuts",
            (Self::Shortcuts, Language::Es) => "Atajos",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsDropdown {
    Theme,
    Language,
    FontFamily,
    Opacity,
    Shell,
    CursorBlink,
    Persistence,
    Scrollback,
    NotifyLongCommand,
    AllowRead,
    AllowSend,
}

#[derive(Debug, Clone, Default)]
pub struct SettingsOverlayState {
    pub highlighted: usize,
    pub option_scroll: gpui::ScrollHandle,
    pub page_scroll: gpui::ScrollHandle,
    pub active_tab: SettingsTab,
    pub open_dropdown: Option<SettingsDropdown>,
}

pub fn render_settings_overlay(
    app: &EddaApp,
    state: &SettingsOverlayState,
    width: f32,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let lang = app.language();
    let op = app.window_opacity();
    let narrow = width < 720.;
    let (title, back_lbl, open_toml_lbl) = match lang {
        Language::En => ("SETTINGS", "← Back", "Open config.toml"),
        Language::Es => ("AJUSTES", "← Volver", "Abrir config.toml"),
    };

    // Left-anchored subtle sidebar with hairline right divider
    let mut nav_list = div().flex().flex_col().gap(space::xxs());
    for tab in SettingsTab::ALL {
        let active = state.active_tab == tab;
        nav_list = nav_list.child(
            div()
                .id(("settings-tab", tab as usize))
                .h(px(32.0))
                .px(space::md())
                .rounded(radius::md())
                .bg(if active {
                    t.fg_hsla().opacity(0.08)
                } else {
                    backdrop::transparent()
                })
                .hover(move |s| {
                    if active {
                        s
                    } else {
                        s.bg(t.fg_hsla().opacity(0.04))
                    }
                })
                .cursor_pointer()
                .flex()
                .items_center()
                .text_size(text::lg())
                .font_weight(if active {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::MEDIUM
                })
                .text_color(if active {
                    t.fg_hsla()
                } else {
                    t.fg_hsla().opacity(0.72)
                })
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, window, cx| {
                        cx.stop_propagation();
                        window.focus(&this.focus, cx);
                        if let Some(st) = this.settings_overlay.as_mut() {
                            st.page_scroll.set_offset(Default::default());
                            st.active_tab = tab;
                            st.open_dropdown = None;
                            cx.notify();
                        }
                    }),
                )
                .child(tab.label(lang)),
        );
    }

    let sidebar = div()
        .w(px(if narrow { 136. } else { 220. }))
        .h_full()
        .flex_shrink_0()
        .bg(t.bar_hsla().opacity(op))
        .border_r_1()
        .border_color(t.border_hsla().opacity(0.5))
        .px(if narrow { space::sm() } else { space::xl() })
        .py(if narrow { space::md() } else { space::xl() })
        .flex()
        .flex_col()
        .justify_between()
        .child(
            div()
                .flex()
                .flex_col()
                .gap(if narrow { space::xs() } else { space::xl() })
                .child(
                    div()
                        .id("settings-back")
                        .w_full()
                        .h(px(32.0))
                        .px(space::md())
                        .rounded(radius::md())
                        .bg(t.fg_hsla().opacity(0.06))
                        .border_1()
                        .border_color(t.border_hsla().opacity(0.75))
                        .hover(move |s| s.bg(t.fg_hsla().opacity(0.12)).text_color(t.fg_hsla()))
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .gap(space::sm())
                        .text_size(text::lg())
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(t.fg_hsla().opacity(0.9))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                cx.stop_propagation();
                                this.settings_overlay = None;
                                window.focus(&this.focus, cx);
                                cx.notify();
                            }),
                        )
                        .child(back_lbl),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(space::sm())
                        .pt(space::xs())
                        .child(
                            div()
                                .px(space::md())
                                .text_size(text::xs())
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(t.muted_hsla())
                                .child(title),
                        )
                        .child(nav_list),
                ),
        )
        .child({
            let config_path_tip = EddaConfig::config_path()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "~/.config/edda/config.toml".to_owned());
            div()
                .pt(space::md())
                .border_t_1()
                .border_color(t.border_hsla().opacity(0.45))
                .child(
                    div()
                        .id("settings-open-toml")
                        .tab_index(isize::MAX)
                        .focus(move |s| s.border_color(t.accent_hsla()))
                        .tooltip(tooltip(config_path_tip, t))
                        .w_full()
                        .h(px(32.0))
                        .px(space::md())
                        .rounded(radius::md())
                        .bg(t.fg_hsla().opacity(0.06))
                        .border_1()
                        .border_color(t.border_hsla().opacity(0.8))
                        .hover(move |s| s.bg(t.fg_hsla().opacity(0.12)).text_color(t.fg_hsla()))
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(text::base())
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(t.fg_hsla().opacity(0.85))
                        .on_click(cx.listener(|this, _, _, cx| this.open_config_file_in_editor(cx)))
                        .child(if narrow { "config.toml" } else { open_toml_lbl }),
                )
        });

    let section_body: Div = match state.active_tab {
        SettingsTab::Appearance => render_appearance(app, state, lang, t, cx),
        SettingsTab::Terminal => render_terminal(app, state, lang, t, cx),
        SettingsTab::Agents => render_agents(app, state, lang, t, cx),
        SettingsTab::Shortcuts => render_shortcuts(app, lang, t),
    };

    let content_header = div()
        .w_full()
        .max_w(px(680.0))
        .pb(space::lg())
        .border_b_1()
        .border_color(t.border_hsla().opacity(0.45))
        .flex()
        .items_center()
        .child(
            div()
                .text_size(text::heading())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.fg_hsla())
                .child(state.active_tab.label(lang)),
        )
        .child(div().flex_1())
        .child(
            div()
                .text_size(text::xs())
                .text_color(t.muted_hsla())
                .child(if lang == Language::En {
                    "Saved automatically"
                } else {
                    "Guardado automático"
                }),
        );

    let content_pane = div()
        .id("edda-settings-scroll")
        .flex_1()
        .h_full()
        .min_w(px(0.0))
        .bg(t.bg_hsla().opacity(op))
        .px(if narrow { space::lg() } else { px(40.) })
        .py(if narrow { space::lg() } else { px(28.) })
        .flex()
        .flex_col()
        .items_center()
        .gap(space::md())
        .child(content_header.flex_shrink_0())
        .child(
            section_body
                .id(("settings-body", state.active_tab as usize))
                .flex_1()
                .min_h_0()
                .w_full()
                .max_w(px(680.0))
                .overflow_y_scroll()
                .track_scroll(&state.page_scroll),
        );

    div()
        .id("edda-settings-fullscreen")
        .occlude()
        .absolute()
        .top(px(TITLEBAR_HEIGHT))
        .left_0()
        .right_0()
        .bottom_0()
        .flex()
        .flex_row()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(st) = this.settings_overlay.as_mut()
                    && st.open_dropdown.take().is_some()
                {
                    cx.notify();
                }
            }),
        )
        .on_scroll(|_, _, cx| cx.stop_propagation())
        .child(sidebar)
        .child(content_pane)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_tabs_cycle_both_directions() {
        let mut tab = SettingsTab::Appearance;
        for expected in [
            SettingsTab::Terminal,
            SettingsTab::Agents,
            SettingsTab::Shortcuts,
            SettingsTab::Appearance,
        ] {
            tab = tab.next();
            assert_eq!(tab, expected);
        }
        assert_eq!(SettingsTab::Appearance.prev(), SettingsTab::Shortcuts);
        assert_eq!(SettingsTab::Terminal.prev(), SettingsTab::Appearance);
    }

    #[test]
    fn config_save_round_trips_settings_and_workspaces() {
        let dir = std::env::temp_dir().join(format!("edda-cfg-save-{}", std::process::id()));
        let path = dir.join("config.toml");
        let mut cfg = EddaConfig {
            theme: "nord".to_owned(),
            ..Default::default()
        };
        cfg.window.opacity = 0.9;
        cfg.terminal.shell_integration = true;
        cfg.control.allow_spawn = false;

        cfg.save_to(&path).expect("save config");
        let raw = std::fs::read_to_string(&path).expect("read saved config");
        let loaded: EddaConfig = toml::from_str(&raw).expect("parse saved config");
        assert_eq!(loaded.theme, "nord");
        assert!((loaded.window.opacity - 0.9).abs() < 1e-5);
        assert!(loaded.terminal.shell_integration);
        assert!(!loaded.control.allow_spawn);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
