//! Settings Appearance section (theme, language, font size, line height, and window opacity).

use gpui::{Context, Div, FontWeight, IntoElement, ParentElement, SharedString, Styled, div, px};

use crate::app::EddaApp;
use crate::i18n::Language;
use crate::theme::{THEMES, Theme};
use crate::ui::ds::{status_dot, text};

use super::controls::{
    dropdown_control, dropdown_option, plain_label, row_shell, seg_btn, seg_group, toggle_btn,
};
use super::{SettingsDropdown, SettingsOverlayState};

fn theme_swatch_label(th: Theme, dot_size: f32, weight: FontWeight, fg: gpui::Hsla) -> gpui::AnyElement {
    div()
        .flex()
        .items_center()
        .gap(px(5.0))
        .child(status_dot(th.bg_hsla(), dot_size))
        .child(status_dot(th.accent_hsla(), dot_size))
        .child(status_dot(th.fg_hsla(), dot_size))
        .child(
            div()
                .pl(px(4.0))
                .text_size(text::base())
                .font_weight(weight)
                .text_color(fg)
                .child(th.label),
        )
        .into_any_element()
}

pub(super) fn render_appearance(
    app: &EddaApp,
    state: &SettingsOverlayState,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let is_en = lang == Language::En;
    let current_theme = app.theme();

    let theme_open = state.open_dropdown == Some(SettingsDropdown::Theme);
    let theme_items = if theme_open {
        THEMES
            .iter()
            .enumerate()
            .map(|(idx, th)| {
                let active = current_theme.id == th.id;
                let weight = if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL };
                dropdown_option(
                    ("settings-theme-opt", idx),
                    active,
                    theme_swatch_label(*th, 7.5, weight, t.fg_hsla()),
                    t,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.apply_settings_theme(idx, cx);
                        if let Some(st) = this.settings_overlay.as_mut() {
                            st.open_dropdown = None;
                        }
                        cx.notify();
                    }),
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    let theme_control = dropdown_control(
        "settings-theme-dropdown",
        "settings-theme-menu",
        theme_open,
        SettingsDropdown::Theme,
        theme_swatch_label(current_theme, 8.0, FontWeight::MEDIUM, t.fg_hsla()),
        theme_items,
        t,
        cx,
    );

    let lang_open = state.open_dropdown == Some(SettingsDropdown::Language);
    let lang_label = |l: Language| match l {
        Language::Es => "Español",
        Language::En => "English",
    };
    let lang_items = if lang_open {
        [Language::Es, Language::En]
            .into_iter()
            .map(|opt| {
                let active = lang == opt;
                let weight = if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL };
                dropdown_option(
                    ("settings-lang-opt", opt as usize),
                    active,
                    plain_label(lang_label(opt), weight, t.fg_hsla()),
                    t,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.apply_settings_language(opt, cx);
                        if let Some(st) = this.settings_overlay.as_mut() {
                            st.open_dropdown = None;
                        }
                        cx.notify();
                    }),
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    let lang_control = dropdown_control(
        "settings-lang-dropdown",
        "settings-lang-menu",
        lang_open,
        SettingsDropdown::Language,
        plain_label(lang_label(lang), FontWeight::MEDIUM, t.fg_hsla()),
        lang_items,
        t,
        cx,
    );

    let font_open = state.open_dropdown == Some(SettingsDropdown::FontFamily);
    let cur_font = app.config.font.family.as_str();
    let font_items = if font_open {
        app.available_fonts
            .iter()
            .enumerate()
            .map(|(idx, fam)| {
                let active = fam == cur_font;
                let weight = if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL };
                let fam_owned = fam.clone();
                dropdown_option(
                    ("settings-font-fam-opt", idx),
                    active,
                    plain_label(fam_owned.clone(), weight, t.fg_hsla()),
                    t,
                    cx.listener(move |this, _, window, cx| {
                        cx.stop_propagation();
                        this.apply_settings_font_family(fam_owned.clone(), window, cx);
                        if let Some(st) = this.settings_overlay.as_mut() {
                            st.open_dropdown = None;
                        }
                        cx.notify();
                    }),
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    let font_family_control = dropdown_control(
        "settings-font-fam-dropdown",
        "settings-font-fam-menu",
        font_open,
        SettingsDropdown::FontFamily,
        plain_label(cur_font.to_owned(), FontWeight::MEDIUM, t.fg_hsla()),
        font_items,
        t,
        cx,
    );

    let ligatures_toggle = toggle_btn(
        "settings-ligatures",
        app.config.font.ligatures,
        lang,
        t,
        cx.listener(|this, _, _, cx| {
            cx.stop_propagation();
            let next = !this.config.font.ligatures;
            this.apply_settings_ligatures(next, cx);
        }),
    );

    let font_stepper = seg_group(t)
        .child(seg_btn(
            "settings-font-dec",
            "−",
            false,
            t,
            cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                this.apply_settings_font_delta(-0.5, window, cx);
            }),
        ))
        .child(
            div()
                .min_w(px(56.0))
                .text_center()
                .font_family(app.font_family.clone())
                .text_size(text::xs())
                .text_color(t.fg_hsla())
                .child(SharedString::from(format!("{:.1} pt", app.font_size))),
        )
        .child(seg_btn(
            "settings-font-inc",
            "+",
            false,
            t,
            cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                this.apply_settings_font_delta(0.5, window, cx);
            }),
        ))
        .into_any_element();

    let lh_stepper = seg_group(t)
        .child(seg_btn(
            "settings-lh-dec",
            "−",
            false,
            t,
            cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                this.apply_settings_line_height_delta(-0.05, window, cx);
            }),
        ))
        .child(
            div()
                .min_w(px(56.0))
                .text_center()
                .font_family(app.font_family.clone())
                .text_size(text::xs())
                .text_color(t.fg_hsla())
                .child(SharedString::from(format!(
                    "{:.2}",
                    app.config.font.line_height
                ))),
        )
        .child(seg_btn(
            "settings-lh-inc",
            "+",
            false,
            t,
            cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                this.apply_settings_line_height_delta(0.05, window, cx);
            }),
        ))
        .into_any_element();

    let cur_op = (app.window_opacity() * 100.0).round() as u32;
    let op_open = state.open_dropdown == Some(SettingsDropdown::Opacity);
    let op_label = |pct: u32| format!("{pct}%");
    let op_items = if op_open {
        [100u32, 95, 90, 85, 80, 75, 70]
            .into_iter()
            .map(|pct| {
                let val = pct as f32 / 100.0;
                let active = cur_op == pct;
                let weight = if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL };
                dropdown_option(
                    ("settings-op-opt", pct as usize),
                    active,
                    plain_label(op_label(pct), weight, t.fg_hsla()),
                    t,
                    cx.listener(move |this, _, window, cx| {
                        cx.stop_propagation();
                        this.apply_settings_opacity(val, window, cx);
                        if let Some(st) = this.settings_overlay.as_mut() {
                            st.open_dropdown = None;
                        }
                        cx.notify();
                    }),
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    let op_control = dropdown_control(
        "settings-op-dropdown",
        "settings-op-menu",
        op_open,
        SettingsDropdown::Opacity,
        plain_label(op_label(cur_op), FontWeight::MEDIUM, t.fg_hsla()),
        op_items,
        t,
        cx,
    );

    let blur_toggle = toggle_btn(
        "settings-blur",
        app.config.window.blur,
        lang,
        t,
        cx.listener(|this, _, window, cx| {
            cx.stop_propagation();
            let next = !this.config.window.blur;
            this.apply_settings_blur(next, window, cx);
        }),
    );

    div()
        .flex()
        .flex_col()
        .child(row_shell(if is_en { "Theme" } else { "Tema" }, None, theme_control, false, t))
        .child(row_shell(if is_en { "Language" } else { "Idioma" }, None, lang_control, false, t))
        .child(row_shell(if is_en { "Font family" } else { "Fuente" }, None, font_family_control, false, t))
        .child(row_shell(if is_en { "Font ligatures" } else { "Ligaduras de fuente" }, None, ligatures_toggle, false, t))
        .child(row_shell(if is_en { "Font size" } else { "Tamaño de fuente" }, None, font_stepper, false, t))
        .child(row_shell(if is_en { "Line height" } else { "Interlineado" }, None, lh_stepper, false, t))
        .child(row_shell(if is_en { "Window opacity" } else { "Opacidad de ventana" }, None, op_control, false, t))
        .child(row_shell(
            if is_en { "Background blur" } else { "Desenfoque de fondo" },
            Some(if is_en {
                "Mica / Vibrancy when opacity < 100%"
            } else {
                "Mica / Vibrancy cuando la opacidad es < 100%"
            }),
            blur_toggle,
            true,
            t,
        ))
}
