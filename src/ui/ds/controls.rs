//! Keyboard-accessible checkboxes, segmented buttons and dropdowns.
use super::{backdrop, radius, space, text};
use crate::theme::Theme;
use gpui::{AnimationExt, SpringAnimation, SpringConfig, Transformation, radians, svg};
use gpui::{
    AnyElement, Div, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px,
};
const CONTROL_SPRING: SpringConfig = SpringConfig::new(2304., 96., 1.);
const CHECK: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="black" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M3.3 8.3l3.1 3.1 6.3-7"/></svg>"#;
const CHEVRON: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="black" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6l4 4 4-4"/></svg>"#;

fn transition(on: bool) -> SpringAnimation<f32> {
    SpringAnimation::new(CONTROL_SPRING)
        .to(if on { 1.0 } else { 0.0 })
        .with_epsilon(0.005)
}

pub(crate) fn chevron() -> gpui::Svg {
    svg().data(CHEVRON).size(px(14.)).flex_shrink_0()
}

pub(crate) fn check_mark(color: gpui::Hsla) -> gpui::Svg {
    svg()
        .data(CHECK)
        .size(px(14.))
        .flex_shrink_0()
        .text_color(color)
}

pub(crate) fn seg_group(t: Theme) -> Div {
    div()
        .p(space::xxs())
        .rounded(radius::md())
        .bg(t.fg_hsla().opacity(0.045))
        .border_1()
        .border_color(t.fg_hsla().opacity(0.09))
        .flex()
        .items_center()
        .gap(space::xxs())
}

pub(crate) fn seg_btn(
    row: isize,
    id: impl Into<gpui::ElementId>,
    label: impl Into<SharedString>,
    active: bool,
    t: Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .h(px(24.0))
        .px(space::md())
        .rounded(radius::sm())
        .bg(if active {
            t.tab_active_hsla()
        } else {
            backdrop::transparent()
        })
        .border_1()
        .border_color(if active {
            t.border_hsla().opacity(0.9)
        } else {
            backdrop::transparent()
        })
        .cursor_pointer()
        .flex()
        .items_center()
        .text_size(text::xs())
        .font_weight(if active {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::MEDIUM
        })
        .text_color(if active {
            t.fg_hsla()
        } else {
            t.fg_hsla().opacity(0.70)
        })
        .hover(move |s| {
            if active {
                s
            } else {
                s.text_color(t.fg_hsla()).bg(t.fg_hsla().opacity(0.07))
            }
        })
        .tab_index(row)
        .focus(move |s| {
            s.border_color(t.accent_hsla())
                .bg(t.accent_hsla().opacity(0.35))
        })
        .on_click(on_click)
        .child(label.into())
}

pub(crate) fn checkbox(
    row: isize,
    id: &'static str,
    enabled: bool,
    t: Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> AnyElement {
    let fill = t.accent_hsla().blend(t.fg_hsla().opacity(0.48));
    let outline = t.fg_hsla().opacity(0.55);
    // Keep an ample click target and a separate keyboard focus ring.
    div()
        .id(id)
        .size(px(32.))
        .flex_shrink_0()
        .rounded(radius::md())
        .border_1()
        .border_color(backdrop::transparent())
        .cursor_pointer()
        .flex()
        .items_center()
        .justify_center()
        .tab_index(row)
        .hover(move |s| s.bg(t.fg_hsla().opacity(0.055)))
        .focus(move |s| s.border_color(t.accent_hsla()))
        .on_click(on_click)
        .child(
            div()
                .size(px(16.))
                .rounded(px(5.))
                .border_1()
                .flex()
                .items_center()
                .justify_center()
                .with_spring("check", transition(enabled), move |el, level| {
                    let level = level.clamp(0., 1.);
                    el.bg(fill.opacity(level))
                        .border_color(outline.blend(fill.opacity(level)))
                        .child(check_mark(t.bg_hsla()).opacity(level))
                }),
        )
        .into_any_element()
}

pub(crate) const DROPDOWN_WIDTH: f32 = 200.0;

pub fn dropdown(
    row: isize,
    id: &'static str,
    content: AnyElement,
    is_open: bool,
    t: Theme,
    click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> gpui::Stateful<Div> {
    div()
        .id(id)
        .tab_index(row)
        .w(px(DROPDOWN_WIDTH))
        .h(px(30.))
        .px(space::md())
        .rounded(radius::md())
        .bg(t.fg_hsla().opacity(0.045))
        .border_1()
        .border_color(t.fg_hsla().opacity(0.09))
        .hover(move |s| s.bg(t.fg_hsla().opacity(0.08)))
        .focus(move |s| s.border_color(t.accent_hsla()))
        .cursor_pointer()
        .flex()
        .items_center()
        .gap(space::sm())
        .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_click(click)
        .child(
            div()
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .flex()
                .child(content),
        )
        .child(
            chevron()
                .text_color(t.muted_hsla())
                .with_spring("chevron", transition(is_open), move |icon, level| {
                    icon.with_transformation(Transformation::rotate(radians(
                        level * std::f32::consts::PI,
                    )))
                }),
        )
}

/// Common focused input surface for command, history and SSH dialogs.
pub fn text_field(t: Theme) -> Div {
    div()
        .h(px(36.))
        .flex_shrink_0()
        .px(space::md())
        .rounded(radius::md())
        .bg(t.bar_hsla())
        .border_1()
        .border_color(t.accent_hsla().opacity(0.75))
        .flex()
        .items_center()
        .gap(space::md())
        .overflow_hidden()
        .text_size(text::lg())
        .text_color(t.fg_hsla())
}
