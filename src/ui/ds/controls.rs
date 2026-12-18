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

pub(crate) fn transition(on: bool) -> SpringAnimation<f32> {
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
            t.panel_hsla()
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
        .text_size(text::lg())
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

pub(crate) fn disabled_checkbox(checked: bool, t: Theme) -> AnyElement {
    let mut mark = div()
        .size(px(16.))
        .rounded(px(5.))
        .border_1()
        .border_color(t.fg_hsla().opacity(0.55))
        .flex()
        .items_center()
        .justify_center();
    if checked {
        mark = mark.child(check_mark(t.fg_hsla()));
    }
    div()
        .size(px(32.))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .opacity(0.45)
        .child(mark)
        .into_any_element()
}

pub(crate) fn checkbox(
    row: isize,
    id: impl Into<gpui::ElementId>,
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
        .hover(move |s| s.bg(t.row_hover_hsla()))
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

/// Shared geometry and theme states for controls in a settings row.
fn field_surface(id: impl Into<gpui::ElementId>, t: Theme) -> gpui::Stateful<Div> {
    div()
        .id(id)
        .w(px(DROPDOWN_WIDTH))
        .h(px(30.))
        .px(space::md())
        .rounded(radius::md())
        .bg(t.fg_hsla().opacity(0.045))
        .border_1()
        .border_color(t.fg_hsla().opacity(0.09))
        .hover(move |s| s.bg(t.fg_hsla().opacity(0.08)))
        .focus(move |s| s.border_color(t.accent_hsla()))
}

pub(crate) fn text_field(
    id: impl Into<gpui::ElementId>,
    selected: bool,
    t: Theme,
) -> gpui::Stateful<Div> {
    let field = field_surface(id, t)
        .min_w_0()
        .overflow_hidden()
        .flex()
        .items_center()
        .text_size(text::xl())
        .text_color(t.fg_hsla())
        .cursor_text();
    if selected {
        field.border_color(t.accent_hsla().opacity(0.65))
    } else {
        field
    }
}

pub(crate) fn color_swatch(
    id: impl Into<gpui::ElementId>,
    color: gpui::Hsla,
    selected: bool,
    t: Theme,
) -> gpui::Stateful<Div> {
    div()
        .id(id)
        .size(px(30.))
        .rounded(radius::md())
        .border_1()
        .border_color(backdrop::transparent())
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .hover(move |s| s.bg(t.row_hover_hsla()))
        .focus(move |s| s.border_color(t.accent_hsla()))
        .child(
            div()
                .size(px(16.))
                .rounded_full()
                .bg(color)
                .flex()
                .items_center()
                .justify_center()
                .child(check_mark(t.bg_hsla()).with_spring(
                    "selection",
                    transition(selected),
                    |el, v| el.opacity(v.clamp(0., 1.)),
                )),
        )
}

pub fn dropdown(
    row: isize,
    id: &'static str,
    content: AnyElement,
    is_open: bool,
    t: Theme,
    click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> gpui::Stateful<Div> {
    field_surface(id, t)
        .tab_index(row)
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
        .child(chevron().text_color(t.muted_hsla()).with_spring(
            "chevron",
            transition(is_open),
            move |icon, level| {
                icon.with_transformation(Transformation::rotate(radians(
                    level * std::f32::consts::PI,
                )))
            },
        ))
}

pub(crate) fn row_shell(
    label: impl IntoElement,
    hint: Option<&'static str>,
    control: AnyElement,
    is_last: bool,
    t: Theme,
) -> Div {
    let mut left = div()
        .flex_1()
        .min_w(px(144.))
        .flex()
        .flex_col()
        .gap(space::xxs())
        .child(
            div()
                .min_w_0()
                .text_size(text::xl())
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla())
                .child(label),
        );
    if let Some(sub) = hint {
        left = left.child(
            div()
                .text_size(text::lg())
                .text_color(t.fg_hsla().opacity(0.75))
                .child(sub),
        );
    }
    let mut row = div()
        .flex_shrink_0()
        .min_h(px(52.0))
        .py(space::md())
        .flex()
        .items_center()
        .justify_between()
        .flex_wrap()
        .gap_x(space::md())
        .gap_y(space::xs())
        .child(left)
        .child(control);
    if !is_last {
        row = row.border_b_1().border_color(t.border_hsla().opacity(0.45));
    }
    row
}

pub(crate) fn dropdown_option(active: bool, content: AnyElement, t: Theme) -> AnyElement {
    div()
        .flex()
        .w_full()
        .items_center()
        .justify_between()
        .child(div().min_w_0().overflow_hidden().child(content))
        .child(check_mark(t.accent_hsla()).opacity(if active { 1. } else { 0. }))
        .into_any_element()
}

pub(crate) fn plain_label(
    label: impl Into<SharedString>,
    weight: FontWeight,
    fg: gpui::Hsla,
) -> AnyElement {
    div()
        .text_size(text::xl())
        .font_weight(weight)
        .text_color(fg)
        .child(label.into())
        .into_any_element()
}

/// Collapsible settings section with the same motion and typography as a dropdown.
pub(crate) fn disclosure(
    id: &'static str,
    label: &'static str,
    count: usize,
    open: bool,
    t: Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let indicator = div()
        .flex()
        .items_center()
        .gap(space::md())
        .px(space::md())
        .text_size(text::xl())
        .text_color(t.muted_hsla())
        .child(count.to_string())
        .child(chevron().text_color(t.muted_hsla()).with_spring(
            "expand",
            transition(open),
            move |icon, v| {
                // The shared chevron points down at rest. Fold it to the right.
                let angle = (v - 1.) * std::f32::consts::FRAC_PI_2;
                icon.with_transformation(Transformation::rotate(radians(angle)))
            },
        ));
    row_shell(label, None, indicator.into_any_element(), true, t)
        .id(id)
        .cursor_pointer()
        .hover(move |s| s.bg(t.row_hover_hsla()))
        .on_click(on_click)
}

pub(crate) fn disclosure_row(
    id: impl Into<gpui::ElementId>,
    open: bool,
    row: impl Styled + IntoElement,
) -> impl IntoElement {
    div()
        .flex_shrink_0()
        .overflow_hidden()
        .child(row.h(px(42.)).flex_shrink_0())
        .with_spring(id, transition(open), move |el, v| {
            let level = v.clamp(0., 1.);
            el.h(px(42. * level)).opacity(level)
        })
}
