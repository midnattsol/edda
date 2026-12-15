//! Gallery caption, filmstrip and selection actions.
use super::{EddaApp, MissionControlState, Theme, ds, state::MissionCard};
use crate::{i18n::Language, pty::TermLine, ui::titlebar::icons};
use gpui::{
    Context, Div, FontWeight, InteractiveElement, MouseButton, ParentElement, Styled, div, px,
    relative,
};

pub(super) fn heading(
    title: &str,
    detail: &str,
    index: usize,
    count: usize,
    lang: Language,
    state: &MissionControlState,
    t: Theme,
) -> Div {
    if state.height < 550. {
        return div();
    }
    let of = if lang == Language::En { "of" } else { "de" };
    let detail = if detail.is_empty() {
        String::new()
    } else {
        format!("{detail}   ·   ")
    };
    div()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .items_center()
        .pt(px(14.))
        .gap(px(4.))
        .child(
            div()
                .max_w(relative(0.85))
                .truncate()
                .text_size(px((state.width * 0.02).clamp(21., 32.)))
                .line_height(px((state.width * 0.024).clamp(25., 38.)))
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla())
                .child(title.to_owned()),
        )
        .child(
            div()
                .text_size(px(13.))
                .text_color(t.muted_hsla())
                .child(format!("{detail}{} {of} {count}", index + 1)),
        )
}

pub(super) fn miniature(lines: &[TermLine], fallback: &str, t: Theme) -> Div {
    let mut preview = div()
        .flex()
        .flex_col()
        .size_full()
        .gap(px(3.))
        .justify_center()
        .overflow_hidden();
    // Bound the work even when long lines are being printed continuously.
    let mut drawn = 0;
    let end = lines
        .iter()
        .rposition(|l| !l.spans.is_empty())
        .map_or(0, |i| i + 1);
    for line in &lines[end.saturating_sub(6)..end] {
        let mut len = 0;
        let mut color = t.muted_hsla();
        for span in line.spans.iter().take(12) {
            if len == 0 || span.bold {
                color = t.resolve_span_colors(span.fg, None).0;
            }
            len += span.text.trim_end().len();
        }
        if len > 0 {
            drawn += 1;
            preview = preview.child(
                div()
                    .h(px(2.))
                    .w(relative((len as f32 / 76.).clamp(0.10, 1.)))
                    .rounded_full()
                    .bg(color.opacity(0.8)),
            );
        }
    }
    if drawn == 0 {
        preview = preview
            .items_center()
            .child(icons::icon(icons::PALETTE, 13., t.muted_hsla()))
            .child(
                div()
                    .max_w_full()
                    .truncate()
                    .text_size(px(9.))
                    .text_color(t.muted_hsla())
                    .child(fallback.to_owned()),
            );
    }
    preview
}

pub(super) fn rail(
    state: &MissionControlState,
    total: usize,
    t: Theme,
    cx: &mut Context<EddaApp>,
    cards: &[MissionCard],
    miniature: impl Fn(usize) -> Div,
) -> Div {
    let selected = state.selected.min(total - 1);
    let small = state.width < 650. || state.height < 550.;
    let width = if small { 50. } else { 70. };
    let count = ((state.width * 0.76 - 80.) / (width + 8.))
        .floor()
        .clamp(1., 15.) as usize;
    let start = selected
        .saturating_sub(count / 2)
        .min(total.saturating_sub(count));
    let select = |i: usize| {
        let pane = cards.get(i).map(|card| card.pane_id);
        cx.listener(move |app, _: &gpui::MouseDownEvent, _, cx| {
            cx.stop_propagation();
            if let Some(mc) = &mut app.mission_control {
                mc.select_gallery(i, pane);
                mc.clamp_selection(total);
                cx.notify();
            }
        })
    };
    let arrow = |id: &'static str, dir: f32, index: usize| {
        div()
            .id(id)
            .size(px(30.))
            .mx(px(6.))
            .flex()
            .items_center()
            .justify_center()
            .rounded(px(7.))
            .bg(t.fg_hsla().opacity(0.06))
            .cursor_pointer()
            .hover(move |s| s.bg(t.fg_hsla().opacity(0.12)))
            .on_mouse_down(MouseButton::Left, select(index))
            .child(
                ds::controls::chevron()
                    .text_color(t.muted_hsla())
                    .with_transformation(gpui::Transformation::rotate(gpui::radians(
                        dir * std::f32::consts::FRAC_PI_2,
                    ))),
            )
    };
    let mut rail = div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .gap(px(8.))
        .pb(px(if small { 2. } else { 14. }))
        .child(arrow("mc-prev", 1., state.gallery_neighbor(total, false)));
    for i in start..(start + count).min(total) {
        let active = i == selected;
        rail = rail.child(
            div()
                .id(("mc-rail", i))
                .w(px(width))
                .h(px(if small { 34. } else { 45. }))
                .p(px(6.))
                .rounded(px(6.))
                .border_1()
                .border_color(t.fg_hsla().opacity(if active { 0.78 } else { 0.19 }))
                .shadow(if active {
                    vec![gpui::BoxShadow {
                        color: t.fg_hsla().opacity(0.09),
                        offset: gpui::point(px(0.), px(0.)),
                        blur_radius: px(0.),
                        spread_radius: px(3.),
                        inset: false,
                    }]
                } else {
                    vec![]
                })
                .bg(t.bg_hsla())
                .opacity(if active { 1. } else { 0.59 })
                .hover(|style| style.opacity(1.))
                .cursor_pointer()
                .on_mouse_down(MouseButton::Left, select(i))
                .child(miniature(i)),
        );
    }
    rail.child(arrow("mc-next", -1., state.gallery_neighbor(total, true)))
}

pub(super) fn footer(
    card: &MissionCard,
    live: bool,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let en = lang == Language::En;
    let (tab, pane) = (card.tab_idx, card.pane_id);
    let path = card.cwd.clone().unwrap_or_default();
    let mut footer = div()
        .flex_shrink_0()
        .pt(px(10.))
        .border_t_1()
        .border_color(t.fg_hsla().opacity(0.08))
        .flex()
        .items_center()
        .gap(px(12.))
        .text_size(px(13.))
        .text_color(t.muted_hsla())
        .children((!path.is_empty()).then(|| div().truncate().text_color(t.fg_hsla()).child(path)));
    if card.memory_bytes > 0 {
        footer = footer.child(crate::platform::format_memory_bytes(card.memory_bytes));
    }
    footer
        .child(div().flex_1())
        .children(live.then_some(if en { "Esc  Navigate" } else { "Esc  Navegar" }))
        .child(
            div()
                .id("mc-help-gallery")
                .cursor_pointer()
                .hover(move |s| s.text_color(t.fg_hsla()))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|app, _, _, cx| {
                        cx.stop_propagation();
                        if let Some(mc) = &mut app.mission_control {
                            mc.exit_live();
                            mc.show_shortcuts = true;
                            cx.notify();
                        }
                    }),
                )
                .child(if en { "Shortcuts" } else { "Atajos" }),
        )
        .child(primary(if en { "Open" } else { "Abrir" }, t).on_mouse_down(
            MouseButton::Left,
            cx.listener(move |app, _, window, cx| {
                cx.stop_propagation();
                app.mission_control = None;
                app.focus_tab_and_pane(tab, pane, window, cx);
                cx.notify();
            }),
        ))
}
pub(super) fn primary(label: &'static str, t: Theme) -> gpui::Stateful<Div> {
    div()
        .id("mc-open")
        .flex_shrink_0()
        .rounded(px(7.))
        .bg(t.fg_hsla())
        .text_color(t.bg_hsla())
        .cursor_pointer()
        .px(px(15.))
        .h(px(30.))
        .flex()
        .items_center()
        .font_weight(FontWeight::SEMIBOLD)
        .hover(|s| s.opacity(0.88))
        .child(label)
}
