use super::*;

pub(super) fn render_group(
    view: &TitlebarView,
    frame: &StripFrame,
    group: TitlebarGroupSnapshot,
    count: usize,
    group_status: TitleActivity,
    cx: &mut Context<TitlebarView>,
) -> impl IntoElement + use<> {
    let gid = group.id;

    let t = view.snapshot.theme;
    let app_weak = &view.app;
    let StripFrame {
        owner,
        has_active_drag,
        preview,
        drop_group,
        ..
    } = *frame;
    let g_color = group.color;
    let renaming_group_input = view
        .snapshot
        .renaming
        .as_ref()
        .filter(|(target, _)| *target == RenameTarget::Group(gid))
        .map(|(_, input)| input);
    let is_renaming_group = renaming_group_input.is_some();

    let app_left = app_weak.clone();
    let app_right = app_weak.clone();
    let mut control = div()
        .id(("edda-tab-group-control", gid))
        .h(px(26.))
        .min_w(px(GROUP_CONTROL_MIN_W))
        .px(ds::space::xs())
        .rounded(ds::radius::md())
        .flex()
        .items_center()
        .justify_center()
        .gap(ds::space::xs())
        .cursor_pointer()
        .hover(move |s| s.bg(g_color.opacity(0.07)))
        .font_weight(FontWeight::MEDIUM)
        .text_color(t.fg_hsla())
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |_, event: &MouseDownEvent, window, cx| {
                cx.stop_propagation();
                if is_renaming_group {
                    return;
                }
                let click_count = event.click_count;
                let _ = app_left.update(cx, |this, cx| {
                    this.commit_rename(cx);
                    if click_count == 2 {
                        this.start_group_rename(gid, cx);
                    } else {
                        this.toggle_tab_group_collapsed(gid, window, cx);
                    }
                });
            }),
        )
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(move |_, event: &MouseDownEvent, _, cx| {
                cx.stop_propagation();
                let pos = event.position;
                let _ = app_right.update(cx, |this, cx| {
                    this.open_context_menu(ContextMenuTarget::TabGroup(gid), pos, cx);
                });
            }),
        );

    if let Some(input) = renaming_group_input {
        control = control
            .min_w(px(64.))
            .bg(t.bg_hsla())
            .border_1()
            .border_color(g_color)
            .child(input.render(t));
    } else {
        let arrow = if group.collapsed {
            icons::GROUP_CLOSED
        } else {
            icons::GROUP_OPEN
        };
        control = control.child(icon(arrow, 17., g_color));
        if !group.name.is_empty() {
            control = control.child(
                div()
                    .max_w(px(frame.tab_width))
                    .truncate()
                    .child(SharedString::from(group.name.clone())),
            );
        }
        if group.collapsed {
            match group.protection_summary {
                edda::protection::GroupProtectionSummary::Full { .. } => {
                    let variant = ds::ShieldVariant::from_posture(true, group.group_coverage);
                    control = control
                        .child(ds::shield_indicator(
                            ("edda-grp-shield", gid),
                            variant,
                            14.,
                            false,
                            view.snapshot.language,
                            t,
                        ))
                        .child(
                            div()
                                .text_size(ds::text::base())
                                .text_color(
                                    activity::color(group_status, t).unwrap_or(t.muted_hsla()),
                                )
                                .child(count.to_string()),
                        );
                }
                edda::protection::GroupProtectionSummary::Partial {
                    protected_tabs,
                    total_tabs,
                } => {
                    let warn = t.warning_hsla();
                    let variant = if matches!(
                        group.group_coverage,
                        edda::execution::ExecutionCoverage::Unavailable
                            | edda::execution::ExecutionCoverage::Unsupported
                    ) {
                        ds::ShieldVariant::from_posture(true, group.group_coverage)
                    } else {
                        ds::ShieldVariant::Degraded
                    };
                    control = control
                        .child(ds::shield_indicator(
                            ("edda-grp-shield-partial", gid),
                            variant,
                            14.,
                            false,
                            view.snapshot.language,
                            t,
                        ))
                        .child(
                            div()
                                .px(ds::space::xs())
                                .rounded(ds::radius::sm())
                                .bg(warn.opacity(0.18))
                                .text_size(ds::text::xs())
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(warn)
                                .child(format!("{protected_tabs}/{total_tabs}")),
                        );
                }
                edda::protection::GroupProtectionSummary::None => {
                    let color = activity::color(group_status, t).unwrap_or(t.muted_hsla());
                    control = control.child(
                        div()
                            .text_size(ds::text::base())
                            .text_color(color)
                            .child(count.to_string()),
                    );
                }
            }
            if let Some(tip) = &group.protection_tooltip {
                control = control.tooltip(ds::tooltip(tip.clone(), t));
            }
        }
    }

    let app_group_drop = app_weak.clone();
    let targeted = drop_group == Some(gid) && (group.collapsed || preview.is_none());
    let control_child: AnyElement = if has_active_drag || targeted {
        control
            .with_spring(
                ("group-drop", gid),
                ds::controls::transition(targeted),
                move |control, level| control.bg(g_color.opacity(0.10 * level.clamp(0., 1.))),
            )
            .into_any_element()
    } else {
        control.into_any_element()
    };

    div()
        .id(("edda-tab-group", gid))
        .h_full()
        .pt(px(TAB_TOP - 2.))
        .flex_shrink_0()
        .flex()
        .items_center()
        .on_drop(cx.listener(move |_, drag: &TabDrag, _, cx| {
            if drag.owner != owner {
                return;
            }
            let drag_id = drag.id;
            let _ = app_group_drop.update(cx, |this, cx| {
                let Some(source) = Tab::index_by_id(&this.tabs, drag_id) else {
                    return;
                };
                if let Some(target) = group_header_drop_target(&this.tabs, source, gid) {
                    this.drop_tab(source, target, cx);
                } else {
                    this.assign_tab_to_group(source, Some(gid), cx);
                }
            });
        }))
        .child(control_child)
}
