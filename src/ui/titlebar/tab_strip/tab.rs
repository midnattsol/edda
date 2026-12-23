use super::*;

pub(super) fn render_tab(
    view: &TitlebarView,
    frame: &StripFrame,
    idx: usize,
    in_viewport: bool,
    animate: &mut bool,
    cx: &mut Context<TitlebarView>,
) -> impl IntoElement + use<> {
    let original_id = view.snapshot.tabs[idx].id;
    let tab_width = frame.tab_width;
    let phase = frame.phase;

    let t = view.snapshot.theme;
    let app_weak = &view.app;
    let StripFrame {
        owner,
        has_active_drag,
        preview,
        drop_group,
        ..
    } = *frame;
    let src_idx = preview.map_or(idx, |p| p.source(idx));
    let tab = &view.snapshot.tabs[src_idx];
    let id = tab.id;
    let active = src_idx == view.snapshot.active_tab;
    let ghost = view.tab_drop_hint.is_some_and(|(dragged, _)| dragged == id);
    let pane_count = tab.pane_count;
    let renaming_tab_input = view
        .snapshot
        .renaming
        .as_ref()
        .filter(|(target, _)| *target == RenameTarget::Tab(tab.id))
        .map(|(_, input)| input);
    let is_renaming = renaming_tab_input.is_some();
    let group_info = tab.group_id.and_then(|gid| view.tab_group(gid));
    let title = tab.label.title.clone();
    let instance = tab.label.instance;
    let drag_title = title.clone();
    let drag = TabDrag {
        owner,
        id: original_id,
    };

    let app_left = app_weak.clone();
    let app_middle = app_weak.clone();
    let app_right = app_weak.clone();
    let app_close = app_weak.clone();

    let mut tab_el = div()
        .id(("edda-tab", tab.id))
        .group("titlebar-tab")
        .on_hover(cx.listener(move |view, &inside, _, cx| {
            if inside {
                view.hovered_tab = Some(id);
            } else if view.hovered_tab == Some(id) {
                view.hovered_tab = None;
            } else {
                return;
            }
            cx.notify();
        }))
        .mt(px(TAB_TOP))
        .h(px(ds::TITLEBAR_HEIGHT - TAB_TOP))
        .pb(ds::space::xxs())
        .relative()
        .w(px(tab_width))
        .flex_shrink_0()
        .px(ds::space::xs())
        .flex()
        .items_center()
        .justify_between()
        .gap(ds::space::xxs())
        .cursor_pointer()
        .on_drag(drag, move |_, grab, _, cx| {
            let drag_title = match instance {
                Some(n) => SharedString::from(format!("{drag_title} #{n}")),
                None => drag_title.clone(),
            };
            let lbl = if pane_count > 1 {
                SharedString::from(format!("{drag_title} · {pane_count}"))
            } else {
                drag_title
            };
            cx.new(move |_| TabDragPreview {
                label: lbl,
                grab,
                theme: t,
            })
        })
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |_, event: &MouseDownEvent, window, cx| {
                // The root commits edits on mouse down, including a newly opened one.
                cx.stop_propagation();
                if is_renaming {
                    return;
                }
                let click_count = event.click_count;
                let _ = app_left.update(cx, |this, cx| {
                    let Some(cur_idx) = Tab::index_by_id(&this.tabs, id) else {
                        return;
                    };
                    if click_count == 2 {
                        this.start_tab_rename(cur_idx, cx);
                    } else {
                        this.select_tab(cur_idx, window, cx);
                        this.clicked_tab_id = Some(id);
                    }
                });
            }),
        )
        .on_mouse_down(
            MouseButton::Middle,
            cx.listener(move |_, _, window, cx| {
                cx.stop_propagation();
                let _ = app_middle.update(cx, |this, cx| {
                    if let Some(cur_idx) = Tab::index_by_id(&this.tabs, id) {
                        this.close_tab(cur_idx, window, cx);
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
                    this.open_context_menu(ContextMenuTarget::Tab(id), pos, cx);
                });
            }),
        );

    let intensity = if active {
        1.0_f32
    } else if view.hovered_tab == Some(id) {
        0.36
    } else {
        0.
    };
    tab_el = tab_el.font_weight(FontWeight::MEDIUM);

    // A collapsed group has no visible members to expand into.
    if preview.is_none()
        && let Some(group) = group_info
    {
        let targeted = drop_group == Some(group.id);
        if has_active_drag || targeted {
            let color = group.color;
            tab_el = tab_el.child(
                div()
                    .absolute()
                    .inset_0()
                    .rounded(px(TAB_RADIUS))
                    .with_spring(
                        ("tab-group-drop", id),
                        ds::controls::transition(targeted),
                        move |surface, level| surface.bg(color.opacity(0.10 * level.clamp(0., 1.))),
                    ),
            );
        }
    }

    let label_el = {
        let el = div()
            .id(("edda-tab-label", id))
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .whitespace_nowrap()
            .text_ellipsis()
            .text_center()
            .px(if is_renaming { ds::space::xs() } else { px(0.) })
            .rounded(ds::radius::sm())
            .bg(if is_renaming {
                t.tab_active_hsla()
            } else {
                ds::backdrop::transparent()
            });
        if let Some(input) = renaming_tab_input {
            el.child(input.render(t))
        } else {
            let status = if active {
                TitleActivity::Idle
            } else {
                tab.activity
            };

            let visible_work = status == TitleActivity::Working && in_viewport;
            *animate |= visible_work;
            let mut title = el
                .tooltip(crate::ui::titlebar::labels::tab_tooltip(
                    app_weak.clone(),
                    id,
                    t,
                ))
                .h_full()
                .flex()
                .items_center()
                .justify_center()
                .gap(ds::space::xs())
                .child(activity::label(
                    title,
                    status,
                    if visible_work { phase } else { None },
                    t,
                ));
            if let Some(n) = instance {
                title = title.child(
                    div()
                        .flex_shrink_0()
                        .text_size(ds::text::base())
                        .child(format!("#{n}")),
                );
            }
            if pane_count > 1 {
                title = title.child(
                    div()
                        .flex_shrink_0()
                        .text_size(ds::text::base())
                        .text_color(t.muted_hsla())
                        .child(format!("· {pane_count}")),
                );
            }
            title
        }
    };

    let marked = tab.keep_alive
        && view.snapshot.persist_sessions == crate::config::SessionPersistence::Selected;
    let protected = tab.protection.protected;
    let mut leading_indicator = div()
        .min_w(px(20.))
        .h(px(20.))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .gap(ds::space::xxs());
    if marked {
        leading_indicator = leading_indicator.child(icon(icons::KEEP_ALIVE, 15., t.accent_hsla()));
    }
    if protected {
        let variant = ds::ShieldVariant::from_posture(true, tab.coverage);
        let mut shield = ds::shield_indicator(
            ("edda-tab-shield", id),
            variant,
            14.,
            false,
            view.snapshot.language,
            t,
        );
        if let Some(tip) = &tab.protection_tooltip {
            shield = shield.tooltip(ds::tooltip(tip.clone(), t));
        }
        if view.snapshot.reduced_motion {
            leading_indicator = leading_indicator.child(shield);
        } else {
            leading_indicator = leading_indicator.child(shield.with_animation(
                ("tab-shield-in", id),
                gpui::Animation::new(std::time::Duration::from_millis(180)),
                |el, progress| el.opacity(0.2 + 0.8 * progress),
            ));
        }
    }

    let label_child: AnyElement = if has_active_drag || ghost {
        label_el
            .with_spring(
                ("tab-preview", id),
                ds::controls::transition(ghost),
                |label, level| label.opacity(1. - 0.62 * level.clamp(0., 1.)),
            )
            .into_any_element()
    } else {
        label_el.into_any_element()
    };

    let mut tab_el = tab_el.child(leading_indicator).child(label_child).child(
        div()
            .id(("edda-tab-close", tab.id))
            .w(px(20.0))
            .h(px(20.0))
            .flex_shrink_0()
            .flex()
            .items_center()
            .justify_center()
            .opacity(0.)
            .group_hover("titlebar-tab", |s| s.opacity(0.58))
            .hover(|s| s.opacity(1.))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |_, _, window, cx| {
                    cx.stop_propagation();
                    let _ = app_close.update(cx, |this, cx| {
                        if let Some(cur_idx) = Tab::index_by_id(&this.tabs, id) {
                            this.close_tab(cur_idx, window, cx);
                        }
                    });
                }),
            )
            .child(icon(icons::CLOSE, 12., t.fg_hsla())),
    );
    if let Some(progress) = tab.progress {
        tab_el = tab_el.child(crate::ui::titlebar::progress::render_tab_progress_bar(
            progress, t,
        ));
    }
    tab_el.with_spring(
        ("tab-surface", id),
        SpringAnimation::new(TAB_SPRING)
            .to(intensity)
            .with_epsilon(TAB_EPSILON),
        move |tab, level| tab_surface(tab, t, level),
    )
}
