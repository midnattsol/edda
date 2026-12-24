use super::*;

fn choice(label: String, hint: String, color: Option<gpui::Hsla>, t: Theme) -> Div {
    div()
        .flex()
        .items_center()
        .gap(ds::space::md())
        .w_full()
        .children(color.map(|c| ds::status_dot(c, 8.).flex_shrink_0()))
        .child(div().flex_1().min_w_0().truncate().child(label))
        .child(
            div()
                .max_w(px(116.))
                .truncate()
                .text_size(ds::text::base())
                .text_color(t.fg_hsla().opacity(0.7))
                .child(hint),
        )
}

pub(in crate::ui::context_menu) fn groups_submenu(
    mut popup: Stateful<Div>,
    app: &EddaApp,
    tab_id: u64,
    first_focus: Option<&FocusHandle>,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    let Some(idx) = Tab::index_by_id(&app.tabs, tab_id) else {
        return popup;
    };
    let s = strings(app.language());
    let rows = ds::surface::MenuRows::default();
    let current = app.tabs[idx].group_id;
    let mut first_row = ds::menu_row(rows.next(), "new-group", true, false, t)
        .child(choice(
            format!("+  {}", s.ctx_tab_new_group),
            s.ctx_no_profile.into(),
            None,
            t,
        ))
        .on_click(cx.listener(move |app, _, window, cx| {
            cx.stop_propagation();
            app.context_menu = None;
            if let Some(idx) = Tab::index_by_id(&app.tabs, tab_id) {
                app.create_tab_group_for_tab(idx, true, cx);
            }
            window.focus(&app.focus, cx);
        }));
    if let Some(handle) = first_focus {
        first_row = first_row.track_focus(handle);
    }
    popup = popup.child(first_row);
    let mut first = true;
    for (i, g) in app.tab_groups.iter().enumerate() {
        if current == Some(g.id) {
            continue;
        }
        if first {
            popup = popup.child(rows.separator(t));
            first = false;
        }
        let gid = g.id;
        let name = if g.name.is_empty() {
            format!("{} {}", s.ctx_group_name, i + 1)
        } else {
            g.name.clone()
        };
        let hint = g
            .profile
            .as_deref()
            .map(|id| app.profile_label(id))
            .unwrap_or_else(|| s.ctx_no_profile.into());
        popup = popup.child(
            ds::menu_row(rows.next(), ("join-group", gid), true, false, t)
                .child(choice(name, hint, Some(app.group_color(g, t)), t))
                .on_click(cx.listener(move |app, _, window, cx| {
                    cx.stop_propagation();
                    app.context_menu = None;
                    if let Some(idx) = Tab::index_by_id(&app.tabs, tab_id) {
                        app.assign_tab_to_group(idx, Some(gid), cx);
                    }
                    window.focus(&app.focus, cx);
                    cx.notify();
                })),
        );
    }
    popup
}

pub(in crate::ui::context_menu) fn profiles_submenu(
    mut popup: Stateful<Div>,
    app: &EddaApp,
    gid: TabGroupId,
    first_focus: Option<&FocusHandle>,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    let s = strings(app.language());
    let rows = ds::surface::MenuRows::default();
    let selected = app.tab_group(gid).and_then(|g| g.profile.as_ref());
    let profiles = app.config.profiles.iter().map(|(id, p)| {
        let color = p
            .rgb()
            .map(|rgb| gpui::rgb(rgb).into())
            .unwrap_or_else(|| t.tab_group_color(p.color_idx()));
        (Some(id), app.profile_label(id), Some(color))
    });
    for (i, (id, name, color)) in std::iter::once((None, s.ctx_no_profile.to_owned(), None))
        .chain(profiles)
        .enumerate()
    {
        let hint = if selected == id { "✓" } else { "" };
        let profile = id.cloned();
        let mut row = ds::menu_row(rows.next(), ("bind-profile", i), true, false, t)
            .child(choice(name, hint.into(), color, t))
            .on_click(cx.listener(move |app, _, window, cx| {
                cx.stop_propagation();
                app.context_menu = None;
                app.set_group_profile(gid, profile.clone(), cx);
                window.focus(&app.focus, cx);
                cx.notify();
            }));
        if i == 0
            && let Some(handle) = first_focus
        {
            row = row.track_focus(handle);
        }
        popup = popup.child(row);
    }
    popup.child(rows.separator(t)).child(menu_item(
        rows.next(),
        super::super::MenuEntry {
            id: "manage-group-profiles",
            label: s.ctx_manage_profiles.into(),
            shortcut: String::new(),
            enabled: true,
            danger: false,
            auto_notify: true,
        },
        app.font_family.clone(),
        t,
        cx,
        Box::new(|app, _, cx| app.manage_profiles(cx)),
    ))
}
