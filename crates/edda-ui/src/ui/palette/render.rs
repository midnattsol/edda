use super::*;

pub fn render(
    app: &EddaApp,
    state: &PaletteState,
    height: f32,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let s = strings(app.language());
    let total = state.filtered.len();
    let selected = state.selected.min(total.saturating_sub(1));
    let mono_font = app.font_family.clone();

    // Sliding window so pressing Down scrolls smoothly through all commands & themes.
    let limit = ds::surface::visible_rows(
        height,
        192.,
        if state.snippets_only { 54. } else { 36. },
        MAX_VISIBLE_ROWS,
    );
    let window_start = (selected + 1).saturating_sub(limit);
    let window_end = (window_start + limit).min(total);

    let mut list = picker::list();

    let active_tab_prot = app.tab_protection(app.active_tab);
    let active_cov = crate::ui::titlebar::pane_coverage_summary(app, app.active_pane_id());
    let active_group_prot = app
        .tabs
        .get(app.active_tab)
        .and_then(|tb| tb.group_id)
        .is_some_and(|gid| {
            app.group_protection_summary(gid) != edda::protection::GroupProtectionSummary::None
        });

    for (vis_idx, &entry_idx) in state.filtered[window_start..window_end].iter().enumerate() {
        let idx = window_start + vis_idx;
        let entry = &state.entries[entry_idx];
        let is_sel = idx == selected;
        let action = entry.action.clone();
        let show_shield = match &entry.action {
            PaletteAction::ToggleTabProtection => active_tab_prot.protected,
            PaletteAction::ProtectActiveGroup | PaletteAction::UnprotectActiveGroup => {
                active_group_prot
            }
            PaletteAction::OpenProfile(id) => {
                app.config.security.auto_protect_profile_ids.contains(id)
            }
            _ => false,
        };
        let preview = match (&entry.action, state.snippets_only) {
            (PaletteAction::RunSnippet(snip), true) => Some(snip.text.replace('\n', " ")),
            _ => None,
        };
        let mut row = picker::row(("edda-pal-item", entry_idx))
            .gap(space::lg())
            .text_size(text::lg())
            .font_weight(FontWeight::MEDIUM)
            .text_color(t.fg_hsla())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    this.palette = None;
                    execute_action(this, action.clone(), window, cx);
                    window.focus(&this.focus, cx);
                }),
            );
        if show_shield {
            row = row.child(ds::shield_indicator(
                ("edda-pal-item-shield", entry_idx),
                ds::ShieldVariant::from_posture(true, active_cov.headline),
                14.0,
                false,
                app.language(),
                t,
            ));
        }
        row = if let Some(prev) = preview {
            row.py(space::sm()).child(
                div()
                    .flex()
                    .flex_col()
                    .min_w_0()
                    .flex_1()
                    .gap(space::xxs())
                    .child(div().min_w_0().truncate().child(entry.label.clone()))
                    .child(
                        div()
                            .font_family(mono_font.clone())
                            .text_size(text::xs())
                            .font_weight(FontWeight::NORMAL)
                            .text_color(t.fg_hsla().opacity(if is_sel { 0.78 } else { 0.58 }))
                            .truncate()
                            .child(SharedString::from(prev)),
                    ),
            )
        } else {
            row.h(px(34.0)).child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .child(entry.label.clone()),
            )
        };

        if !entry.hint.is_empty() {
            row = row.child(shortcut_badge(
                entry.hint.clone(),
                mono_font.clone(),
                true,
                t,
            ));
        }

        list = list.child(picker::selection(
            row,
            ("palette-selection", entry_idx),
            is_sel,
            t,
        ));
    }

    let footer_text = if total == 0 {
        if state.snippets_only && state.entries.is_empty() {
            let dir = if cfg!(windows) {
                "%APPDATA%\\edda\\snippets\\"
            } else {
                "~/.config/edda/snippets/"
            };
            if app.language() == Language::En {
                format!("No snippets yet · add .toml files in {dir}")
            } else {
                format!("Sin snippets aún · añade archivos .toml en {dir}")
            }
        } else {
            s.pal_empty_footer.to_owned()
        }
    } else {
        format!("{}/{total} · {}", selected + 1, s.pal_footer_hint)
    };

    let modal = picker::panel("edda-palette", px(480.0), t)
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
            picker::search(t)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(state.input.render_scrollable(
                            "palette-input",
                            Some(if state.profiles_only {
                                s.pal_search_profiles
                            } else if state.snippets_only {
                                s.pal_search_snippets
                            } else {
                                s.pal_placeholder
                            }),
                            true,
                            t,
                        )),
                )
                .when(active_tab_prot.protected, |bar| {
                    let group_name = app
                        .tabs
                        .get(app.active_tab)
                        .and_then(|tb| tb.group_id)
                        .and_then(|gid| app.tab_group(gid))
                        .map(|g| g.name.as_str());
                    let cov = &active_cov;
                    let tip = crate::ui::titlebar::execution_coverage_tooltip(
                        active_tab_prot,
                        group_name,
                        cov,
                        app.language(),
                    );
                    let variant = ds::ShieldVariant::from_posture(true, cov.headline);
                    bar.child(
                        ds::shield_indicator(
                            "edda-palette-active-shield",
                            variant,
                            14.0,
                            true,
                            app.language(),
                            t,
                        )
                        .tooltip(ds::tooltip(tip, t)),
                    )
                }),
        )
        .child(list)
        .child(picker::footer(footer_text, t));

    let backdrop = picker::backdrop("edda-palette-backdrop", space::palette_top())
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
        .child(modal);

    if app.config.security.reduced_motion.is_reduced() {
        backdrop.into_any_element()
    } else {
        ds::surface::fade_in("palette-open", backdrop).into_any_element()
    }
}
