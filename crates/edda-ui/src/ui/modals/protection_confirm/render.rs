use super::*;

pub fn render_protection_confirm(
    app: &EddaApp,
    pending: &PendingProtectionConfirm,
    viewport: (f32, f32),
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let lang = app.language();
    let s = strings(lang);
    let en = lang == Language::En;
    let danger = t.danger_hsla();
    let warn = t.warning_hsla();
    let info = t.info_hsla();
    let now = Instant::now();

    let active_op = app
        .active_pending_op_id
        .and_then(|id| app.pending_operations.get(&id));
    let display = active_op.map(|op| &op.display);
    let first_target = pending.target_panes.first().copied();
    let fallback_cov =
        first_target.map(|pid| crate::ui::titlebar::pane_coverage_summary(app, Some(pid)));
    let fallback_profile = first_target.and_then(|pid| app.profile_of(pid).map(str::to_owned));
    let resolved_targets: Vec<String> = pending
        .protected_targets
        .iter()
        .map(|&(pid, origin)| {
            format!(
                "{} (#{}) — {}",
                pane_display_title(app, pid),
                pid.0,
                origin_label(origin, lang)
            )
        })
        .collect();

    let model = build_protection_modal_model(
        pending,
        display,
        fallback_cov.as_ref().map(|c| &c.breakdown),
        fallback_profile,
        resolved_targets,
        lang,
        now,
    );

    let cancel_focused = !model.can_authorize || is_cancel_focused(pending.confirm_focused);
    let shield_variant = ShieldVariant::from_posture(true, model.coverage);
    let expires_label = format_expiration_countdown(pending.expires_at, now, lang);
    let sev_label = severity_badge_label(model.severity, lang);

    let confirm_label = match pending.kind {
        PendingProtectionKind::PasteConfirm => s.prot_confirm_btn,
        PendingProtectionKind::BroadcastOptIn => s.prot_include_btn,
        PendingProtectionKind::MissionControlStop => s.prot_stop_btn,
        PendingProtectionKind::BroadcastWrite | PendingProtectionKind::PolicyConfirm => {
            s.prot_confirm_btn
        }
    };
    let local_paste = model.can_authorize
        && matches!(
            pending.action,
            PendingProtectionAction::WriteBytes {
                source: edda::policy::WriteSource::Paste,
                send_cr: false,
                ..
            }
        )
        && display.is_some_and(|d| d.action == ExecutionAction::Paste)
        && pending.target_panes.len() == 1;
    let title = if local_paste {
        if en {
            "Confirm paste"
        } else {
            "Confirmar pegado"
        }
    } else {
        &pending.title
    };
    let modal_w = protection_dialog_max_width(viewport.0);
    let modal_max_h = protection_dialog_max_height(viewport.1);
    let header = div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap(space::md())
        .child(shield_indicator(
            "edda-prot-title-shield",
            shield_variant,
            19.,
            false,
            lang,
            t,
        ))
        .child(
            div()
                .min_w_0()
                .flex_1()
                .text_size(text::heading())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.fg_hsla())
                .child(title.to_owned()),
        )
        .child(
            div()
                .text_size(text::lg())
                .text_color(t.muted_hsla())
                .child(s.prot_host_auth_banner),
        );

    let mut body = div()
        .id("edda-protection-body")
        .min_h(px(0.))
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap(space::md())
        .text_size(text::lg())
        .text_color(t.muted_hsla());
    if !model.can_authorize {
        body = body.child(
            div()
                .id("edda-prot-deny-banner")
                .text_color(danger)
                .child(s.prot_deny_banner),
        );
    }
    if local_paste {
        if let Some(pid) = first_target {
            let name = edda_security_core::redact::redact_secrets(&pane_display_title(app, pid)).0;
            let label = match (en, pending.protected_targets.is_empty()) {
                (true, false) => "Protected terminal",
                (true, true) => "Terminal",
                (false, false) => "Terminal protegida",
                (false, true) => "Terminal",
            };
            body = body.child(div().flex_shrink_0().child(format!("{label} · {name}")));
        }
    } else {
        body = body
            .child(
                div()
                    .text_color(t.fg_hsla())
                    .text_size(text::xl())
                    .child(pending.summary.clone()),
            )
            .child(div().child(format!(
                "{} · {} · {}",
                s.prot_meta_actor, model.actor, model.app_adapter
            )));
    }
    if pending.has_control_chars {
        body = body.child(div().text_color(warn).child(s.prot_ctrl_chars_badge));
    }
    if let Some(preview) = &model.redacted_preview {
        body = body.child(
            div()
                .id("edda-protection-preview")
                .flex_shrink_0()
                .px(space::lg())
                .py(space::md())
                .rounded(ds::radius::md())
                .bg(t.bg_hsla())
                .font_family(app.font_family.clone())
                .text_size(text::xl())
                .text_color(t.fg_hsla())
                .child(if local_paste && preview.ends_with('\n') {
                    format!("{}↵", &preview[..preview.len() - 1])
                } else {
                    preview.clone()
                }),
        );
    }
    if should_warn_weak_coverage(model.coverage) || model.masking_risk {
        let message = if model.masking_risk {
            s.prot_masking_risk_warn
        } else {
            s.prot_low_coverage_warn
        };
        body = body.child(
            div()
                .id("edda-prot-weak-coverage-warn")
                .flex_shrink_0()
                .child(message),
        );
    }
    for (source, reason) in &model.reasons {
        if model.can_authorize
            && source.as_deref() == Some("host:write_confirm")
            && reason == &pending.summary
        {
            continue;
        }
        let label = source.as_deref().unwrap_or(s.prot_reasons_heading);
        body = body.child(
            div()
                .text_color(t.fg_hsla())
                .child(format!("{label} · {reason}")),
        );
    }
    let is_es = !en;
    let plugins_snapshot = if !pending.policy_reasons.is_empty() || !model.plugins.is_empty() {
        edda::plugin_host::global_plugin_host().list_plugins()
    } else {
        Vec::new()
    };

    if !plugins_snapshot.is_empty() {
        let hooks = pending_hook_names(pending);
        let mut matched_contribs = Vec::new();
        for plugin in &plugins_snapshot {
            let plugin_participated = pending.policy_reasons.iter().any(|r| {
                r.source_label != "host"
                    && (r.source_label == plugin.id || r.source_label == plugin.name)
            }) || model
                .plugins
                .iter()
                .any(|p| p == &plugin.id || p == &plugin.name);
            if !plugin_participated {
                continue;
            }
            if let Some(manifest) = &plugin.manifest {
                for contrib in &manifest.contributions.policy_confirmations {
                    if hooks.contains(&contrib.hook.as_str()) {
                        matched_contribs.push((plugin, contrib));
                    }
                }
            }
        }
        if !matched_contribs.is_empty() {
            let mut contrib_box = div()
                .px(space::md())
                .py(space::sm())
                .rounded(ds::radius::md())
                .bg(info.opacity(0.08))
                .border_1()
                .border_color(info.opacity(0.32))
                .flex()
                .flex_col()
                .gap(space::xs());
            for (plugin, contrib) in matched_contribs.into_iter().take(4) {
                let title_txt = if is_es {
                    &contrib.title_es
                } else {
                    &contrib.title_en
                };
                let detail_txt = if is_es {
                    &contrib.detail_es
                } else {
                    &contrib.detail_en
                };
                contrib_box = contrib_box.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(space::xxs())
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .flex_wrap()
                                .gap(space::xs())
                                .child(ds::tinted_badge(
                                    format!("[Plugin: {} · {}]", plugin.name, plugin.id),
                                    info,
                                ))
                                .child(
                                    div()
                                        .text_size(text::sm())
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(t.fg_hsla())
                                        .child(SharedString::from(title_txt.clone())),
                                ),
                        )
                        .child(
                            div()
                                .text_size(text::xl())
                                .text_color(t.muted_hsla())
                                .child(SharedString::from(detail_txt.clone())),
                        ),
                );
            }
            body = body.child(contrib_box);
        }
    }

    if !local_paste && !model.targets.is_empty() {
        let label = if pending.protected_targets.is_empty() {
            s.prot_meta_targets
        } else {
            s.prot_targets_heading
        };
        body = body.child(
            div().flex_shrink_0().child(label).child(
                div()
                    .text_color(t.fg_hsla())
                    .child(model.targets.join("\n")),
            ),
        );
    }
    if app.protection_details_open && local_paste {
        if let Some(explanation) = paste_explanation(pending, lang) {
            body = body.child(
                div()
                    .flex_shrink_0()
                    .text_color(t.fg_hsla())
                    .child(explanation),
            );
        }
        body = body.child(paste_details(app, pending, &model, t));
    } else if app.protection_details_open {
        let plugins_label = if model.plugins.is_empty() {
            "host".to_owned()
        } else {
            model.plugins.join(", ")
        };

        let mut meta_box = div()
            .pt(space::md())
            .border_t_1()
            .border_color(t.border_hsla())
            .flex()
            .flex_col()
            .gap(space::sm())
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(space::md())
                    .child(meta_kv_cell(s.prot_meta_actor, model.actor.clone(), t))
                    .child(meta_kv_cell(
                        s.prot_meta_app_adapter,
                        model.app_adapter.clone(),
                        t,
                    ))
                    .child(meta_kv_cell(s.prot_meta_profile, model.profile.clone(), t))
                    .child(meta_kv_cell(s.prot_meta_session, model.session.clone(), t))
                    .child(meta_kv_cell(s.prot_meta_action, model.action.clone(), t))
                    .child(meta_kv_cell(s.prot_meta_plugin, plugins_label, t))
                    .child(meta_kv_cell(s.prot_meta_severity, sev_label.to_owned(), t))
                    .child(meta_kv_cell(s.prot_meta_expires, expires_label, t)),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .flex_wrap()
                    .gap(space::sm())
                    .child(
                        div()
                            .text_size(text::lg())
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.muted_hsla())
                            .child(SharedString::from(format!("{}:", s.prot_meta_coverage))),
                    )
                    .child(shield_badge(
                        "edda-prot-modal-coverage",
                        shield_variant,
                        lang,
                        t,
                    )),
            );

        if let Some(bd) = &model.breakdown_line {
            meta_box = meta_box.child(
                div()
                    .text_size(text::lg())
                    .text_color(t.muted_hsla())
                    .child(SharedString::from(format!(
                        "{}: {bd}",
                        s.prot_meta_breakdown
                    ))),
            );
        }

        meta_box = meta_box.child(div().child(format!(
            "{} · {} L · {} B · epoch {} · #{}",
            s.prot_meta_redacted_preview,
            pending.line_count,
            pending.byte_len,
            model.policy_epoch,
            model.digest_short
        )));
        body = body.child(meta_box.flex_shrink_0());
    }
    let primary_dismiss_label = if model.can_authorize {
        s.btn_cancel
    } else {
        s.prot_close_btn
    };
    let cancel_btn =
        ds::button::dismiss_button("edda-prot-cancel", primary_dismiss_label, cancel_focused, t);
    let mut buttons_row =
        div()
            .flex()
            .items_center()
            .gap(space::md())
            .child(cancel_btn.on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    cx.stop_propagation();
                    this.dismiss_pending_protection(cx);
                    window.focus(&this.focus, cx);
                }),
            ));

    if model.can_authorize {
        let confirm_tone = if (!local_paste && !pending.protected_targets.is_empty())
            || pending.has_control_chars
        {
            ButtonTone::DangerSolid
        } else {
            ButtonTone::Accent
        };
        let confirm_btn_label = if local_paste {
            s.prot_paste_btn
        } else {
            confirm_label
        };
        let mut confirm_btn = ds::button::confirmation_button(
            "edda-prot-confirm",
            confirm_btn_label,
            confirm_tone,
            !cancel_focused,
            t,
        );
        if !model.arming_ready {
            confirm_btn = confirm_btn.opacity(0.5);
        }

        buttons_row = buttons_row.child(confirm_btn.on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                let arming_ready = this
                    .pending_protection_confirm
                    .as_ref()
                    .is_some_and(|p| p.opened_at.elapsed() >= PendingProtectionConfirm::ARM_DELAY);
                let still_can_auth = this
                    .active_pending_op_id
                    .and_then(|id| this.pending_operations.get(&id))
                    .is_none_or(|op| {
                        op.verdict.decision != ExecutionDecision::Deny && op.display.can_authorize
                    });
                if arming_ready && still_can_auth {
                    this.confirm_pending_protection(cx);
                    window.focus(&this.focus, cx);
                }
            }),
        ));
    }

    let details_label = match (en, app.protection_details_open) {
        (true, false) => "Details",
        (true, true) => "Hide",
        (false, false) => "Detalles",
        (false, true) => "Ocultar",
    };
    let footer = div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_between()
        .flex_wrap()
        .gap(space::xs())
        .child(
            ds::button::quiet_action("edda-prot-details", t)
                .px(space::xs())
                .text_size(text::lg())
                .text_color(t.muted_hsla())
                .child(details_label)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.protection_details_open = !this.protection_details_open;
                    cx.notify();
                })),
        )
        .child(buttons_row);
    let dialog = modal_shell("edda-protection-dialog", px(modal_w), t)
        .max_h(px(modal_max_h))
        .overflow_hidden()
        .p(px(if modal_w < 340. { 10. } else { 18. }))
        .gap(space::lg())
        .child(header)
        .child(body)
        .child(footer);

    let backdrop = modal_backdrop("edda-protection-backdrop", true)
        .occlude()
        .p(space::sm())
        .items_center()
        .justify_center()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                this.dismiss_pending_protection(cx);
                window.focus(&this.focus, cx);
            }),
        )
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(|this, _, window, cx| {
                this.dismiss_pending_protection(cx);
                window.focus(&this.focus, cx);
            }),
        )
        .child(dialog);

    if should_animate_protection_modal(app) {
        ds::surface::fade_in("edda-protection-open", backdrop).into_any_element()
    } else {
        backdrop.into_any_element()
    }
}
