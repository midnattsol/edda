use super::*;
use crate::adapter_config::{
    ConfigStatus, Harness, HarnessOpOutcome, HarnessStatus, apply_default_harnesses,
    scan_default_harnesses,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HarnessAction {
    Install,
    Update,
    UpToDate,
}

fn harness_primary_action(status: &HarnessStatus) -> HarnessAction {
    if status.mcp_status == ConfigStatus::Configured
        && matches!(
            status.skill_status,
            ConfigStatus::Configured | ConfigStatus::Custom
        )
    {
        HarnessAction::UpToDate
    } else if status.mcp_status == ConfigStatus::Missing
        && matches!(
            status.skill_status,
            ConfigStatus::Missing | ConfigStatus::Custom
        )
    {
        HarnessAction::Install
    } else {
        HarnessAction::Update
    }
}

fn harness_has_installed_artifacts(status: &HarnessStatus) -> bool {
    status.mcp_status != ConfigStatus::Missing
        || matches!(
            status.skill_status,
            ConfigStatus::Configured | ConfigStatus::Stale
        )
}

fn ordered_harnesses(statuses: &[HarnessStatus]) -> Vec<&HarnessStatus> {
    let mut out: Vec<&HarnessStatus> = statuses.iter().filter(|s| s.detected).collect();
    out.extend(statuses.iter().filter(|s| !s.detected));
    out
}

fn config_status_label(status: ConfigStatus, is_en: bool) -> &'static str {
    match (status, is_en) {
        (ConfigStatus::Configured, true) => "configured",
        (ConfigStatus::Configured, false) => "configurado",
        (ConfigStatus::Stale, true) => "needs update",
        (ConfigStatus::Stale, false) => "desactualizado",
        (ConfigStatus::Custom, true) => "personal",
        (ConfigStatus::Custom, false) => "personal",
        (ConfigStatus::Missing, true) => "not installed",
        (ConfigStatus::Missing, false) => "sin instalar",
    }
}

fn format_harness_summary(status: &HarnessStatus, is_en: bool) -> String {
    let det = match (status.detected, is_en) {
        (true, true) => "Detected",
        (true, false) => "Detectado",
        (false, true) => "Not detected",
        (false, false) => "No detectado",
    };
    format!(
        "{det} · MCP: {} · Skill: {}",
        config_status_label(status.mcp_status, is_en),
        config_status_label(status.skill_status, is_en),
    )
}

fn outcome_message(outcomes: &[HarnessOpOutcome], install: bool, is_en: bool) -> String {
    let labels = outcomes
        .iter()
        .map(|o| o.kind.label())
        .collect::<Vec<_>>()
        .join(", ");
    let mut msg = match (install, is_en) {
        (true, true) => format!("Configured {labels}"),
        (true, false) => format!("Configuración completada para {labels}"),
        (false, true) => format!("Removed Edda from {labels}"),
        (false, false) => format!("Edda se ha desinstalado de {labels}"),
    };
    let kept = outcomes
        .iter()
        .filter(|o| o.preserved_skill)
        .map(|o| o.kind.label())
        .collect::<Vec<_>>();
    if !kept.is_empty() {
        let names = kept.join(", ");
        msg.push_str(&if is_en {
            format!(". Kept the personal skill for {names}")
        } else {
            format!(". Se conservó la skill personal de {names}")
        });
    }
    msg
}

pub(in crate::ui::settings) fn ensure_harnesses_loaded_async(
    app: &mut EddaApp,
    cx: &mut Context<EddaApp>,
) {
    if app
        .settings_overlay
        .as_ref()
        .is_some_and(|st| !st.harness_loaded && !st.harness_scan_scheduled.get())
    {
        start(app, None, cx);
    }
}

fn start(app: &mut EddaApp, change: Option<(Vec<Harness>, bool)>, cx: &mut Context<EddaApp>) {
    let Some(st) = app.settings_overlay.as_mut() else {
        return;
    };
    if st.harness_loading || st.harness_scan_scheduled.replace(true) {
        return;
    }
    st.harness_loading = true;
    run_scan(change, cx);
}

fn run_scan(change: Option<(Vec<Harness>, bool)>, cx: &mut Context<EddaApp>) {
    cx.spawn(async move |this, cx| {
        let (result, statuses) = cx
            .background_executor()
            .spawn(async move {
                let result = change.map(|(kinds, install)| {
                    apply_default_harnesses(&kinds, install).map(|results| (results, install))
                });
                (result, scan_default_harnesses())
            })
            .await;
        let _ = this.update(cx, |app, cx| {
            let is_en = app.language() == Language::En;
            let banner = result.map(|response| match response {
                Ok((results, install)) => (outcome_message(&results, install, is_en), false),
                Err(err) => (err.to_string(), true),
            });
            if let Some(st) = app.settings_overlay.as_mut() {
                st.harness_statuses = statuses;
                st.harness_loaded = true;
                st.harness_loading = false;
                st.harness_scan_scheduled.set(false);
                st.harness_banner = banner.clone();
            }
            if let Some((msg, _)) = banner {
                app.show_toast(msg, cx);
            }
            cx.notify();
        });
    })
    .detach();
}

pub(super) fn render_harnesses_section(
    state: &SettingsOverlayState,
    is_en: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    if !state.harness_loaded && !state.harness_loading && !state.harness_scan_scheduled.get() {
        state.harness_scan_scheduled.set(true);
        run_scan(None, cx);
    }

    let pending_detected: Vec<Harness> = state
        .harness_statuses
        .iter()
        .filter(|s| s.detected && harness_primary_action(s) != HarnessAction::UpToDate)
        .map(|s| s.kind)
        .collect();

    let mut header_actions = div().flex().items_center().gap(ds::space::xs());
    if !pending_detected.is_empty() {
        let pending_clone = pending_detected.clone();
        header_actions = header_actions.child(
            quiet_action_tone("settings-harnesses-setup-detected", t.accent_hsla())
                .child(if is_en {
                    "Install / Update detected"
                } else {
                    "Instalar / Actualizar detectados"
                })
                .on_click(cx.listener(move |app, _, _, cx| {
                    cx.stop_propagation();
                    start(app, Some((pending_clone.clone(), true)), cx);
                })),
        );
    }
    header_actions = header_actions.child(
        quiet_action_tone("settings-harnesses-refresh", t.muted_hsla())
            .child(if is_en { "Refresh" } else { "Actualizar vista" })
            .on_click(cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                start(this, None, cx);
            })),
    );

    let mut section = div()
        .mt(ds::space::xxl())
        .pt(ds::space::lg())
        .border_t_1()
        .border_color(t.border_hsla().opacity(0.45))
        .flex()
        .flex_col()
        .gap(ds::space::sm())
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(ds::space::md())
                .child(
                    div()
                        .text_size(ds::text::lg())
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.muted_hsla())
                        .child(if is_en {
                            "AI HARNESSES (MCP & EDDA-TIELINE SKILL)"
                        } else {
                            "HARNESSES DE IA (MCP Y SKILL EDDA-TIELINE)"
                        }),
                )
                .child(header_actions),
        )
        .child(
            div()
                .text_size(text::base())
                .text_color(t.muted_hsla())
                .child(if is_en {
                    format!(
                        "Installs edda mcp and the embedded edda-tieline skill (Tieline {}).",
                        edda_platform::AppBuild::current().tieline_version
                    )
                } else {
                    format!(
                        "Instala edda mcp y la skill edda-tieline incluida (Tieline {}).",
                        edda_platform::AppBuild::current().tieline_version
                    )
                }),
        );

    if let Some((msg, is_err)) = &state.harness_banner {
        let color = if *is_err {
            t.error_hsla()
        } else {
            t.success_hsla()
        };
        section = section.child(
            div()
                .px(ds::space::md())
                .py(ds::space::xs())
                .rounded(ds::radius::sm())
                .bg(color.opacity(0.12))
                .border_1()
                .border_color(color.opacity(0.35))
                .text_size(text::base())
                .text_color(color)
                .child(SharedString::from(msg.clone())),
        );
    }

    if !state.harness_loaded {
        return section.child(
            div()
                .py(ds::space::md())
                .text_size(text::lg())
                .text_color(t.muted_hsla())
                .child(if is_en {
                    "Scanning AI harnesses…"
                } else {
                    "Escaneando harnesses de IA…"
                }),
        );
    }

    for status in ordered_harnesses(&state.harness_statuses) {
        let kind = status.kind;
        let key = kind.key();
        let primary = harness_primary_action(status);
        let has_artifacts = harness_has_installed_artifacts(status);

        let mut actions = div().flex().items_center().gap(ds::space::xs());
        match primary {
            HarnessAction::Install => {
                actions = actions.child(
                    quiet_action_tone(
                        SharedString::from(format!("harness-install-{key}")),
                        t.accent_hsla(),
                    )
                    .child(if is_en { "Install" } else { "Instalar" })
                    .on_click(cx.listener(move |app, _, _, cx| {
                        cx.stop_propagation();
                        start(app, Some((vec![kind], true)), cx);
                    })),
                );
            }
            HarnessAction::Update => {
                actions = actions.child(
                    quiet_action_tone(
                        SharedString::from(format!("harness-update-{key}")),
                        t.warning_hsla(),
                    )
                    .child(if is_en { "Update" } else { "Actualizar" })
                    .on_click(cx.listener(move |app, _, _, cx| {
                        cx.stop_propagation();
                        start(app, Some((vec![kind], true)), cx);
                    })),
                );
            }
            HarnessAction::UpToDate => {
                actions = actions.child(ds::tinted_badge(
                    if is_en { "Configured" } else { "Configurado" },
                    t.success_hsla(),
                ));
            }
        }
        if has_artifacts {
            actions = actions.child(
                quiet_action_tone(
                    SharedString::from(format!("harness-uninstall-{key}")),
                    t.error_hsla(),
                )
                .child(if is_en { "Uninstall" } else { "Desinstalar" })
                .on_click(cx.listener(move |app, _, _, cx| {
                    cx.stop_propagation();
                    start(app, Some((vec![kind], false)), cx);
                })),
            );
        }

        let badge = if status.detected {
            ds::tinted_badge(
                if is_en { "Detected" } else { "Detectado" },
                t.accent_hsla(),
            )
        } else {
            ds::subtle_badge(
                if is_en {
                    "Not detected"
                } else {
                    "No detectado"
                },
                t,
            )
        };

        let row = div()
            .py(ds::space::sm())
            .border_b_1()
            .border_color(t.border_hsla().opacity(0.35))
            .flex()
            .items_center()
            .justify_between()
            .gap(ds::space::md())
            .child(
                div()
                    .min_w_0()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .gap(ds::space::xxs())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(ds::space::xs())
                            .child(
                                div()
                                    .text_size(text::xl())
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.fg_hsla())
                                    .child(kind.label()),
                            )
                            .child(badge),
                    )
                    .child(
                        div()
                            .text_size(text::base())
                            .text_color(t.muted_hsla())
                            .child(SharedString::from(format_harness_summary(status, is_en))),
                    ),
            )
            .child(actions);

        section = section.child(row);
    }

    section
}

#[cfg(test)]
mod tests;
