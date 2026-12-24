use super::*;

// The CLI keeps the raw probe notes. Settings describes the impact on the
// current platform using the same capabilities as the projected coverage.
fn sandbox_details(eval: &edda::sandbox::SandboxPlan, lang: Language) -> Vec<String> {
    use edda::sandbox::CapabilitySupport;
    let caps = &eval.capabilities;
    let tr = |en, es| if lang == Language::En { en } else { es };
    if caps.os == "macos" {
        let mut lines = Vec::new();
        if !caps.macos_endpoint_security.is_supported() {
            lines.push(tr(
                "This build of Edda for macOS cannot fully isolate file and network access.",
                "Esta versión de Edda para macOS no puede aislar por completo el acceso a los archivos y a la red.",
            ).to_owned());
        }
        if !eval.can_launch {
            lines.push(
                tr(
                    "The selected isolation requirements prevent new processes from starting.",
                    "Los requisitos de aislamiento seleccionados impiden iniciar nuevos procesos.",
                )
                .to_owned(),
            );
        }
        return lines;
    }

    let mut lines = Vec::new();
    if caps.os == "linux" {
        let status = |cap: &CapabilitySupport| match cap {
            CapabilitySupport::Supported => tr("available", "disponible"),
            CapabilitySupport::Partial(_) => tr("partial", "parcial"),
            CapabilitySupport::Unavailable(_) => tr("unavailable", "no disponible"),
            CapabilitySupport::Unsupported(_) => tr("unsupported", "no compatible"),
            CapabilitySupport::Deprecated(_) => tr("obsolete", "obsoleto"),
        };
        let abi = caps
            .landlock_abi
            .map(|v| format!(" (ABI {v})"))
            .unwrap_or_default();
        lines.push(format!(
            "Landlock {}{abi} · userns {} · seccomp {} · pidfd {}",
            status(&caps.landlock),
            status(&caps.user_namespaces),
            status(&caps.seccomp_bpf),
            status(&caps.process_group_pidfd)
        ));
    }
    lines.extend(eval.notes.iter().cloned());
    lines
}

pub(super) fn render_live_coverage_section(
    app: &EddaApp,
    lang: Language,
    t: Theme,
    eval: &edda::sandbox::SandboxPlan,
) -> Div {
    let is_en = lang == Language::En;
    let s = strings(lang);
    let active_pane = app.active_pane_id();
    let cov = crate::ui::titlebar::pane_coverage_summary(app, active_pane);
    let is_protected = active_pane.is_some_and(|pid| app.pane_protection(pid).protected);
    let variant = ShieldVariant::from_posture(is_protected, cov.headline);

    let status = ds::shield_indicator("sec-live-cov", variant, 14., false, lang, t)
        .text_size(text::xl())
        .text_color(variant.color(t))
        .gap(ds::space::sm())
        .child(variant.label(lang));
    let mut card = div().flex().flex_col().child(row_shell(
        s.sec_live_coverage_heading,
        None,
        status.into_any_element(),
        false,
        t,
    ));
    if cov.breakdown.has_adapter_masking_risk {
        card = card.child(
            div()
                .text_size(text::lg())
                .text_color(t.warning_hsla())
                .child(s.prot_masking_risk_warn),
        );
    }
    if eval.level != edda::sandbox::SandboxLevel::Off && !eval.notes.is_empty() {
        card = card.child(
            div()
                .text_size(text::lg())
                .text_color(t.warning_hsla())
                .child(if is_en {
                    "Review isolation limits in Technical details".to_owned()
                } else {
                    "Revisa las limitaciones de aislamiento en Detalles técnicos".to_owned()
                }),
        );
    }

    card
}

pub(super) fn render_details(
    app: &EddaApp,
    state: &SettingsOverlayState,
    lang: Language,
    t: Theme,
    eval: &edda::sandbox::SandboxPlan,
    cx: &mut Context<EddaApp>,
) -> Div {
    let s = strings(lang);
    let is_en = lang == Language::En;
    let toggle = quiet_action_tone("sec-details", t.accent_hsla())
        .child(match (state.security_details, is_en) {
            (true, true) => "Hide",
            (true, false) => "Ocultar",
            (false, true) => "Show",
            (false, false) => "Mostrar",
        })
        .on_click(cx.listener(|app, _, _, cx| {
            if let Some(state) = &mut app.settings_overlay {
                state.security_details = !state.security_details;
                cx.notify();
            }
        }));
    let mut section = div().flex().flex_col().child(row_shell(
        s.pl_host_isolation_heading,
        None,
        toggle.into_any_element(),
        true,
        t,
    ));
    if !state.security_details {
        return section;
    }
    let isolation = if eval.level == edda::sandbox::SandboxLevel::Off {
        s.ctx_access_off
    } else {
        let projected =
            edda::execution::aggregate_coverage_headline(&eval.projected_coverage).headline;
        ShieldVariant::from_posture(true, projected).label(lang)
    };
    let adapters = edda::plugin_host::global_plugin_host()
        .adapters()
        .list_adapters()
        .into_iter()
        .map(|rec| {
            format!(
                "{} · {}",
                rec.adapter_id,
                ShieldVariant::from_posture(true, rec.reported_coverage).label(lang)
            )
        })
        .collect::<Vec<_>>();

    let cov = crate::ui::titlebar::pane_coverage_summary(app, app.active_pane_id());
    use edda::execution::CoverageDomain;
    let domains = [
        (CoverageDomain::CommandExec, "Commands", "Comandos"),
        (CoverageDomain::ToolCall, "Tools", "Herramientas"),
        (CoverageDomain::FileSystem, "Files", "Archivos"),
        (CoverageDomain::Network, "Network", "Red"),
        (CoverageDomain::ProcessTree, "Processes", "Procesos"),
        (
            CoverageDomain::CredentialAccess,
            "Credentials",
            "Credenciales",
        ),
    ];
    for (idx, variant) in ShieldVariant::ALL.into_iter().enumerate() {
        let names = domains
            .iter()
            .filter(|(domain, _, _)| {
                ShieldVariant::from_posture(true, cov.snapshot.get(*domain)) == variant
            })
            .map(|(_, en, es)| if is_en { *en } else { *es })
            .collect::<Vec<_>>();
        if names.is_empty() {
            continue;
        }
        let status = ds::shield_indicator(("sec-domain", idx), variant, 14., false, lang, t)
            .gap(ds::space::sm())
            .text_size(text::lg())
            .text_color(variant.color(t))
            .child(variant.label(lang));
        section = section.child(row_shell(
            SharedString::from(names.join(", ")),
            None,
            status.into_any_element(),
            false,
            t,
        ));
    }
    let mut supervision = format!("{} · {}", s.cov_tip_supervision, cov.supervision_backend);
    if let Some(adapter) = cov.active_adapter {
        supervision.push_str(&format!(" · {} · {adapter}", s.cov_tip_adapter));
    }
    section = section.child(
        div()
            .flex()
            .flex_col()
            .gap(ds::space::md())
            .text_size(text::lg())
            .text_color(t.muted_hsla())
            .pt(ds::space::md())
            .child(supervision)
            .child(format!("{} · {isolation}", s.cov_tip_sandbox))
            .children(adapters)
            .children(sandbox_details(eval, lang)),
    );
    if let Some(log) = &app.audit_log {
        let stats = log.stats();
        let days = app.config.security.audit.retention_days;
        let (written, bytes, rotated) = (
            stats.total_records_written,
            stats.active_file_bytes,
            stats.rotated_files_count,
        );
        let summary = if is_en {
            format!(
                "{written} records · {bytes} bytes · {rotated} rotated files · {days} days retention"
            )
        } else {
            format!(
                "{written} registros · {bytes} bytes · {rotated} archivos rotados · {days} días de retención"
            )
        };
        section = section.child(
            div()
                .pt(ds::space::md())
                .text_size(text::lg())
                .text_color(t.muted_hsla())
                .child(summary),
        );
    }
    section.child(row_shell(
        if is_en {
            "Configuration"
        } else {
            "Configuración"
        },
        None,
        quiet_action_tone("sec-reload-cfg-btn", t.accent_hsla())
            .child(s.sec_reload_cfg_btn)
            .on_click(cx.listener(|app, _, window, cx| app.reload_config(window, cx)))
            .into_any_element(),
        true,
        t,
    ))
}

pub(super) fn render_sandbox_and_coverage_section(
    app: &EddaApp,
    state: &SettingsOverlayState,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let s = strings(lang);
    let sb = &app.config.security.sandbox;
    let ws_writes_toggle = checkbox(
        23,
        "sec-sb-ws-writes",
        sb.allow_workspace_writes,
        t,
        cx.listener(|this, _, _, cx| {
            cx.stop_propagation();
            let next = !this.config.security.sandbox.allow_workspace_writes;
            gate_policy_mutation(
                this,
                "security.sandbox.allow_workspace_writes",
                format!("allow_workspace_writes={next}"),
                cx,
                move |app, _| {
                    app.config.security.sandbox.allow_workspace_writes = next;
                },
            );
        }),
    );

    div()
        .flex()
        .flex_col()
        .child(row_shell(
            s.sec_sandbox_level,
            Some(s.sec_sandbox_level_hint),
            SecurityMenu::Isolation.render(app, state, t, cx),
            false,
            t,
        ))
        .child(row_shell(
            s.sec_sandbox_net,
            Some(s.sec_sandbox_net_hint),
            SecurityMenu::Network.render(app, state, t, cx),
            false,
            t,
        ))
        .child(row_shell(
            s.sec_min_coverage,
            Some(s.sec_min_coverage_hint),
            SecurityMenu::Coverage.render(app, state, t, cx),
            false,
            t,
        ))
        .child(row_shell(
            s.sec_allow_ws_writes,
            None,
            ws_writes_toggle,
            false,
            t,
        ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use edda::sandbox::{SandboxCapabilities, SandboxLevel, SandboxPlan};

    #[test]
    fn macos_details_explain_limits_without_raw_probe_notes_or_linux_features() {
        let mut plan = SandboxPlan {
            level: SandboxLevel::Off,
            capabilities: SandboxCapabilities::base_for_os("macos"),
            can_launch: true,
            missing_requirements: vec![],
            projected_coverage: Default::default(),
            notes: vec!["sandbox-exec is deprecated".into()],
        };
        let es = sandbox_details(&plan, Language::Es);
        assert_eq!(es.len(), 1);
        assert!(es[0].contains("archivos") && es[0].contains("red"));
        assert!(!es[0].contains("deprecated") && !es[0].contains("Landlock"));
        plan.level = SandboxLevel::Strict;
        plan.can_launch = false;
        let en = sandbox_details(&plan, Language::En);
        assert!(en.iter().any(|line| line.contains("prevent new processes")));
    }
}
