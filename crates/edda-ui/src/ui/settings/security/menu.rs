use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityMenu {
    External,
    Motion,
    Isolation,
    Network,
    Coverage,
}

struct OptionSpec {
    en: &'static str,
    es: &'static str,
    selected: fn(&crate::config::SecurityConfig) -> bool,
    apply: fn(&mut EddaApp, &mut Context<EddaApp>),
}

impl SecurityMenu {
    fn options(self) -> &'static [OptionSpec] {
        match self {
            Self::External => &[
                OptionSpec {
                    en: "Confirm",
                    es: "Confirmar",
                    selected: |sec| {
                        sec.external_write_policy == edda::policy::ExternalWritePolicy::Confirm
                    },
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.external_write_policy",
                            "external_write_policy=confirm".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.external_write_policy =
                                    edda::policy::ExternalWritePolicy::Confirm
                            },
                        )
                    },
                },
                OptionSpec {
                    en: "Deny",
                    es: "Denegar",
                    selected: |sec| {
                        sec.external_write_policy == edda::policy::ExternalWritePolicy::Deny
                    },
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.external_write_policy",
                            "external_write_policy=deny".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.external_write_policy =
                                    edda::policy::ExternalWritePolicy::Deny
                            },
                        )
                    },
                },
                OptionSpec {
                    en: "Allow",
                    es: "Permitir",
                    selected: |sec| {
                        sec.external_write_policy == edda::policy::ExternalWritePolicy::Allow
                    },
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.external_write_policy",
                            "external_write_policy=allow".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.external_write_policy =
                                    edda::policy::ExternalWritePolicy::Allow
                            },
                        )
                    },
                },
            ],
            Self::Motion => &[
                OptionSpec {
                    en: "Auto",
                    es: "Auto",
                    selected: |sec| sec.reduced_motion == edda::protection::MotionPreference::Auto,
                    apply: |app, cx| {
                        app.config.security.reduced_motion =
                            edda::protection::MotionPreference::Auto;
                        app.save_config_debounced(cx);
                        app.sync_titlebar(cx);
                    },
                },
                OptionSpec {
                    en: "Reduced",
                    es: "Reducidas",
                    selected: |sec| {
                        sec.reduced_motion == edda::protection::MotionPreference::Reduced
                    },
                    apply: |app, cx| {
                        app.config.security.reduced_motion =
                            edda::protection::MotionPreference::Reduced;
                        app.save_config_debounced(cx);
                        app.sync_titlebar(cx);
                    },
                },
                OptionSpec {
                    en: "Full",
                    es: "Completas",
                    selected: |sec| sec.reduced_motion == edda::protection::MotionPreference::Full,
                    apply: |app, cx| {
                        app.config.security.reduced_motion =
                            edda::protection::MotionPreference::Full;
                        app.save_config_debounced(cx);
                        app.sync_titlebar(cx);
                    },
                },
            ],
            Self::Isolation => &[
                OptionSpec {
                    en: "Off",
                    es: "Desactivado",
                    selected: |sec| sec.sandbox.mode == SandboxModeConfig::Off,
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.sandbox.mode",
                            "sandbox.mode=off".to_owned(),
                            cx,
                            |app, _| app.config.security.sandbox.mode = SandboxModeConfig::Off,
                        )
                    },
                },
                OptionSpec {
                    en: "Observe",
                    es: "Observar",
                    selected: |sec| sec.sandbox.mode == SandboxModeConfig::Observe,
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.sandbox.mode",
                            "sandbox.mode=observe".to_owned(),
                            cx,
                            |app, _| app.config.security.sandbox.mode = SandboxModeConfig::Observe,
                        )
                    },
                },
                OptionSpec {
                    en: "Restricted",
                    es: "Restringido",
                    selected: |sec| sec.sandbox.mode == SandboxModeConfig::Restricted,
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.sandbox.mode",
                            "sandbox.mode=restricted".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.sandbox.mode = SandboxModeConfig::Restricted
                            },
                        )
                    },
                },
                OptionSpec {
                    en: "Strict",
                    es: "Estricto",
                    selected: |sec| sec.sandbox.mode == SandboxModeConfig::Strict,
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.sandbox.mode",
                            "sandbox.mode=strict".to_owned(),
                            cx,
                            |app, _| app.config.security.sandbox.mode = SandboxModeConfig::Strict,
                        )
                    },
                },
            ],
            Self::Network => &[
                OptionSpec {
                    en: "Disabled",
                    es: "Sin red",
                    selected: |sec| sec.sandbox.network == SandboxNetworkMode::Disabled,
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.sandbox.network",
                            "sandbox.network=disabled".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.sandbox.network = SandboxNetworkMode::Disabled
                            },
                        )
                    },
                },
                OptionSpec {
                    en: "Local only",
                    es: "Solo local",
                    selected: |sec| sec.sandbox.network == SandboxNetworkMode::LoopbackOnly,
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.sandbox.network",
                            "sandbox.network=loopback".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.sandbox.network =
                                    SandboxNetworkMode::LoopbackOnly
                            },
                        )
                    },
                },
                OptionSpec {
                    en: "Brokered",
                    es: "Mediada",
                    selected: |sec| sec.sandbox.network == SandboxNetworkMode::BrokeredEndpoints,
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.sandbox.network",
                            "sandbox.network=brokered".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.sandbox.network =
                                    SandboxNetworkMode::BrokeredEndpoints
                            },
                        )
                    },
                },
            ],
            Self::Coverage => &[
                OptionSpec {
                    en: "Any",
                    es: "Cualquiera",
                    selected: |sec| sec.policy.minimum_coverage.is_none(),
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.policy.minimum_coverage",
                            "minimum_coverage=none".to_owned(),
                            cx,
                            |app, _| app.config.security.policy.minimum_coverage = None,
                        )
                    },
                },
                OptionSpec {
                    en: "Observed",
                    es: "Observada",
                    selected: |sec| {
                        sec.policy.minimum_coverage
                            == Some(edda::execution::ExecutionCoverage::Observed)
                    },
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.policy.minimum_coverage",
                            "minimum_coverage=observed".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.policy.minimum_coverage =
                                    Some(edda::execution::ExecutionCoverage::Observed)
                            },
                        )
                    },
                },
                OptionSpec {
                    en: "Cooperative",
                    es: "Cooperativa",
                    selected: |sec| {
                        sec.policy.minimum_coverage
                            == Some(edda::execution::ExecutionCoverage::Cooperative)
                    },
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.policy.minimum_coverage",
                            "minimum_coverage=cooperative".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.policy.minimum_coverage =
                                    Some(edda::execution::ExecutionCoverage::Cooperative)
                            },
                        )
                    },
                },
                OptionSpec {
                    en: "Enforced",
                    es: "Obligatoria",
                    selected: |sec| {
                        sec.policy.minimum_coverage
                            == Some(edda::execution::ExecutionCoverage::Enforced)
                    },
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.policy.minimum_coverage",
                            "minimum_coverage=enforced".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.policy.minimum_coverage =
                                    Some(edda::execution::ExecutionCoverage::Enforced)
                            },
                        )
                    },
                },
            ],
        }
    }
    pub(crate) fn position(self, sec: &crate::config::SecurityConfig) -> (usize, usize) {
        let options = self.options();
        (
            options.iter().position(|o| (o.selected)(sec)).unwrap_or(0),
            options.len(),
        )
    }
    pub(crate) fn choose(self, idx: usize, app: &mut EddaApp, cx: &mut Context<EddaApp>) {
        if let Some(option) = self.options().get(idx) {
            (option.apply)(app, cx);
        }
    }
    pub(super) fn render(
        self,
        app: &EddaApp,
        state: &SettingsOverlayState,
        t: Theme,
        cx: &mut Context<EddaApp>,
    ) -> gpui::AnyElement {
        let ids = match self {
            Self::External => DropdownIds {
                row: 5,
                trigger_id: "sec-external",
                menu_id: "sec-external-menu",
            },
            Self::Motion => DropdownIds {
                row: 7,
                trigger_id: "sec-motion",
                menu_id: "sec-motion-menu",
            },
            Self::Isolation => DropdownIds {
                row: 20,
                trigger_id: "sec-isolation",
                menu_id: "sec-isolation-menu",
            },
            Self::Network => DropdownIds {
                row: 21,
                trigger_id: "sec-network",
                menu_id: "sec-network-menu",
            },
            Self::Coverage => DropdownIds {
                row: 22,
                trigger_id: "sec-coverage",
                menu_id: "sec-coverage-menu",
            },
        };
        let kind = SettingsDropdown::Security(self);
        let en = app.language() == Language::En;
        let label = |item: &OptionSpec| if en { item.en } else { item.es };
        let selected = |item: &OptionSpec| (item.selected)(&app.config.security);
        let current = self
            .options()
            .iter()
            .find(|item| selected(item))
            .map(label)
            .unwrap_or(if en { "Custom" } else { "Personalizado" });
        let items = if state.open_dropdown == Some(kind) {
            self.options()
                .iter()
                .map(|item| {
                    dropdown_option(
                        selected(item),
                        plain_label(label(item), FontWeight::NORMAL, t.fg_hsla()),
                        t,
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
        dropdown_control(
            ids,
            state,
            kind,
            plain_label(current, FontWeight::MEDIUM, t.fg_hsla()),
            items,
            t,
            cx,
        )
    }
}
