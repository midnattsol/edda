use super::*;

pub(super) fn state_badge(
    state: &edda::plugin_host::PluginState,
    is_en: bool,
    t: Theme,
) -> (&'static str, gpui::Hsla) {
    match state {
        edda::plugin_host::PluginState::Disabled => (
            if is_en { "Disabled" } else { "Deshabilitado" },
            t.muted_hsla(),
        ),
        edda::plugin_host::PluginState::Available => (
            if is_en { "Available" } else { "Disponible" },
            t.info_hsla(),
        ),
        edda::plugin_host::PluginState::Active => {
            (if is_en { "Active" } else { "Activo" }, t.success_hsla())
        }
        edda::plugin_host::PluginState::PendingConsent => (
            if is_en {
                "Pending consent"
            } else {
                "Pendiente de autorización"
            },
            t.warning_hsla(),
        ),
        edda::plugin_host::PluginState::PendingReconsent { .. } => (
            if is_en {
                "Re-consent required"
            } else {
                "Requiere reautorización"
            },
            t.warning_hsla(),
        ),
        edda::plugin_host::PluginState::Error {
            crash_loop: true, ..
        } => ("CrashLoop", t.error_hsla()),
        edda::plugin_host::PluginState::Error { .. } => ("Error", t.error_hsla()),
        edda::plugin_host::PluginState::Incompatible { .. } => ("Incompatible", t.error_hsla()),
    }
}

pub(super) fn risk_color(tier: edda::plugin_host::CapabilityRiskTier, t: Theme) -> gpui::Hsla {
    match tier {
        edda::plugin_host::CapabilityRiskTier::Low => t.muted_hsla(),
        edda::plugin_host::CapabilityRiskTier::Medium => t.info_hsla(),
        edda::plugin_host::CapabilityRiskTier::High => t.warning_hsla(),
        edda::plugin_host::CapabilityRiskTier::Critical => t.danger_hsla(),
    }
}

pub(super) fn risk_label(tier: edda::plugin_host::CapabilityRiskTier, is_en: bool) -> &'static str {
    match (tier, is_en) {
        (edda::plugin_host::CapabilityRiskTier::Low, true) => "low",
        (edda::plugin_host::CapabilityRiskTier::Low, false) => "bajo",
        (edda::plugin_host::CapabilityRiskTier::Medium, true) => "medium",
        (edda::plugin_host::CapabilityRiskTier::Medium, false) => "medio",
        (edda::plugin_host::CapabilityRiskTier::High, true) => "high",
        (edda::plugin_host::CapabilityRiskTier::High, false) => "alto",
        (edda::plugin_host::CapabilityRiskTier::Critical, true) => "critical",
        (edda::plugin_host::CapabilityRiskTier::Critical, false) => "crítico",
    }
}

pub(super) fn plugin_kind_badge(
    kind: edda::plugin_host::PluginKind,
    is_en: bool,
    t: Theme,
) -> (&'static str, gpui::Hsla) {
    match kind {
        edda::plugin_host::PluginKind::Adapter => {
            (if is_en { "Adapter" } else { "Adaptador" }, t.info_hsla())
        }
        edda::plugin_host::PluginKind::PolicyPlugin => (
            if is_en {
                "PolicyPlugin"
            } else {
                "Plugin de política"
            },
            t.warning_hsla(),
        ),
        edda::plugin_host::PluginKind::UtilityPlugin => (
            if is_en {
                "UtilityPlugin"
            } else {
                "Plugin de utilidad"
            },
            t.muted_hsla(),
        ),
        edda::plugin_host::PluginKind::SupervisedExecutionBackend => (
            if is_en {
                "SupervisedExecutionBackend"
            } else {
                "Backend supervisado"
            },
            t.accent_hsla(),
        ),
    }
}

pub(super) fn negotiated_protocol_label(
    plugin: &edda::plugin_host::PluginRecordSnapshot,
) -> String {
    if let Some(proto) = &plugin.negotiated_protocol {
        format!("RPC v{proto}")
    } else if let Some(m) = &plugin.manifest {
        if m.min_edda_protocol == m.max_edda_protocol {
            format!("RPC v{}", m.min_edda_protocol)
        } else {
            format!("RPC v{}..{}", m.min_edda_protocol, m.max_edda_protocol)
        }
    } else {
        "RPC v1.0".to_owned()
    }
}
