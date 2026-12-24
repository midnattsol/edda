//! Internationalization (`en` / `es`) for Edda's user interface strings.

mod en;
mod es;

use serde::{Deserialize, Serialize};

use crate::daemon::DaemonStatus;
use crate::pty::InputHint;

pub use en::EN;
pub use es::ES;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    Es,
    En,
}

impl Language {
    pub fn code(self) -> &'static str {
        match self {
            Self::Es => "es",
            Self::En => "en",
        }
    }

    #[cfg(test)]
    pub fn label(self) -> &'static str {
        match self {
            Self::Es => "Español",
            Self::En => "English",
        }
    }

    #[cfg(test)]
    pub fn toggle(self) -> Self {
        match self {
            Self::Es => Self::En,
            Self::En => Self::Es,
        }
    }
}

pub fn strings(lang: Language) -> &'static UiStrings {
    match lang {
        Language::Es => &ES,
        Language::En => &EN,
    }
}

pub fn translate_input_hint(hint: InputHint, lang: Language) -> &'static str {
    let s = strings(lang);
    match hint {
        InputHint::Password => s.radar_waiting_password,
        InputHint::Input => s.radar_waiting_input,
        InputHint::Confirmation => s.radar_waiting_confirm,
        InputHint::Custom(message) => message,
    }
}

pub fn daemon_notice(status: DaemonStatus, lang: Language) -> Option<&'static str> {
    let s = strings(lang);
    Some(match status {
        DaemonStatus::Offline | DaemonStatus::Current => return None,
        DaemonStatus::Unavailable => s.daemon_unavailable,
        DaemonStatus::Incompatible => s.daemon_incompatible,
        DaemonStatus::UnknownAttachments => s.daemon_unknown_attachments,
        DaemonStatus::Limited => s.daemon_limited,
        DaemonStatus::Pending => s.daemon_pending,
    })
}

macro_rules! define_ui_strings {
    ($($field:ident),* $(,)?) => {
        #[derive(Debug, Clone, Copy)]
        pub struct UiStrings {
            $(pub $field: &'static str,)*
        }

        #[cfg(test)]
        impl UiStrings {
            fn all_fields(&self) -> Vec<(&'static str, &'static str)> {
                vec![$((stringify!($field), self.$field),)*]
            }
        }
    };
}

define_ui_strings!(
    // Radar & App toasts
    daemon_unavailable,
    daemon_incompatible,
    daemon_unknown_attachments,
    daemon_limited,
    daemon_pending,
    radar_waiting_password,
    radar_waiting_input,
    radar_waiting_confirm,
    toast_nothing_to_copy,
    toast_copied_llm,
    toast_lines_word,
    toast_secrets_redacted,
    toast_pasted,
    toast_pasted_no_secrets,
    notify_tab_prefix,
    notify_tab_finished,
    diff_before_after,
    diff_run_cmd_first,
    diff_baseline_saved,
    diff_split_needed,
    diff_unzoom_needed,
    diff_run_cmd_compare,
    diff_pane_1,
    diff_pane_2,
    diff_no_differences,
    diff_copy_btn,
    diff_copied_toast,
    grant_executed_prefix,
    grant_proposal_rejected,
    grant_pane_private,
    grant_shared_ro,
    grant_shared_rw,
    tmux_no_active,
    tmux_connected,
    tmux_disconnected,
    agent_fallback,
    proposal_prefix,
    proposal_run_btn,
    proposal_discard_btn,
    // Terminal pane & titlebar
    pane_no_matching_lines,
    pane_esc_to_return,
    pane_process_exited,
    pane_reconnect,
    pane_diff_ready,
    pill_broadcast_tab,
    pill_broadcast_all,
    pill_zoom,
    ctl_mcp_disabled_hint,
    // Context menus
    ctx_copy,
    ctx_paste,
    ctx_paste_redacted,
    ctx_copy_llm,
    ctx_search_scrollback,
    ctx_live_filter,
    ctx_diff_compare,
    ctx_clear_terminal,
    ctx_split_right,
    ctx_split_down,
    ctx_zoom_restore,
    ctx_zoom_pane,
    ctx_new_tab,
    ctx_broadcast_disable,
    ctx_broadcast_group,
    ctx_broadcast_splits,
    ctx_broadcast_label,
    ctx_split_label,
    ctx_split_right_short,
    ctx_split_down_short,
    access_confirm,
    access_read,
    access_history,
    access_text,
    access_commands,
    access_split,
    access_duration,
    access_unlimited,
    access_agent,
    access_all,
    access_apply,
    access_revoke,
    access_custom,
    access_screen,
    access_expired,
    access_blocked,
    ctx_ai_access,
    ctx_security,
    ctx_create_send_group,
    ctx_leave_send_group,
    ctx_access_off,
    ctx_access_ro,
    ctx_access_rw,
    ctx_close_pane,
    ctx_tab_new_group,
    ctx_tab_move_group,
    ctx_grp_profile,
    ctx_no_profile,
    ctx_group_name,
    ctx_manage_profiles,
    pty_spawn_failed,
    pty_input_failed,
    ctx_tab_leave_group,
    ctx_tab_rename,
    ctx_tab_keep_alive,
    ctx_tab_close,
    ctx_grp_rename,
    ctx_grp_new_tab,
    ctx_grp_expand,
    ctx_grp_collapse,
    ctx_grp_ungroup,
    ctx_grp_close,
    // Command palette
    pal_new_window,
    pal_toggle_zoom,
    pal_toggle_broadcast,
    pal_toggle_broadcast_all,
    pal_copy_llm,
    pal_paste_redacted,
    pal_jump_attention,
    pal_live_filter,
    pal_diff_before_after,
    pal_split_diff,
    pal_coordination,
    mc_coordination,
    pal_mission_control,
    pal_ssh_connect,
    pal_detach_tmux,
    pal_history_search,
    pal_move_tab_left,
    pal_move_tab_right,
    pal_group_active_tab,
    pal_toggle_group_collapsed,
    pal_ungroup_active_tab,
    pal_reload_config,
    pal_theme_prefix,
    pal_placeholder,
    pal_empty_footer,
    pal_footer_hint,
    pal_open_settings,
    pal_reopen_closed_tab,
    pal_detach_pane,
    pal_send_to_agent,
    pal_snippet_paste,
    pal_search_profiles,
    pal_search_snippets,
    pal_open_profile,
    pal_manage_profiles,
    // SSH overlay
    ssh_title,
    ssh_title_plain,
    ssh_footer_hint,
    ssh_placeholder,
    ssh_auto_tmux,
    ssh_only_ssh,
    ssh_no_hosts,
    ssh_press_enter,
    ssh_controlmaster_active,
    ssh_recent_detail,
    ssh_recent_source,
    // History, Search, Filter & Modals
    hist_placeholder,
    hist_none_found,
    hist_no_matches,
    hist_footer_hint,
    hint_esc_close,
    search_placeholder,
    search_type_to_search,
    filter_title,
    filter_regex_invalid,
    filter_regex_placeholder,
    filter_placeholder,
    close_confirm_pane,
    close_confirm_tab,
    close_confirm_group,
    close_confirm_body,
    btn_cancel,
    btn_close,
    // Mission Control
    mc_pane_sg,
    mc_pane_pl,
    mc_pane_unit,
    mc_working,
    mc_waiting,
    mc_done,
    mc_errors_singular,
    mc_errors_plural,
    mc_exit_prefix,
    mc_proposal_sg,
    mc_proposal_pl,
    mc_subscriber_sg,
    mc_subscriber_pl,
    mc_sort_urgency,
    mc_sort_tabs,
    mc_clean,
    mc_filter_placeholder,
    mc_new_btn,
    mc_all_groups,
    mc_group_default,
    mc_broadcast_placeholder,
    mc_empty_filters,
    mc_empty_pane,
    mc_status_working,
    mc_status_done,
    mc_card_current,
    mc_reply_placeholder,
    mc_stop_ctrlc,
    mc_copy_error_llm,
    mc_cm_mcp_enable,
    mc_cm_mcp_rw,
    mc_cm_mcp_disable,
    mc_cm_open,
    mc_cm_live,
    mc_cm_unpin,
    mc_cm_pin,
    mc_cm_diff_view,
    mc_cm_change_group,
    mc_cm_send_ctrlc,
    mc_toast_ctrlc_sent,
    mc_toast_closed_prefix,
    mc_toast_done_panes,
    mc_toast_broadcast_sent,
    mc_toast_sent_y,
    mc_sc_pin,
    mc_sc_filter,
    mc_sc_sort,
    mc_sc_density,
    mc_sc_copy_llm,
    mc_sc_approve,
    mc_sc_send_ctrlc,
    mc_sc_close,
    mc_sc_new,
    mc_sc_filters,
    mc_sc_exit_live,
    mc_sc_send_esc,
    mc_sc_click_other,
    mc_sc_switch_pane,
    mc_sc_fullscreen,
    mc_sc_open,
    mc_sc_exit_filter,
    mc_sc_send_visible,
    mc_sc_cancel,
    mc_sc_send,
    mc_sc_right_click,
    mc_sc_menu,
    mc_sc_wheel,
    mc_sc_scroll_desc,
    mc_sc_hide_shortcuts,
    mc_sc_more_shortcuts,
    mc_ghost_new_pane,
    // Protected Mode & Plugins UI
    prot_tip_tab,
    prot_tip_group_prefix,
    prot_tip_workspace,
    prot_tip_migrated,
    cov_tip_no_preexec,
    cov_tip_adapter_limited,
    cov_tip_degraded,
    cov_tip_unknown,
    cov_tip_cooperative,
    cov_tip_enforced,
    prot_tip_group_full_prefix,
    prot_tip_group_full_suffix,
    prot_tip_group_partial_prefix,
    prot_tip_group_partial_suffix,
    prot_origin_tab,
    prot_origin_group,
    prot_origin_workspace,
    prot_origin_migrated,
    prot_badge_label,
    ctx_tab_protect_enable,
    ctx_tab_protect_disable,
    ctx_tab_unprotect_only,
    ctx_tab_inherit_group,
    ctx_grp_protect_default,
    ctx_grp_protect_all,
    ctx_grp_unprotect_all,
    pal_toggle_tab_protection,
    pal_protect_group_all,
    pal_unprotect_group_all,
    pal_open_security,
    pal_open_plugins,
    pal_hint_security,
    pal_hint_plugins,
    pal_hint_protected,
    prot_confirm_btn,
    prot_paste_btn,
    prot_include_btn,
    prot_stop_btn,
    prot_ctrl_chars_badge,
    prot_targets_heading,
    prot_reasons_heading,
    prot_close_protected_label,
    mc_broadcast_excluded,
    mc_broadcast_include_btn,
    mc_broadcast_included_btn,
    // Coverage & Shield variants
    cov_enforced,
    cov_cooperative,
    cov_observed,
    cov_degraded,
    cov_unavailable,
    cov_unsupported,
    cov_unknown,
    cov_off,
    cov_badge_enforced,
    cov_badge_cooperative,
    cov_badge_observed,
    cov_badge_degraded,
    cov_badge_unavailable,
    cov_badge_unsupported,
    cov_badge_unknown,
    cov_badge_off,
    cov_tip_sandbox,
    cov_tip_supervision,
    cov_tip_adapter,
    // Context menus & Palette additions
    ctx_audit_history,
    ctx_security_settings,
    pal_audit_history,
    pal_hint_audit,
    // Secure Authorization Modal
    prot_host_auth_banner,
    prot_deny_banner,
    prot_paste_source,
    prot_paste_clipboard,
    prot_paste_content,
    prot_paste_multiline,
    prot_paste_control,
    prot_paste_limit,
    prot_meta_actor,
    prot_meta_app_adapter,
    prot_meta_profile,
    prot_meta_session,
    prot_meta_action,
    prot_meta_severity,
    prot_meta_plugin,
    prot_meta_targets,
    prot_meta_coverage,
    prot_meta_breakdown,
    prot_meta_redacted_preview,
    prot_meta_expires,
    prot_meta_expired,
    prot_sev_critical,
    prot_sev_high,
    prot_sev_medium,
    prot_sev_low,
    prot_close_btn,
    prot_keyboard_hint,
    prot_masking_risk_warn,
    prot_low_coverage_warn,
    // Audit History View
    audit_title,
    audit_placeholder,
    audit_loading,
    audit_empty,
    audit_filter_all,
    audit_filter_allow,
    audit_filter_confirm,
    audit_filter_deny,
    audit_filter_degraded,
    audit_dropped_prefix,
    audit_dropped_suffix,
    audit_refresh_btn,
    audit_export_btn,
    audit_clear_btn,
    audit_footer_hint,
    // Settings Security & Plugins
    sec_live_coverage_heading,
    sec_sandbox_level,
    sec_sandbox_level_hint,
    sec_sandbox_net,
    sec_sandbox_net_hint,
    sec_min_coverage,
    sec_min_coverage_hint,
    sec_allow_ws_writes,
    sec_reload_cfg_btn,
    sec_audit_heading,
    sec_open_audit_btn,
    pl_host_isolation_heading,
    pl_adapters_heading,
    pl_adapter_installed,
    pl_adapter_not_installed,
    pl_adapter_install,
    pl_adapter_uninstall,
    pl_live_coverage_label,
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_ui_strings_are_non_empty_in_en_and_es() {
        for lang in [Language::Es, Language::En] {
            let s = strings(lang);
            for (name, value) in s.all_fields() {
                assert!(
                    !value.trim().is_empty(),
                    "missing or empty i18n field '{name}' for language {:?}",
                    lang
                );
            }
        }
    }

    #[test]
    fn en_and_es_have_exact_field_count_parity_and_localized_prose() {
        let en_fields = strings(Language::En).all_fields();
        let es_fields = strings(Language::Es).all_fields();
        assert_eq!(en_fields.len(), es_fields.len());
        for ((en_key, en_val), (es_key, es_val)) in en_fields.iter().zip(es_fields.iter()) {
            assert_eq!(en_key, es_key);
            assert!(!en_val.trim().is_empty());
            assert!(!es_val.trim().is_empty());
        }
        // Spot-check that newly added security/audit/modal strings are genuinely localized.
        for key in [
            "audit_title",
            "prot_host_auth_banner",
            "sec_sandbox_level",
            "pl_adapters_heading",
            "cov_enforced",
        ] {
            let en_v = en_fields.iter().find(|(k, _)| *k == key).expect(key).1;
            let es_v = es_fields.iter().find(|(k, _)| *k == key).expect(key).1;
            assert_ne!(en_v, es_v, "key '{key}' should differ between EN and ES");
        }
    }

    #[test]
    fn language_helpers_and_input_hint_translation_work() {
        assert_eq!(Language::default(), Language::Es);
        assert_eq!(Language::Es.code(), "es");
        assert_eq!(Language::En.code(), "en");
        assert_eq!(Language::Es.label(), "Español");
        assert_eq!(Language::En.label(), "English");
        assert_eq!(Language::Es.toggle(), Language::En);
        assert_eq!(Language::En.toggle(), Language::Es);

        assert_eq!(
            translate_input_hint(InputHint::Password, Language::En),
            "Waiting for password"
        );
        assert_eq!(
            translate_input_hint(InputHint::Confirmation, Language::En),
            "Waiting for confirmation"
        );
        assert_eq!(
            translate_input_hint(InputHint::Password, Language::Es),
            "Esperando contraseña"
        );
        assert_eq!(
            translate_input_hint(InputHint::Custom("Custom prompt"), Language::En),
            "Custom prompt"
        );
    }

    #[test]
    fn daemon_notices_only_report_actionable_states_in_the_selected_language() {
        let initial = DaemonStatus::default();
        assert_eq!(initial, DaemonStatus::Offline);
        assert!(!initial.can_terminate());
        assert!(!initial.inventory_unknown());
        for status in [DaemonStatus::Offline, DaemonStatus::Current] {
            assert!(daemon_notice(status, Language::En).is_none());
        }
        for status in [
            DaemonStatus::Unavailable,
            DaemonStatus::Incompatible,
            DaemonStatus::UnknownAttachments,
            DaemonStatus::Limited,
            DaemonStatus::Pending,
        ] {
            let es = daemon_notice(status, Language::Es).unwrap();
            let en = daemon_notice(status, Language::En).unwrap();
            assert_ne!(es, en);
        }
    }
}
