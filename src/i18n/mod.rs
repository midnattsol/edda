//! Internationalization (`en` / `es`) for Edda's user interface strings.

mod en;
mod es;

use serde::{Deserialize, Serialize};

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

/// Maps internal radar input hints returned by `crate::pty::radar::detect_needs_input`
/// into localized UI text for the active language.
pub fn translate_input_hint(hint: &str, lang: Language) -> &str {
    let s = strings(lang);
    match hint {
        "Esperando contraseña" => s.radar_waiting_password,
        "Esperando confirmación" => s.radar_waiting_confirm,
        _ => hint,
    }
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
    radar_waiting_password,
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
    ctx_ai_access,
    ctx_no_group,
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
    filter_badge,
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
    fn language_helpers_and_input_hint_translation_work() {
        assert_eq!(Language::default(), Language::Es);
        assert_eq!(Language::Es.code(), "es");
        assert_eq!(Language::En.code(), "en");
        assert_eq!(Language::Es.label(), "Español");
        assert_eq!(Language::En.label(), "English");
        assert_eq!(Language::Es.toggle(), Language::En);
        assert_eq!(Language::En.toggle(), Language::Es);

        assert_eq!(
            translate_input_hint("Esperando contraseña", Language::En),
            "Waiting for password"
        );
        assert_eq!(
            translate_input_hint("Esperando confirmación", Language::En),
            "Waiting for confirmation"
        );
        assert_eq!(
            translate_input_hint("Esperando contraseña", Language::Es),
            "Esperando contraseña"
        );
        assert_eq!(
            translate_input_hint("Custom prompt", Language::En),
            "Custom prompt"
        );
    }
}
