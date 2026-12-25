use super::*;

fn on_active_pane(
    app: &mut EddaApp,
    cx: &mut Context<EddaApp>,
    operation: impl FnOnce(&mut EddaApp, crate::pane::PaneId, &mut Context<EddaApp>),
) {
    if let Some(id) = app.active_pane_id() {
        operation(app, id, cx);
    }
}

pub fn execute_action(
    app: &mut EddaApp,
    action: PaletteAction,
    window: &mut Window,
    cx: &mut Context<EddaApp>,
) {
    match action {
        PaletteAction::OpenProfile(id) => app.open_profile(&id, window, cx),
        PaletteAction::ManageProfiles => app.manage_profiles(cx),
        PaletteAction::NewTab => {
            app.new_tab(window, cx);
        }
        PaletteAction::NewWindow => {
            cx.defer(crate::open_window);
        }
        PaletteAction::SplitRight => {
            app.split_active(SplitAxis::Horizontal, window, cx);
        }
        PaletteAction::SplitDown => {
            app.split_active(SplitAxis::Vertical, window, cx);
        }
        PaletteAction::ToggleZoom => {
            app.toggle_zoom(window, cx);
        }
        PaletteAction::ToggleBroadcast => {
            app.toggle_broadcast(cx);
        }
        PaletteAction::ToggleBroadcastAll => {
            app.toggle_broadcast_all(cx);
        }
        PaletteAction::JumpAttention => {
            app.jump_to_next_attention(window, cx);
        }
        PaletteAction::Copy => on_active_pane(app, cx, EddaApp::copy_plain_text),
        PaletteAction::CopyPaneId(id) => app.copy_pane_id(id, cx),
        PaletteAction::OpenPaneAccess(id) => app.open_pane_access(id, window, cx),
        PaletteAction::GoToPane(id) => {
            if let Some(idx) = app.tabs.iter().position(|tab| tab.root.contains(id)) {
                app.focus_tab_and_pane(idx, id, window, cx);
            }
        }
        PaletteAction::CopyForLlm => {
            app.copy_for_llm(cx);
        }
        PaletteAction::PasteRedacted => on_active_pane(app, cx, EddaApp::paste_redacted),
        PaletteAction::OpenSearch => {
            app.open_search(cx);
        }
        PaletteAction::OpenLiveFilter => {
            app.open_live_filter(cx);
        }
        PaletteAction::TogglePaneDiff => {
            on_active_pane(app, cx, EddaApp::toggle_pane_diff_baseline)
        }
        PaletteAction::ToggleSplitDiff => {
            app.toggle_split_diff(cx);
        }
        PaletteAction::OpenHistory => {
            app.open_history(cx);
        }
        PaletteAction::ClearTerminal => {
            if let Some(id) = app.active_pane_id() {
                app.clear_pane(id);
            }
        }
        PaletteAction::OpenSettings => {
            app.toggle_settings(cx);
        }
        PaletteAction::ReloadConfig => {
            app.reload_config(window, cx);
        }
        PaletteAction::MoveTabLeft => {
            app.move_active_tab(-1, cx);
        }
        PaletteAction::MoveTabRight => {
            app.move_active_tab(1, cx);
        }
        PaletteAction::GroupActiveTab => {
            app.create_tab_group_for_tab(app.active_tab, false, cx);
        }
        PaletteAction::ToggleActiveGroupCollapsed => {
            if let Some(gid) = app.tabs.get(app.active_tab).and_then(|t| t.group_id) {
                app.toggle_tab_group_collapsed(gid, window, cx);
            }
        }
        PaletteAction::UngroupActiveTab => {
            app.assign_tab_to_group(app.active_tab, None, cx);
        }
        PaletteAction::OpenCoordination => app.open_coordination(cx),
        PaletteAction::ToggleMissionControl => {
            app.toggle_mission_control(cx);
        }
        PaletteAction::OpenSshConnect => {
            app.open_ssh_overlay(cx);
        }
        PaletteAction::DetachTmux => {
            app.detach_active_tmux(cx);
        }
        PaletteAction::SetTheme(idx) => {
            app.set_theme_index(idx, cx);
        }
        PaletteAction::SetLanguage(lang) => {
            app.set_language(lang, cx);
        }
        PaletteAction::OpenWslTab(idx) => {
            if let Some(distro) = crate::wsl::wsl_distros().get(idx) {
                app.open_wsl_tab(distro, window, cx);
            }
        }
        PaletteAction::SplitWslRight(idx) => {
            if let Some(distro) = crate::wsl::wsl_distros().get(idx) {
                app.split_wsl(distro, SplitAxis::Horizontal, window, cx);
            }
        }
        PaletteAction::ReopenClosedTab => {
            app.reopen_closed_tab(window, cx);
        }
        PaletteAction::DetachPaneToTab => {
            if let Some(pid) = app.active_pane_id() {
                app.detach_pane_to_tab(pid, window, cx);
            }
        }
        PaletteAction::SendToAgent => app.send_active_to_first_agent(window, cx),
        PaletteAction::ToggleTabProtection => {
            app.toggle_tab_protection(app.active_tab, cx);
        }
        PaletteAction::ProtectActiveGroup => {
            if let Some(gid) = app.tabs.get(app.active_tab).and_then(|t| t.group_id) {
                app.protect_all_tabs_in_group(gid, cx);
            } else {
                let eff = app.tab_protection(app.active_tab);
                if !eff.protected {
                    app.toggle_tab_protection(app.active_tab, cx);
                }
            }
        }
        PaletteAction::UnprotectActiveGroup => {
            if let Some(gid) = app.tabs.get(app.active_tab).and_then(|t| t.group_id) {
                app.unprotect_group_and_inherited_tabs(gid, cx);
            } else {
                let eff = app.tab_protection(app.active_tab);
                if eff.protected {
                    app.toggle_tab_protection(app.active_tab, cx);
                }
            }
        }
        PaletteAction::OpenSecuritySettings => {
            if app.settings_overlay.is_none() {
                app.toggle_settings(cx);
            }
            if let Some(st) = app.settings_overlay.as_mut() {
                st.active_tab = crate::ui::settings::SettingsTab::Security;
                st.open_dropdown = None;
                cx.notify();
            }
        }
        PaletteAction::OpenPluginsSettings => {
            if app.settings_overlay.is_none() {
                app.toggle_settings(cx);
            }
            if let Some(st) = app.settings_overlay.as_mut() {
                st.active_tab = crate::ui::settings::SettingsTab::Plugins;
                st.open_dropdown = None;
            }
            crate::ui::settings::plugins::ensure_legacy_plugins_loaded_async(app, cx);
            cx.notify();
        }
        PaletteAction::OpenAuditHistory => {
            app.open_audit_history(cx);
        }
        PaletteAction::RunSnippet(snippet) => app.run_snippet(&snippet, cx),
        PaletteAction::LaunchPlugin(name, path) => app.launch_plugin(name, &path, window, cx),
        PaletteAction::PluginCommand {
            plugin_id,
            command_id,
            title,
        } => {
            let active_tab_ext = app.tabs.get(app.active_tab).map(|tab| {
                edda::protection::format_external_id(edda::protection::ExternalEntityId::tab(
                    app.window_id,
                    tab.id,
                ))
            });
            let active_pane_ext = app.active_pane_id().map(|pid| {
                edda::protection::format_external_id(edda::protection::ExternalEntityId::pane(
                    app.window_id,
                    pid.0,
                ))
            });
            let prot = app.tab_protection(app.active_tab);
            app.sync_bridge_snapshot();
            let args = serde_json::json!({
                "tab_id": active_tab_ext,
                "pane_id": active_pane_ext,
                "protected": prot.protected,
            });
            cx.spawn(async move |this, cx| {
                let res = cx
                    .background_executor()
                    .spawn(async move {
                        edda::plugin_host::global_plugin_host().trigger_command(
                            &plugin_id,
                            &command_id,
                            args,
                        )
                    })
                    .await;
                let _ = this.update(cx, |app, cx| {
                    let notifs = edda::plugin_host::global_plugin_host().drain_notifications();
                    for n in &notifs {
                        app.show_toast(format!("{}: {}", n.title, n.body), cx);
                    }
                    if let Err(err) = res {
                        app.show_toast(format!("{title}: {err}"), cx);
                    } else if notifs.is_empty() {
                        app.show_toast(title, cx);
                    }
                    cx.notify();
                });
            })
            .detach();
        }
    }
}
