use super::*;

// A startup script must never inherit an adapter token. Only promote a literal
// invocation to a direct PTY command. Shell expressions stay in the shell.
fn agent_command(code: &str) -> Option<(&str, Vec<String>)> {
    if !code
        .chars()
        .all(|c| c.is_alphanumeric() || " ./_:-=+@~".contains(c))
    {
        return None;
    }
    let mut words = code.split_ascii_whitespace();
    let program = words.next()?;
    let program = if program == "exec" {
        words.next()?
    } else {
        program
    };
    let path = Path::new(program);
    let name = path.file_name()?.to_str()?;
    if !(program == name || path.is_absolute() || program.starts_with("~/"))
        || !matches!(
            name.strip_suffix(".exe").unwrap_or(name),
            "claude" | "codex" | "gemini" | "agy"
        )
    {
        return None;
    }
    let args = words.map(str::to_owned).collect::<Vec<_>>();
    if args.iter().any(|arg| arg.starts_with('~')) {
        return None;
    }
    Some((program, args))
}

fn resolve_agent(program: &str) -> Result<String, LaunchPtyError> {
    let path = if let Some(rel) = program.strip_prefix("~/") {
        crate::platform::home_dir().map(|dir| dir.join(rel))
    } else if Path::new(program).is_absolute() {
        Some(PathBuf::from(program))
    } else {
        let executable = format!(
            "{}{}",
            program.strip_suffix(".exe").unwrap_or(program),
            std::env::consts::EXE_SUFFIX
        );
        let bin = executable.as_str();
        crate::adapter_config::find_executable(bin, std::iter::empty()).or_else(|| {
            let home = crate::platform::home_dir()?;
            [
                home.join(".local/bin"),
                PathBuf::from("/opt/homebrew/bin"),
                PathBuf::from("/usr/local/bin"),
            ]
            .into_iter()
            .map(|dir| dir.join(bin))
            .find(|path| path.is_file())
        })
    };
    path.and_then(|p| p.into_os_string().into_string().ok())
        .ok_or_else(|| {
            LaunchPtyError::Failed(format!(
                "{program} not found. Use its absolute path in the profile."
            ))
        })
}

impl EddaApp {
    pub(super) fn place_confirmed_pane(
        &mut self,
        pane_id: PaneId,
        spawn: edda::security_runtime::PendingSpawnRequest,
        placement: SpawnPlacement,
        cx: &mut Context<Self>,
    ) {
        match placement {
            SpawnPlacement::NewTab => {
                let profile_id = spawn.profile.clone();
                let migrated_protected = profile_id
                    .as_deref()
                    .is_some_and(|id| self.is_migrated_protected_profile(id));
                let dest_group = spawn
                    .group_id
                    .filter(|id| self.tab_group(*id).is_some())
                    .or_else(|| profile_id.as_deref().and_then(|id| self.profile_group(id)));
                self.push_pane_tab(pane_id);
                let tab_idx = self.active_tab;
                if let Some(title) = spawn.title
                    && let Some(tab) = self.tabs.get_mut(tab_idx)
                {
                    tab.custom_title = Some(title);
                }
                if migrated_protected {
                    self.set_tab_protection_override(
                        tab_idx,
                        edda::protection::ProtectionOverride::Protected,
                        edda::protection::ProtectionOrigin::MigratedProfile,
                        cx,
                    );
                }
                if let Some(gid) = dest_group {
                    self.assign_tab_to_group(tab_idx, Some(gid), cx);
                }
            }
            SpawnPlacement::Split { target_pane, axis } => {
                let split_id = SplitId(self.alloc_id());
                let Some(index) = self
                    .tabs
                    .iter()
                    .position(|tab| tab.root.contains(target_pane))
                else {
                    self.cleanup_pane(pane_id);
                    return;
                };
                let tab = &mut self.tabs[index];
                if tab.root.split(target_pane, axis, split_id, pane_id) {
                    tab.focused_pane = pane_id;
                    tab.zoomed = false;
                }
                self.sync_tab_panes_daemon_protection(index);
                self.bump_protection_epoch();
            }
            SpawnPlacement::TabInGroup(group_id) => {
                if let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == group_id) {
                    g.collapsed = false;
                }
                let migrated_protected = spawn
                    .profile
                    .as_deref()
                    .is_some_and(|id| self.is_migrated_protected_profile(id));
                let tab_id = self.alloc_id();
                let insert_at = self
                    .tabs
                    .iter()
                    .rposition(|t| t.group_id == Some(group_id))
                    .map_or(self.tabs.len(), |last| last + 1);
                self.tabs.insert(
                    insert_at,
                    Tab {
                        keep_alive: false,
                        id: tab_id,
                        root: PaneNode::Leaf(pane_id),
                        focused_pane: pane_id,
                        zoomed: false,
                        is_working: false,
                        title_activity: Default::default(),
                        needs_attention: false,
                        progress: None,
                        custom_title: spawn.title,
                        active_process: None,
                        group_id: Some(group_id),
                        protection_override: if migrated_protected {
                            edda::protection::ProtectionOverride::Protected
                        } else {
                            edda::protection::ProtectionOverride::Inherit
                        },
                        protection_origin_hint: if migrated_protected {
                            edda::protection::ProtectionOrigin::MigratedProfile
                        } else {
                            edda::protection::ProtectionOrigin::None
                        },
                    },
                );
                self.active_tab = insert_at;
                self.sync_tab_panes_daemon_protection(insert_at);
                self.bump_protection_epoch();
            }
            SpawnPlacement::Plugin { .. } => {
                self.push_pane_tab(pane_id);
                if let Some(title) = spawn.title
                    && let Some(tab) = self.tabs.last_mut()
                {
                    tab.custom_title = Some(title);
                }
            }
            SpawnPlacement::SshReconnect { .. } => {
                self.teardown_tmux_gateway(pane_id, None, cx);
            }
        }
        self.sync_titlebar(cx);
        cx.notify();
    }

    pub(in crate::app) fn build_configured_launch_request(
        &self,
        cwd: &Path,
        mut wsl_cwd: Option<String>,
        command: Option<(&str, &[String])>,
        profile: Option<(&str, &crate::app::profiles::Prepared)>,
        use_profile_dir: bool,
    ) -> Result<LaunchPtyRequest, LaunchPtyError> {
        let cell_w = self.cell_width_px().round() as u16;
        let cell_h = self.line_height_px().round() as u16;
        let mut shell = self.config.terminal.shell.clone();
        let mut dir = cwd.to_owned();
        let mut env = std::collections::BTreeMap::new();
        let mut startup = None;
        let profile = if let Some((id, prepared)) = profile {
            let p = self
                .config
                .profiles
                .get(id)
                .ok_or_else(|| LaunchPtyError::Failed(format!("Unknown profile: {id}")))?;
            let default = shell.clone().unwrap_or_else(crate::platform::default_shell);
            let resolved = if p.secrets.is_empty() {
                p.launch(id, &default).map_err(LaunchPtyError::Failed)?
            } else {
                prepared
                    .get(id)
                    .ok_or_else(|| {
                        LaunchPtyError::Failed(format!("Profile {id} was not prepared"))
                    })?
                    .clone()
                    .map_err(LaunchPtyError::Failed)?
            };
            shell = resolved.shell;
            env = resolved.env;
            let (program, mut args) =
                crate::wsl::parse_shell_spec(shell.as_deref().unwrap_or(&default));
            let wsl = crate::wsl::is_wsl_executable(&program);
            let hook = resolved
                .startup
                .filter(|v| !v.trim().is_empty() && command.is_none());
            if let Some(code) = &hook {
                env.insert("EDDA_PROFILE_INIT".into(), code.clone());
            }
            if wsl {
                let mut keys = env.keys().cloned().collect::<Vec<_>>();
                if let Ok(inherited) = std::env::var("WSLENV") {
                    keys.push(inherited)
                }
                env.insert("WSLENV".into(), keys.join(":"));
                configure_wsl_profile_args(
                    &program,
                    &mut args,
                    resolved.cwd.as_deref(),
                    &dir,
                    wsl_cwd.as_deref(),
                    use_profile_dir,
                    hook.is_some(),
                );
                startup = Some((program, args));
            } else {
                if use_profile_dir && let Some(path) = resolved.cwd {
                    dir = crate::workspaces::expand_workspace_path(&path, cwd);
                    if !dir.is_dir() {
                        return Err(LaunchPtyError::Failed(format!(
                            "Invalid profile directory: {}",
                            dir.display()
                        )));
                    }
                }
                if args.is_empty()
                    && let Some((exe, argv)) = hook.as_deref().and_then(agent_command)
                    && matches!(
                        self.resolve_launch_target_for(Some(id), Some(exe)),
                        edda::sandbox::LaunchTarget::AgentAdapter { .. }
                    )
                {
                    env.remove("EDDA_PROFILE_INIT");
                    startup = Some((resolve_agent(exe)?, argv));
                } else if let Some(hook_code) = hook.as_deref() {
                    if !args.is_empty() {
                        return Err(LaunchPtyError::Failed(
                            "Use a shell without arguments for startup hooks".into(),
                        ));
                    }
                    let orig_zdotdir = env.get("ZDOTDIR").map(String::as_str);
                    let plan = crate::pty::profile_shell_with(
                        &program,
                        self.config.terminal.shell_integration,
                        orig_zdotdir,
                        Some(hook_code),
                    )
                    .map_err(LaunchPtyError::Failed)?;
                    env.extend(plan.extra_env);
                    startup = Some((plan.program, plan.args));
                }
            }
            wsl_cwd = None;
            Some(id)
        } else {
            None
        };
        let command_owned = command
            .map(|(prog, args)| (prog.to_owned(), args.to_vec()))
            .or(startup);
        let target = self
            .resolve_launch_target_for(profile, command_owned.as_ref().map(|(p, _)| p.as_str()));
        let extra_env: Vec<(String, String)> = env.into_iter().collect();
        Ok(LaunchPtyRequest {
            pane_id: None,
            cwd: dir,
            wsl_cwd,
            shell_override: shell,
            command: command_owned,
            extra_env,
            size: crate::pty::TerminalSize {
                cols: 100,
                rows: 30,
                cell_w,
                cell_h,
            },
            shell_integration: self.config.terminal.shell_integration,
            allow_daemon: true,
            profile: profile.map(str::to_owned),
            group_name: None,
            target,
            skip_process_spawn_hook: false,
            actor_identity: edda::identity::ExecutionIdentity::human_user(),
            origin: edda::execution::ExecutionOrigin::InteractiveUi,
        })
    }

    pub(super) fn launch_evaluation(
        &self,
        req: &LaunchPtyRequest,
        pane_id: PaneId,
        preview: &str,
        adapter: Option<&str>,
    ) -> (
        edda::execution::ExecutionRequest,
        Vec<edda::execution::ExecutionPolicy>,
        Vec<edda::policy::ScopedPolicyRule>,
    ) {
        use edda::execution::{ExecutionAction, ExecutionHookKind, ExecutionOrigin};
        let (hook, action, actor) = match adapter {
            Some(id) => (
                ExecutionHookKind::BeforeAdapterActivation,
                ExecutionAction::AdapterActivation,
                (
                    edda::identity::ExecutionIdentity::declared(
                        format!("adapter:{id}"),
                        edda::identity::ExecutionActorKind::AgentAdapter,
                    ),
                    ExecutionOrigin::AgentHook,
                ),
            ),
            None => (
                ExecutionHookKind::BeforeProcessSpawn,
                ExecutionAction::ProcessSpawn,
                (req.actor_identity.clone(), req.origin),
            ),
        };
        let request = self.build_execution_request_for_panes(
            hook,
            action,
            &[pane_id],
            actor,
            preview.as_bytes(),
            Some(preview),
        );
        let scope = crate::app::PanePolicyScope {
            profile: req.profile.clone(),
            group: req.group_name.clone(),
        };
        let policies = Self::coverage_for_scope(
            &self.config,
            scope.profile.as_deref(),
            scope.group.as_deref(),
        );
        let rules = Self::rules_for_scopes(&self.config, hook, [scope]);
        (request, policies, rules)
    }

    /// Keep planned splits out of the visible layout until every asynchronous
    /// decision has returned. Denied leaves collapse just like failed PTYs.
    pub(in crate::app) fn launch_planned_tabs(
        &mut self,
        tabs: Vec<Tab>,
        launches: Vec<PlannedLaunch>,
        cx: &mut Context<Self>,
        done: impl FnOnce(&mut Self, &mut Context<Self>) + 'static,
    ) -> bool {
        let finish = move |app: &mut Self, cx: &mut Context<Self>| {
            for mut tab in tabs {
                let mut missing = Vec::new();
                tab.root.for_each_leaf(&mut |id| {
                    if !app.panes.contains_key(&id) {
                        missing.push(id)
                    }
                });
                let Some(root) = missing.into_iter().try_fold(tab.root, PaneNode::remove) else {
                    continue;
                };
                tab.root = root;
                if !tab.root.contains(tab.focused_pane) {
                    tab.focused_pane = tab.root.first_leaf();
                }
                if tab.protection_override == edda::protection::ProtectionOverride::Inherit
                    && tab.protection_origin_hint == edda::protection::ProtectionOrigin::None
                    && crate::app::session_io::root_has_migrated_profile(
                        &tab.root,
                        &app.panes,
                        &app.config.security,
                    )
                {
                    tab.protection_override = edda::protection::ProtectionOverride::Protected;
                    tab.protection_origin_hint =
                        edda::protection::ProtectionOrigin::MigratedProfile;
                }
                app.tabs.push(tab);
            }
            if !app.tabs.is_empty() {
                app.prune_empty_tab_groups();
                for idx in 0..app.tabs.len() {
                    app.sync_tab_panes_daemon_protection(idx);
                }
                done(app, cx);
                app.bump_protection_epoch();
                app.bump_layout_version();
                app.sync_bridge_snapshot();
                app.ensure_cursor_blink_task(cx);
                app.sync_titlebar(cx);
            }
            cx.notify();
        };
        if launches.is_empty() {
            finish(self, cx);
            return !self.tabs.is_empty() || self.pending_protection_confirm.is_some();
        }
        let pending = std::rc::Rc::new(std::cell::RefCell::new((launches.len(), Some(finish))));
        for PlannedLaunch { req, spawn } in launches {
            let pending = pending.clone();
            self.launch_supervised_pty_interactive(req, cx, move |app, result, cx| {
                match result {
                    Ok(_) => {}
                    Err(LaunchPtyError::NeedsConfirmation {
                        request,
                        verdict,
                        program,
                    }) => {
                        let placement = spawn
                            .group_id
                            .map_or(SpawnPlacement::NewTab, SpawnPlacement::TabInGroup);
                        app.enqueue_spawn_confirmation(
                            *request, *verdict, program, spawn, placement, cx,
                        );
                    }
                    Err(LaunchPtyError::Failed(reason)) => {
                        eprintln!("edda: {reason}");
                        app.show_toast(reason, cx);
                    }
                }
                let mut state = pending.borrow_mut();
                state.0 -= 1;
                if state.0 == 0
                    && let Some(finish) = state.1.take()
                {
                    finish(app, cx);
                }
            });
        }
        true
    }

    pub(in crate::app) fn plan_launch(
        &mut self,
        launches: &mut Vec<PlannedLaunch>,
        mut req: LaunchPtyRequest,
        spawn: edda::security_runtime::PendingSpawnRequest,
    ) -> PaneId {
        let id = PaneId(self.alloc_id());
        req.pane_id = Some(id);
        req.group_name = spawn
            .group_id
            .and_then(|gid| self.tab_group(gid))
            .map(|g| g.name.clone());
        launches.push(PlannedLaunch { req, spawn });
        id
    }
}

#[test]
fn only_literal_agent_startup_is_promoted() {
    assert_eq!(
        agent_command("exec ~/.local/bin/claude --resume"),
        Some(("~/.local/bin/claude", vec!["--resume".into()]))
    );
    assert_eq!(agent_command("claude"), Some(("claude", vec![])));
    for program in ["agy", "gemini", "codex"] {
        assert_eq!(agent_command(program), Some((program, vec![])));
    }
    assert_eq!(
        agent_command("exec ~/.local/bin/agy --no-server"),
        Some(("~/.local/bin/agy", vec!["--no-server".into()]))
    );
    for code in [
        "agy; env",
        "./agy",
        "cd repo && gemini",
        "echo codex",
        "bash -c claude",
        "echo claude",
        "claude; env",
        "claude && zsh",
        "claude $(env)",
        "claude\nenv",
        "claude | cat",
        "./claude",
        "claude --dir ~/dir",
    ] {
        assert!(agent_command(code).is_none(), "{code}");
    }
}
