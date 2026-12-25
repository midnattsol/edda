//! Start a managed PTY in the persistent daemon.
use super::*;

impl PtySession {
    /// Spawns a new sandbox-governed PTY hosted on `edda daemon` (or falls back cleanly to
    /// `spawn_with_sandbox` when the daemon is unavailable). Fails closed before spawn when
    /// `launch_plan.policy.level == SandboxLevel::Strict` and prerequisites are missing.
    pub fn spawn_persistent_with_sandbox(
        cwd: &Path,
        crate::pty::TerminalSize {
            cols,
            rows,
            cell_w,
            cell_h,
        }: crate::pty::TerminalSize,
        scrollback_lines: usize,
        crate::pty::ShellOptions {
            shell_override,
            command,
            extra_env,
            shell_integration,
            wsl_cwd,
        }: crate::pty::ShellOptions<'_>,
        launch_plan: &edda_exec_runtime::sandbox::SandboxLaunchPlan,
        events: impl Into<crate::pty::PtyEvents>,
        detached_ttl_days: u64,
    ) -> Result<Self, String> {
        if launch_plan.policy.level == edda_exec_runtime::sandbox::SandboxLevel::Strict
            && !launch_plan.can_launch()
        {
            let reasons = if launch_plan.plan.missing_requirements.is_empty() {
                "strict requirements unavailable".to_owned()
            } else {
                launch_plan.plan.missing_requirements.join(", ")
            };
            return Err(format!(
                "strict sandbox launch refused for {:?}: {reasons}",
                launch_plan.target
            ));
        }

        let Some(stream) = connect_for_spawn(detached_ttl_days) else {
            return Self::spawn_with_sandbox(
                cwd,
                crate::pty::TerminalSize {
                    cols,
                    rows,
                    cell_w,
                    cell_h,
                },
                scrollback_lines,
                crate::pty::ShellOptions {
                    shell_override,
                    command,
                    extra_env,
                    shell_integration,
                    wsl_cwd,
                },
                launch_plan,
                events,
            );
        };
        let (cols, rows, cell_w, cell_h, width_px, height_px) =
            normalize_size(cols, rows, cell_w, cell_h);

        let (program, cmd_args, si_env) = if let Some((prog, args)) = command {
            (prog.to_owned(), args.to_vec(), Vec::new())
        } else {
            let shell = shell_override
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(edda_platform::default_shell);
            let (shell_prog, shell_args) = edda_platform::wsl::parse_shell_spec(&shell);
            if shell_args.is_empty() {
                let plan = prepare_shell_launch(
                    &shell_prog,
                    shell_integration,
                    edda_platform::cache_dir().as_deref(),
                );
                (plan.program, plan.args, plan.extra_env)
            } else {
                (shell_prog, shell_args, Vec::new())
            }
        };

        let title = Path::new(&program)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("shell")
            .to_owned();

        let mut env: Vec<(String, String)> = vec![
            ("TERM".to_owned(), "xterm-256color".to_owned()),
            ("COLORTERM".to_owned(), "truecolor".to_owned()),
            ("TERM_PROGRAM".to_owned(), "edda".to_owned()),
        ];
        env.extend(si_env.iter().cloned());
        for &(k, v) in extra_env {
            env.push((k.to_owned(), v.to_owned()));
        }

        let mut effective_policy = launch_plan.policy.clone();
        if edda_platform::wsl::is_wsl_executable(&program) && !effective_policy.target_is_wsl_guest
        {
            effective_policy.target_is_wsl_guest = true;
            let re_eval = edda_exec_runtime::sandbox::ExecutionSandbox::new("edda")
                .evaluate_policy(&effective_policy);
            if effective_policy.level == edda_exec_runtime::sandbox::SandboxLevel::Strict
                && !re_eval.can_launch
            {
                let reasons = if re_eval.missing_requirements.is_empty() {
                    "wsl_guest_isolation_unsupported".to_owned()
                } else {
                    re_eval.missing_requirements.join(", ")
                };
                return Err(format!(
                    "strict sandbox launch refused for WSL guest {:?}: {reasons}",
                    launch_plan.target
                ));
            }
        }
        if !si_env.is_empty()
            && effective_policy.include_system_read_paths
            && effective_policy.level >= edda_exec_runtime::sandbox::SandboxLevel::Restricted
            && let Some(cache_dir) = edda_platform::cache_dir()
        {
            let si_dir = cache_dir.join("edda").join("shell-integration");
            if si_dir.exists() && !effective_policy.readable_paths.contains(&si_dir) {
                effective_policy.readable_paths.push(si_dir);
            }
        }

        let is_ssh_cmd = Path::new(&program)
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("ssh") || n.eq_ignore_ascii_case("ssh.exe"));
        let shell_capability = shell_capability_matrix_for_program(
            &program,
            shell_integration,
            is_ssh_cmd,
            false,
            wsl_cwd,
        );
        let direct_command =
            command.is_some() && !extra_env.iter().any(|(k, _)| *k == "EDDA_PROFILE_INIT");
        let spawn_coverage = shell_capability.execution_coverage_snapshot(true);
        let mut attachment = submit_spawn(
            stream,
            &ClientReq::Spawn {
                cwd: cwd.to_owned(),
                cols,
                rows,
                width_px,
                height_px,
                direct_command,
                program,
                args: cmd_args,
                env,
                protection_override: Default::default(),
                protection_origin: Default::default(),
                effective_protected: false,
                coverage: Some(spawn_coverage),
                session_id: Some(launch_plan.session_id.clone()),
                sandbox_policy: Some(Box::new(effective_policy)),
                launch_target: Some(launch_plan.target.clone()),
            },
        )?;
        // A running daemon from an older release may omit the new flag.
        attachment.direct_command = direct_command;
        let session = Self::from_daemon_attachment(
            title,
            attachment,
            AttachmentSize {
                cols,
                rows,
                cell_w,
                cell_h,
                width_px,
                height_px,
            },
            scrollback_lines,
            events,
        )?;
        session.set_shell_capability_matrix(shell_capability);
        Ok(session)
    }
}
