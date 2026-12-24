use super::*;

pub(in crate::sandbox::windows) fn spawn_command_native(
    policy: &SandboxPolicy,
    plan: &SandboxPlan,
    command: &SandboxCommand<'_>,
) -> Result<SandboxedSpawn, SandboxError> {
    if matches!(policy.level, SandboxLevel::Off | SandboxLevel::Observe) {
        let mut cmd = Command::new(command.program);
        cmd.args(command.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(dir) = command.cwd {
            cmd.current_dir(dir);
        }
        if command.env_clear {
            cmd.env_clear();
        }
        for (k, v) in command.envs {
            cmd.env(k, v);
        }
        let child = cmd
            .spawn()
            .map_err(|e| SandboxError::SpawnFailed(format!("Windows spawn failed: {e}")))?;
        return Ok(SandboxedSpawn {
            child: SandboxedChild::Std(child),
            applied_level: policy.level,
            applied_primitives: Vec::new(),
            degraded_reasons: plan.missing_requirements.clone(),
            coverage: plan.projected_coverage.clone(),
            capabilities: plan.capabilities.clone(),
            _backend_guard: None,
        });
    }

    let job = create_job_object(policy)?;
    let restricted_tok = create_restricted_process_token()?;
    let mut actual_coverage = plan.projected_coverage.clone();
    let mut degraded_reasons = plan.missing_requirements.clone();
    let app_container_required = policy.level == SandboxLevel::Strict
        || policy.require_fs_enforcement
        || matches!(policy.network_mode, NetworkMode::Disabled);
    let app_container = match create_app_container_profile() {
        Ok(ac) => Some(ac),
        Err(err) => {
            if app_container_required {
                return Err(err);
            }
            degraded_reasons.push(format!("app_container_unavailable: {err}"));
            let _ = actual_coverage.update(
                CoverageDomain::FileSystem,
                ExecutionCoverage::Degraded,
                "AppContainer creation failed; restricted token only",
            );
            let _ = actual_coverage.update(
                CoverageDomain::Network,
                ExecutionCoverage::Unavailable,
                "AppContainer creation failed",
            );
            let _ = actual_coverage.update(
                CoverageDomain::CommandExec,
                ExecutionCoverage::Observed,
                "AppContainer unavailable",
            );
            None
        }
    };

    let (stdout_reader, stdout_writer) = create_inheritable_pipe()?;
    let (stderr_reader, stderr_writer) = create_inheritable_pipe()?;

    let mut applied_primitives = vec![
        "win32_job_object".to_owned(),
        "win32_restricted_token".to_owned(),
    ];

    if let Some(ref ac) = app_container {
        applied_primitives.push("win32_app_container".to_owned());
        for p in &policy.readable_paths {
            grant_appcontainer_path_acl(p, ac.sid, false);
        }
        for p in &policy.writable_paths {
            grant_appcontainer_path_acl(p, ac.sid, true);
        }
        // Grant AppContainer SID access to inherited stdout/stderr pipes (ConPTY-compatible).
        grant_conpty_handle_acl(stdout_writer.0, ac.sid);
        grant_conpty_handle_acl(stderr_writer.0, ac.sid);
    }

    let mut cmdline = format!("\"{}\"", command.program.to_string_lossy());
    for arg in command.args {
        cmdline.push(' ');
        let s = arg.to_string_lossy();
        if s.contains(' ') || s.contains('\t') || s.is_empty() {
            cmdline.push('"');
            cmdline.push_str(&s.replace('"', "\\\""));
            cmdline.push('"');
        } else {
            cmdline.push_str(&s);
        }
    }
    let mut cmdline_w = str_to_wide_null(&cmdline);
    let cwd_w = command.cwd.map(|p| to_wide_null(p.as_os_str()));

    let env_block: Option<Vec<u16>> = if command.env_clear || !command.envs.is_empty() {
        let mut block = Vec::new();
        for (k, v) in command.envs {
            block.extend(k.encode_wide());
            block.push(b'=' as u16);
            block.extend(v.encode_wide());
            block.push(0);
        }
        block.push(0);
        Some(block)
    } else {
        None
    };

    // SAFETY: Zero-initialized `STARTUPINFOEXW` and `PROCESS_INFORMATION`.
    let mut si_ex: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si_ex.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si_ex.StartupInfo.hStdOutput = stdout_writer.0;
    si_ex.StartupInfo.hStdError = stderr_writer.0;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let mut attr_buf: Vec<u8> = Vec::new();
    let mut sec_caps = SECURITY_CAPABILITIES::default();
    let mut has_attr_list = false;

    if let Some(ref ac) = app_container {
        sec_caps.AppContainerSid = ac.sid;
        let mut attr_size: usize = 0;
        // SAFETY: Query attribute list size for 1 attribute.
        unsafe {
            InitializeProcThreadAttributeList(core::ptr::null_mut(), 1, 0, &raw mut attr_size);
        }
        if attr_size == 0 {
            return Err(SandboxError::BackendError(
                "InitializeProcThreadAttributeList size query returned 0".to_owned(),
            ));
        }
        attr_buf.resize(attr_size, 0);
        let attr_ptr: LPPROC_THREAD_ATTRIBUTE_LIST = attr_buf.as_mut_ptr().cast();
        // SAFETY: `attr_ptr` points to `attr_size` bytes.
        if unsafe { InitializeProcThreadAttributeList(attr_ptr, 1, 0, &raw mut attr_size) } == 0 {
            return Err(SandboxError::BackendError(format!(
                "InitializeProcThreadAttributeList failed: {}",
                io::Error::last_os_error()
            )));
        }
        has_attr_list = true;
        // SAFETY: `sec_caps` remains valid for the duration of `CreateProcessAsUserW`.
        if unsafe {
            UpdateProcThreadAttribute(
                attr_ptr,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                (&raw const sec_caps).cast(),
                std::mem::size_of::<SECURITY_CAPABILITIES>(),
                core::ptr::null_mut(),
                core::ptr::null(),
            )
        } == 0
        {
            // SAFETY: `attr_ptr` was initialized above.
            unsafe {
                DeleteProcThreadAttributeList(attr_ptr);
            }
            return Err(SandboxError::BackendError(format!(
                "UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed: {}",
                io::Error::last_os_error()
            )));
        }
        si_ex.lpAttributeList = attr_ptr;
    }

    let mut flags = CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT;
    if env_block.is_some() {
        flags |= CREATE_UNICODE_ENVIRONMENT;
    }

    // SAFETY: Valid token, UTF-16 command line, optional environment/cwd, and `STARTUPINFOEXW`.
    let created = unsafe {
        CreateProcessAsUserW(
            restricted_tok.0,
            core::ptr::null(),
            cmdline_w.as_mut_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            TRUE,
            flags,
            env_block
                .as_ref()
                .map_or(core::ptr::null(), |b| b.as_ptr().cast()),
            cwd_w.as_ref().map_or(core::ptr::null(), |w| w.as_ptr()),
            (&raw const si_ex).cast(),
            &raw mut pi,
        )
    };
    drop(stdout_writer);
    drop(stderr_writer);

    if has_attr_list && !si_ex.lpAttributeList.is_null() {
        // SAFETY: `si_ex.lpAttributeList` was initialized by `InitializeProcThreadAttributeList`.
        unsafe {
            DeleteProcThreadAttributeList(si_ex.lpAttributeList);
        }
    }

    if created == 0 {
        return Err(SandboxError::SpawnFailed(format!(
            "CreateProcessAsUserW failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let thread_owned = OwnedHandle(pi.hThread);
    // SAFETY: Assign suspended child process to Job Object before resuming execution.
    if unsafe { AssignProcessToJobObject(job.0, pi.hProcess) } == 0 {
        // SAFETY: Terminate and close failed child process handle cleanly.
        unsafe {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hProcess);
        }
        return Err(SandboxError::BackendError(format!(
            "AssignProcessToJobObject failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    // SAFETY: `thread_owned.0` is the primary thread of the newly created suspended process.
    unsafe {
        ResumeThread(thread_owned.0);
    }
    drop(thread_owned);

    let win_child = Win32SandboxedChild {
        pid: pi.dwProcessId,
        process: OwnedHandle(pi.hProcess),
        stdout: Some(stdout_reader),
        stderr: Some(stderr_reader),
        cached_status: None,
    };

    Ok(SandboxedSpawn {
        child: SandboxedChild::Win32(win_child),
        applied_level: policy.level,
        applied_primitives,
        degraded_reasons,
        coverage: actual_coverage,
        capabilities: plan.capabilities.clone(),
        _backend_guard: Some(Box::new(WindowsSandboxGuard {
            _job: job,
            _app_container: app_container,
        })),
    })
}
