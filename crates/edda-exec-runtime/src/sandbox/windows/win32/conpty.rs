use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtyInitialSize {
    pub cols: u16,
    pub rows: u16,
    pub pixel_width: u16,
    pub pixel_height: u16,
}

struct OwnedPseudoConsole(HANDLE);

// SAFETY: Win32 HPCON handles are thread-safe to transfer and close via `ClosePseudoConsole`.
unsafe impl Send for OwnedPseudoConsole {}
// SAFETY: `ResizePseudoConsole` and `ClosePseudoConsole` synchronize inside ConPTY.
unsafe impl Sync for OwnedPseudoConsole {}

impl Drop for OwnedPseudoConsole {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is an owned ConPTY HPCON handle.
            unsafe {
                ClosePseudoConsole(self.0);
            }
        }
    }
}

pub struct Win32ConPtyMaster {
    hpcon: OwnedPseudoConsole,
    reader: File,
    writer: Mutex<Option<File>>,
    size: Mutex<PtyInitialSize>,
}

impl Win32ConPtyMaster {
    pub fn resize(&self, size: PtyInitialSize) -> io::Result<()> {
        let coord = Coord {
            x: i16::try_from(size.cols).unwrap_or(i16::MAX),
            y: i16::try_from(size.rows).unwrap_or(i16::MAX),
        };
        // SAFETY: `self.hpcon.0` is a valid HPCON opened by `CreatePseudoConsole`.
        let hr = unsafe { ResizePseudoConsole(self.hpcon.0, coord) };
        if hr != S_OK_HRESULT {
            return Err(io::Error::other(format!(
                "ResizePseudoConsole failed: HRESULT 0x{hr:08x}"
            )));
        }
        if let Ok(mut guard) = self.size.lock() {
            *guard = size;
        }
        Ok(())
    }

    pub fn get_size(&self) -> PtyInitialSize {
        self.size.lock().map(|g| *g).unwrap_or(PtyInitialSize {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        })
    }

    pub fn try_clone_reader(&self) -> io::Result<File> {
        self.reader.try_clone()
    }

    pub fn take_writer(&self) -> io::Result<File> {
        self.writer
            .lock()
            .map_err(|_| io::Error::other("ConPTY writer mutex poisoned"))?
            .take()
            .ok_or_else(|| io::Error::other("ConPTY writer already taken"))
    }
}

pub struct SandboxedPtySpawn {
    pub master: Win32ConPtyMaster,
    pub child: Win32SandboxedChild,
    pub applied_level: SandboxLevel,
    pub applied_primitives: Vec<String>,
    pub degraded_reasons: Vec<String>,
    pub coverage: SessionCoverageSnapshot,
    pub capabilities: SandboxCapabilities,
    pub broker_proxy: Option<LocalBrokerProxy>,
    pub broker_addr: Option<SocketAddr>,
    pub _backend_guard: Option<Box<dyn std::any::Any + Send + Sync>>,
}

fn create_private_pipe() -> Result<(OwnedHandle, OwnedHandle), SandboxError> {
    let mut read_h: HANDLE = core::ptr::null_mut();
    let mut write_h: HANDLE = core::ptr::null_mut();
    // SAFETY: Valid out-pointers for non-inheritable anonymous pipe.
    if unsafe { CreatePipe(&raw mut read_h, &raw mut write_h, core::ptr::null(), 0) } == 0 {
        return Err(SandboxError::SpawnFailed(format!(
            "CreatePipe failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok((OwnedHandle(read_h), OwnedHandle(write_h)))
}

fn build_windows_env_block(
    command: &SandboxCommand<'_>,
    scrub_env_keys: &[String],
    broker_addr: Option<SocketAddr>,
) -> Vec<u16> {
    let mut merged: Vec<(OsString, OsString)> = if command.env_clear {
        Vec::new()
    } else {
        std::env::vars_os().collect()
    };

    let mut has_broker = false;
    for (k, v) in command.envs {
        if scrub_env_keys
            .iter()
            .any(|scrub| k.eq_ignore_ascii_case(scrub))
        {
            continue;
        }
        if k.eq_ignore_ascii_case(EDDA_NET_BROKER_ENV) {
            has_broker = true;
        }
        if let Some(existing) = merged.iter_mut().find(|(ek, _)| ek.eq_ignore_ascii_case(k)) {
            existing.1 = v.clone();
        } else {
            merged.push((k.clone(), v.clone()));
        }
    }
    merged.retain(|(k, _)| {
        !scrub_env_keys
            .iter()
            .any(|scrub| k.eq_ignore_ascii_case(scrub))
    });
    if !has_broker && let Some(addr) = broker_addr {
        merged.push((
            OsString::from(EDDA_NET_BROKER_ENV),
            OsString::from(format!("tcp://{addr}")),
        ));
    }

    let mut block = Vec::new();
    for (k, v) in merged {
        block.extend(k.encode_wide());
        block.push(b'=' as u16);
        block.extend(v.encode_wide());
        block.push(0);
    }
    block.push(0);
    block
}

/// Spawns a ConPTY-backed child process applying Windows sandbox primitives cleanly:
/// - `CreatePseudoConsole` + `InitializeProcThreadAttributeList` with
///   `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` and `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`
/// - `CreateProcessAsUserW(..., CREATE_SUSPENDED, ...)` + `AssignProcessToJobObject` + `ResumeThread`
/// - Distinguishes Job Object lifecycle/resource limits from Restricted Token / AppContainer security isolation
/// - Handles WSL guest targets without claiming host AppContainer VM-boundary isolation.
pub fn spawn_pty_command(
    policy: &SandboxPolicy,
    plan: &SandboxPlan,
    command: &SandboxCommand<'_>,
    size: PtyInitialSize,
    scrub_env_keys: &[String],
    existing_broker: Option<&LocalBrokerProxyEndpoint>,
) -> Result<SandboxedPtySpawn, SandboxError> {
    if policy.level == SandboxLevel::Strict && !plan.can_launch {
        return Err(SandboxError::StrictRequirementsUnavailable {
            missing: plan.missing_requirements.clone(),
            capabilities: Box::new(plan.capabilities.clone()),
        });
    }

    let apply_confinement = matches!(
        policy.level,
        SandboxLevel::Restricted | SandboxLevel::Strict
    ) && !policy.target_is_wsl_guest;

    let (broker_proxy, broker_addr) = if let Some(ep) = existing_broker {
        (None, Some(ep.addr))
    } else if matches!(
        policy.level,
        SandboxLevel::Restricted | SandboxLevel::Strict
    ) && matches!(policy.network_mode, NetworkMode::BrokeredEndpoints { .. })
    {
        let proxy = LocalBrokerProxy::start(NetMediator::new(policy.network_mode.clone()))
            .map_err(|e| SandboxError::BackendError(format!("start LocalBrokerProxy: {e}")))?;
        let addr = proxy.addr();
        (Some(proxy), Some(addr))
    } else {
        (None, None)
    };

    let (con_in_read, con_in_write) = create_private_pipe()?;
    let (con_out_read, con_out_write) = create_private_pipe()?;

    let mut actual_coverage = plan.projected_coverage.clone();
    let mut degraded_reasons = plan.missing_requirements.clone();
    let mut applied_primitives = vec!["win32_conpty".to_owned()];
    if broker_proxy.is_some() {
        applied_primitives.push("local_broker_proxy".to_owned());
    }

    let (job, restricted_tok, app_container) = if apply_confinement {
        let job = create_job_object(policy)?;
        let restricted_tok = create_restricted_process_token()?;
        applied_primitives.push("win32_job_object".to_owned());
        applied_primitives.push("win32_restricted_token".to_owned());

        let app_container_required = policy.level == SandboxLevel::Strict
            || policy.require_fs_enforcement
            || matches!(policy.network_mode, NetworkMode::Disabled);
        let ac = match create_app_container_profile() {
            Ok(ac) => {
                applied_primitives.push("win32_app_container".to_owned());
                for p in &policy.readable_paths {
                    grant_appcontainer_path_acl(p, ac.sid, false);
                }
                for p in &policy.writable_paths {
                    grant_appcontainer_path_acl(p, ac.sid, true);
                }
                grant_conpty_handle_acl(con_in_read.0, ac.sid);
                grant_conpty_handle_acl(con_out_write.0, ac.sid);
                Some(ac)
            }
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
        (Some(job), Some(restricted_tok), ac)
    } else if policy.target_is_wsl_guest
        && matches!(
            policy.level,
            SandboxLevel::Restricted | SandboxLevel::Strict
        )
    {
        // WSL2 guest internals cross a VM boundary; attach Job Object for outer `wsl.exe`
        // lifecycle containment only without applying AppContainer to LxssManager COM.
        let job = create_job_object(policy)?;
        applied_primitives.push("win32_job_object_lifecycle".to_owned());
        (Some(job), None, None)
    } else {
        (None, None, None)
    };

    let coord = Coord {
        x: i16::try_from(size.cols).unwrap_or(i16::MAX),
        y: i16::try_from(size.rows).unwrap_or(i16::MAX),
    };
    let mut hpcon: HANDLE = INVALID_HANDLE_VALUE;
    // SAFETY: `con_in_read.0` and `con_out_write.0` are valid pipe handles for ConPTY.
    let mut hr = unsafe {
        CreatePseudoConsole(
            coord,
            con_in_read.0,
            con_out_write.0,
            PSEUDOCONSOLE_INHERIT_CURSOR,
            &raw mut hpcon,
        )
    };
    if hr != S_OK_HRESULT {
        // Fallback to flags=0 on older Windows 10 builds.
        // SAFETY: Retry with flags=0.
        hr = unsafe {
            CreatePseudoConsole(coord, con_in_read.0, con_out_write.0, 0, &raw mut hpcon)
        };
    }
    if hr != S_OK_HRESULT || hpcon.is_null() || hpcon == INVALID_HANDLE_VALUE {
        return Err(SandboxError::SpawnFailed(format!(
            "CreatePseudoConsole failed: HRESULT 0x{hr:08x}"
        )));
    }
    let hpcon_owned = OwnedPseudoConsole(hpcon);
    drop(con_in_read);
    drop(con_out_write);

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
    let env_block = build_windows_env_block(command, scrub_env_keys, broker_addr);

    let num_attrs: u32 = if app_container.is_some() { 2 } else { 1 };
    let mut attr_size: usize = 0;
    // SAFETY: Query attribute list buffer size for `num_attrs`.
    unsafe {
        InitializeProcThreadAttributeList(core::ptr::null_mut(), num_attrs, 0, &raw mut attr_size);
    }
    if attr_size == 0 {
        return Err(SandboxError::BackendError(
            "InitializeProcThreadAttributeList size query returned 0".to_owned(),
        ));
    }
    let mut attr_buf = vec![0u8; attr_size];
    let attr_ptr: LPPROC_THREAD_ATTRIBUTE_LIST = attr_buf.as_mut_ptr().cast();
    // SAFETY: `attr_ptr` points to `attr_size` writable bytes.
    if unsafe { InitializeProcThreadAttributeList(attr_ptr, num_attrs, 0, &raw mut attr_size) } == 0
    {
        return Err(SandboxError::BackendError(format!(
            "InitializeProcThreadAttributeList failed: {}",
            io::Error::last_os_error()
        )));
    }

    // SAFETY: `hpcon_owned.0` is a valid HPCON handle and lives until after `CreateProcess*`.
    if unsafe {
        UpdateProcThreadAttribute(
            attr_ptr,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            hpcon_owned.0,
            std::mem::size_of::<HANDLE>(),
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
            "UpdateProcThreadAttribute(PSEUDOCONSOLE) failed: {}",
            io::Error::last_os_error()
        )));
    }

    let mut sec_caps = SECURITY_CAPABILITIES::default();
    if let Some(ref ac) = app_container {
        sec_caps.AppContainerSid = ac.sid;
        // SAFETY: `sec_caps` remains valid on the stack during `CreateProcessAsUserW`.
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
    }

    // SAFETY: Zero-initialized `STARTUPINFOEXW` and `PROCESS_INFORMATION`.
    let mut si_ex: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si_ex.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si_ex.StartupInfo.hStdInput = INVALID_HANDLE_VALUE;
    si_ex.StartupInfo.hStdOutput = INVALID_HANDLE_VALUE;
    si_ex.StartupInfo.hStdError = INVALID_HANDLE_VALUE;
    si_ex.lpAttributeList = attr_ptr;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let mut flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT;
    if job.is_some() {
        flags |= CREATE_SUSPENDED;
    }

    let created = if let Some(ref tok) = restricted_tok {
        // SAFETY: Valid restricted token, UTF-16 command line, env block, cwd, and `STARTUPINFOEXW`.
        unsafe {
            CreateProcessAsUserW(
                tok.0,
                core::ptr::null(),
                cmdline_w.as_mut_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                FALSE,
                flags,
                env_block.as_ptr().cast(),
                cwd_w.as_ref().map_or(core::ptr::null(), |w| w.as_ptr()),
                (&raw const si_ex).cast(),
                &raw mut pi,
            )
        }
    } else {
        // SAFETY: Valid UTF-16 command line, env block, cwd, and `STARTUPINFOEXW`.
        unsafe {
            CreateProcessW(
                core::ptr::null(),
                cmdline_w.as_mut_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                FALSE,
                flags,
                env_block.as_ptr().cast(),
                cwd_w.as_ref().map_or(core::ptr::null(), |w| w.as_ptr()),
                (&raw const si_ex).cast(),
                &raw mut pi,
            )
        }
    };

    // SAFETY: `attr_ptr` was initialized by `InitializeProcThreadAttributeList`.
    unsafe {
        DeleteProcThreadAttributeList(attr_ptr);
    }

    if created == 0 {
        return Err(SandboxError::SpawnFailed(format!(
            "ConPTY process spawn failed: {}",
            io::Error::last_os_error()
        )));
    }

    let thread_owned = OwnedHandle(pi.hThread);
    if let Some(ref job_handle) = job {
        // SAFETY: Assign suspended child process to Job Object before resuming execution.
        if unsafe { AssignProcessToJobObject(job_handle.0, pi.hProcess) } == 0 {
            // SAFETY: Terminate and close failed child process handle cleanly.
            unsafe {
                TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hProcess);
            }
            return Err(SandboxError::BackendError(format!(
                "AssignProcessToJobObject failed: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: `thread_owned.0` is the suspended primary thread of the child process.
        unsafe {
            ResumeThread(thread_owned.0);
        }
    }
    drop(thread_owned);

    let reader_file = {
        let raw = con_out_read.0;
        std::mem::forget(con_out_read);
        // SAFETY: `raw` is an exclusive valid pipe read handle transferred to `File`.
        unsafe { File::from_raw_handle(raw) }
    };
    let writer_file = {
        let raw = con_in_write.0;
        std::mem::forget(con_in_write);
        // SAFETY: `raw` is an exclusive valid pipe write handle transferred to `File`.
        unsafe { File::from_raw_handle(raw) }
    };

    let guard: Option<Box<dyn std::any::Any + Send + Sync>> = job.map(|j| {
        Box::new(WindowsSandboxGuard {
            _job: j,
            _app_container: app_container,
        }) as Box<dyn std::any::Any + Send + Sync>
    });

    Ok(SandboxedPtySpawn {
        master: Win32ConPtyMaster {
            hpcon: hpcon_owned,
            reader: reader_file,
            writer: Mutex::new(Some(writer_file)),
            size: Mutex::new(size),
        },
        child: Win32SandboxedChild {
            pid: pi.dwProcessId,
            process: OwnedHandle(pi.hProcess),
            stdout: None,
            stderr: None,
            cached_status: None,
        },
        applied_level: policy.level,
        applied_primitives,
        degraded_reasons,
        coverage: actual_coverage,
        capabilities: plan.capabilities.clone(),
        broker_proxy,
        broker_addr,
        _backend_guard: guard,
    })
}
