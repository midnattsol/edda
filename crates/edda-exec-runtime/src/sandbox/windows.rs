//! Windows `ExecutionSandbox` backend (`Job Objects` + `CreateRestrictedToken` +
//! `AppContainer` + ConPTY-compatible ACLs).
//!
//! Security honesty:
//! - Explicitly separates **lifecycle & UI containment** (Win32 Job Objects with
//!   `KILL_ON_JOB_CLOSE` and UI restrictions) from **OS security isolation** (Restricted
//!   Tokens + AppContainer `SECURITY_CAPABILITIES` + explicit workspace/ConPTY ACLs).
//! - Explicitly marks **WSL guest internals** (`target_is_wsl_guest = true`) as
//!   [`ExecutionCoverage::Unsupported`] / [`CapabilitySupport::Unsupported`]: Windows Job
//!   Objects, Restricted Tokens, and AppContainer ACLs do NOT confine Linux syscalls
//!   inside a WSL2 Linux VM.

use edda_security_core::execution::{CoverageDomain, ExecutionCoverage, SessionCoverageSnapshot};

use super::net::NetworkMode;
use super::{CapabilitySupport, SandboxCapabilities, SandboxLevel, SandboxPlan, SandboxPolicy};

/// Probes Windows sandbox capabilities honestly.
pub fn probe_capabilities() -> SandboxCapabilities {
    #[cfg(target_os = "windows")]
    {
        win32::probe_capabilities_native()
    }
    #[cfg(not(target_os = "windows"))]
    {
        probe_capabilities_model(true, true, true)
    }
}

pub(crate) fn probe_capabilities_model(
    job_object_ok: bool,
    restricted_token_ok: bool,
    app_container_ok: bool,
) -> SandboxCapabilities {
    let mut caps = SandboxCapabilities::base_for_os("windows");
    caps.windows_job_object = if job_object_ok {
        CapabilitySupport::Supported
    } else {
        CapabilitySupport::Unavailable("CreateJobObjectW unavailable".to_owned())
    };
    caps.windows_restricted_token = if restricted_token_ok {
        CapabilitySupport::Supported
    } else {
        CapabilitySupport::Unavailable("CreateRestrictedToken unavailable".to_owned())
    };
    caps.windows_app_container = if app_container_ok {
        CapabilitySupport::Supported
    } else {
        CapabilitySupport::Unavailable(
            "AppContainer profile creation unavailable (check userenv/OS version)".to_owned(),
        )
    };
    caps.notes.push(
        "Windows Job Objects provide lifecycle/UI containment; Restricted Tokens + AppContainer provide OS isolation; WSL2 guest internals remain Unsupported across VM boundary."
            .to_owned(),
    );
    caps
}

pub fn evaluate_policy(policy: &SandboxPolicy, caps: &SandboxCapabilities) -> SandboxPlan {
    if policy.target_is_wsl_guest {
        let mut missing = Vec::new();
        if policy.level == SandboxLevel::Strict {
            missing.push("wsl_guest_vm_boundary_isolation_unsupported".to_owned());
        }
        let mut cov = SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Unsupported);
        let _ = cov.update(
            CoverageDomain::ProcessTree,
            ExecutionCoverage::Observed,
            "Outer Windows wsl.exe process only; WSL guest process tree is Unsupported",
        );
        let _ = cov.update(
            CoverageDomain::CredentialAccess,
            ExecutionCoverage::Enforced,
            "Host CredentialBroker gated",
        );
        return SandboxPlan {
            level: policy.level,
            capabilities: caps.clone(),
            can_launch: missing.is_empty(),
            missing_requirements: missing,
            projected_coverage: cov,
            notes: vec![
                "WSL2 guest internals cross a VM boundary and cannot be confined by Windows Job Objects, Restricted Tokens, or AppContainer ACLs."
                    .to_owned(),
            ],
        };
    }

    match policy.level {
        SandboxLevel::Off => SandboxPlan {
            level: SandboxLevel::Off,
            capabilities: caps.clone(),
            can_launch: true,
            missing_requirements: Vec::new(),
            projected_coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Observed),
            notes: caps.notes.clone(),
        },
        SandboxLevel::Observe => {
            let mut cov = SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Observed);
            let _ = cov.update(
                CoverageDomain::Network,
                ExecutionCoverage::Unavailable,
                "Observe mode does not block outbound sockets",
            );
            SandboxPlan {
                level: SandboxLevel::Observe,
                capabilities: caps.clone(),
                can_launch: true,
                missing_requirements: Vec::new(),
                projected_coverage: cov,
                notes: caps.notes.clone(),
            }
        }
        SandboxLevel::Restricted | SandboxLevel::Strict => {
            let mut missing = Vec::new();
            let mut notes = caps.notes.clone();

            let job_ok = caps.windows_job_object.is_supported();
            let token_ok = caps.windows_restricted_token.is_supported();
            let appcontainer_ok = caps.windows_app_container.is_supported();

            if policy.require_process_containment && !job_ok {
                missing.push("windows_job_object".to_owned());
            }
            if policy.require_fs_enforcement && !(appcontainer_ok && token_ok) {
                missing.push("windows_app_container_and_restricted_token".to_owned());
            }

            let net_cov = match &policy.network_mode {
                NetworkMode::Disabled => {
                    // AppContainer without internetClient/privateNetworkClientServer capabilities
                    // denies network socket access for the container SID.
                    if appcontainer_ok {
                        ExecutionCoverage::Enforced
                    } else {
                        if policy.require_net_enforcement {
                            missing.push("windows_app_container_network_isolation".to_owned());
                        }
                        ExecutionCoverage::Unavailable
                    }
                }
                NetworkMode::LoopbackOnly => {
                    // AppContainer blocks outbound non-loopback without internetClient, while
                    // Win32 loopback exemption is external; report Cooperative honestly and
                    // fail Strict when OS network enforcement is required.
                    if policy.require_net_enforcement {
                        missing.push("windows_os_loopback_enforcement".to_owned());
                    }
                    notes.push(
                        "Windows AppContainer blocks external network without internetClient capability; loopback requires CheckNetIsolation/broker."
                            .to_owned(),
                    );
                    ExecutionCoverage::Cooperative
                }
                NetworkMode::BrokeredEndpoints { .. } => {
                    if policy.require_net_enforcement {
                        missing.push(
                            "windows_os_network_enforcement_for_brokered_endpoints".to_owned(),
                        );
                    }
                    ExecutionCoverage::Cooperative
                }
            };

            let fs_cov = if appcontainer_ok && token_ok {
                ExecutionCoverage::Enforced
            } else {
                ExecutionCoverage::Unavailable
            };
            let proc_cov = if job_ok {
                ExecutionCoverage::Enforced
            } else {
                ExecutionCoverage::Observed
            };

            let mut cov = SessionCoverageSnapshot::default();
            let _ = cov.update(
                CoverageDomain::CommandExec,
                if appcontainer_ok && job_ok {
                    ExecutionCoverage::Enforced
                } else {
                    ExecutionCoverage::Observed
                },
                "Windows AppContainer + Job Object",
            );
            let _ = cov.update(
                CoverageDomain::ToolCall,
                ExecutionCoverage::Cooperative,
                "Host/adapter mediation",
            );
            let _ = cov.update(
                CoverageDomain::FileSystem,
                fs_cov,
                "Windows AppContainer + Restricted Token ACLs",
            );
            let _ = cov.update(
                CoverageDomain::Network,
                net_cov,
                "Windows network mediation",
            );
            let _ = cov.update(
                CoverageDomain::ProcessTree,
                proc_cov,
                "Windows Job Object lifecycle containment",
            );
            let _ = cov.update(
                CoverageDomain::CredentialAccess,
                ExecutionCoverage::Enforced,
                "CredentialBroker gated",
            );

            let can_launch = match policy.level {
                SandboxLevel::Strict => missing.is_empty(),
                SandboxLevel::Off | SandboxLevel::Observe | SandboxLevel::Restricted => true,
            };

            SandboxPlan {
                level: policy.level,
                capabilities: caps.clone(),
                can_launch,
                missing_requirements: missing,
                projected_coverage: cov,
                notes,
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub(super) fn spawn_command(
    policy: &SandboxPolicy,
    plan: &SandboxPlan,
    command: &super::SandboxCommand<'_>,
) -> Result<super::SandboxedSpawn, super::SandboxError> {
    win32::spawn_command_native(policy, plan, command)
}

#[cfg(target_os = "windows")]
pub use win32::{
    PtyInitialSize, SandboxedPtySpawn, Win32ConPtyMaster, Win32ProcessKiller, Win32SandboxedChild,
    spawn_pty_command,
};

#[cfg(target_os = "windows")]
mod win32 {
    use std::ffi::{OsStr, OsString};
    use std::fmt;
    use std::fs::File;
    use std::io::{self, Read};
    use std::net::SocketAddr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::os::windows::process::ExitStatusExt;
    use std::path::Path;
    use std::process::{Command, ExitStatus, Output, Stdio};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    use windows_sys::Win32::Foundation::{
        CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ALREADY_EXISTS, FALSE, HANDLE,
        HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LocalFree, SetHandleInformation, TRUE,
        WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::{
        ACE_FLAGS, ACL, CONTAINER_INHERIT_ACE, CreateRestrictedToken, DACL_SECURITY_INFORMATION,
        DISABLE_MAX_PRIVILEGE, FreeSid, LUA_TOKEN, OBJECT_INHERIT_ACE, OBJECT_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SANDBOX_INERT, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES,
        TOKEN_ALL_ACCESS,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
        JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
        JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
        JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD, JOBOBJECT_BASIC_UI_RESTRICTIONS,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessW,
        DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
        GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList,
        LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcessToken,
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, ResumeThread,
        STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute,
        WaitForSingleObject,
    };
    use windows_sys::core::HRESULT;

    use super::super::net::{LocalBrokerProxy, NetMediator, NetworkMode};
    use super::*;
    use crate::sandbox::{
        EDDA_NET_BROKER_ENV, LocalBrokerProxyEndpoint, SandboxCommand, SandboxError,
        SandboxedChild, SandboxedSpawn,
    };

    const PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: usize = 0x0002_0016;
    const PSEUDOCONSOLE_INHERIT_CURSOR: u32 = 0x1;

    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Coord {
        x: i16,
        y: i16,
    }

    const GENERIC_ALL_ACCESS: u32 = 0x1000_0000;
    const GENERIC_READ_EXEC_ACCESS: u32 = 0xA000_0000;
    const GENERIC_RW_ACCESS: u32 = 0xC000_0000;
    const S_OK_HRESULT: HRESULT = 0;
    const ERROR_SUCCESS_WIN32: u32 = 0;
    const SE_FILE_OBJECT: i32 = 1;
    const SE_KERNEL_OBJECT: i32 = 6;
    const GRANT_ACCESS: i32 = 1;
    const NO_MULTIPLE_TRUSTEE: i32 = 0;
    const TRUSTEE_IS_SID: i32 = 0;
    const TRUSTEE_IS_UNKNOWN: i32 = 0;

    #[repr(C)]
    struct TrusteeW {
        p_multiple_trustee: *mut TrusteeW,
        multiple_trustee_operation: i32,
        trustee_form: i32,
        trustee_type: i32,
        ptstr_name: *mut u16,
    }

    #[repr(C)]
    struct ExplicitAccessW {
        grf_access_permissions: u32,
        grf_access_mode: i32,
        grf_inheritance: ACE_FLAGS,
        trustee: TrusteeW,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn GetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: i32,
            security_info: OBJECT_SECURITY_INFORMATION,
            pp_sid_owner: *mut PSID,
            pp_sid_group: *mut PSID,
            pp_dacl: *mut *mut ACL,
            pp_sacl: *mut *mut ACL,
            pp_security_descriptor: *mut PSECURITY_DESCRIPTOR,
        ) -> u32;

        fn SetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: i32,
            security_info: OBJECT_SECURITY_INFORMATION,
            p_sid_owner: PSID,
            p_sid_group: PSID,
            p_dacl: *const ACL,
            p_sacl: *const ACL,
        ) -> u32;

        fn GetSecurityInfo(
            handle: HANDLE,
            object_type: i32,
            security_info: OBJECT_SECURITY_INFORMATION,
            pp_sid_owner: *mut PSID,
            pp_sid_group: *mut PSID,
            pp_dacl: *mut *mut ACL,
            pp_sacl: *mut *mut ACL,
            pp_security_descriptor: *mut PSECURITY_DESCRIPTOR,
        ) -> u32;

        fn SetSecurityInfo(
            handle: HANDLE,
            object_type: i32,
            security_info: OBJECT_SECURITY_INFORMATION,
            p_sid_owner: PSID,
            p_sid_group: PSID,
            p_dacl: *const ACL,
            p_sacl: *const ACL,
        ) -> u32;

        fn SetEntriesInAclW(
            c_count_of_explicit_entries: u32,
            p_list_of_explicit_entries: *const ExplicitAccessW,
            old_acl: *const ACL,
            new_acl: *mut *mut ACL,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreatePipe(
            h_read_pipe: *mut HANDLE,
            h_write_pipe: *mut HANDLE,
            lp_pipe_attributes: *const SECURITY_ATTRIBUTES,
            n_size: u32,
        ) -> windows_sys::core::BOOL;

        fn CreatePseudoConsole(
            size: Coord,
            h_input: HANDLE,
            h_output: HANDLE,
            dw_flags: u32,
            ph_pc: *mut HANDLE,
        ) -> HRESULT;

        fn ResizePseudoConsole(h_pc: HANDLE, size: Coord) -> HRESULT;

        fn ClosePseudoConsole(h_pc: HANDLE);
    }

    #[link(name = "userenv")]
    unsafe extern "system" {
        fn CreateAppContainerProfile(
            psz_app_container_name: *const u16,
            psz_display_name: *const u16,
            psz_description: *const u16,
            p_capabilities: *const core::ffi::c_void,
            dw_capability_count: u32,
            pp_sid_app_container_sid: *mut PSID,
        ) -> HRESULT;

        fn DeriveAppContainerSidFromAppContainerName(
            psz_app_container_name: *const u16,
            pp_sid_app_container_sid: *mut PSID,
        ) -> HRESULT;

        fn DeleteAppContainerProfile(psz_app_container_name: *const u16) -> HRESULT;
    }

    #[derive(Debug)]
    struct OwnedHandle(HANDLE);

    // SAFETY: Win32 kernel HANDLEs are thread-safe to transfer across threads and close on drop.
    unsafe impl Send for OwnedHandle {}
    // SAFETY: Win32 kernel HANDLEs are thread-safe to share when closed only on Drop.
    unsafe impl Sync for OwnedHandle {}

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned Win32 handle.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct AppContainerGuard {
        profile_name: Vec<u16>,
        sid: PSID,
    }

    // SAFETY: `sid` is an immutable Win32 SID freed via `FreeSid` on Drop.
    unsafe impl Send for AppContainerGuard {}
    // SAFETY: `sid` is never mutated after creation and freed once on Drop.
    unsafe impl Sync for AppContainerGuard {}

    impl Drop for AppContainerGuard {
        fn drop(&mut self) {
            if !self.sid.is_null() {
                // SAFETY: `self.sid` was allocated by `CreateAppContainerProfile`/`DeriveAppContainerSidFromAppContainerName`.
                unsafe {
                    FreeSid(self.sid);
                }
            }
            // SAFETY: `self.profile_name` is a NUL-terminated UTF-16 AppContainer profile name.
            unsafe {
                let _ = DeleteAppContainerProfile(self.profile_name.as_ptr());
            }
        }
    }

    #[derive(Debug)]
    pub struct Win32ProcessKiller {
        pid: u32,
        process: Option<OwnedHandle>,
    }

    impl Win32ProcessKiller {
        pub fn kill(&mut self) -> io::Result<()> {
            if let Some(ref handle) = self.process {
                // SAFETY: `handle.0` is a duplicated Win32 process handle.
                if unsafe { TerminateProcess(handle.0, 1) } == 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        }

        pub fn try_clone(&self) -> Self {
            let dup = self.process.as_ref().and_then(|h| {
                let mut out: HANDLE = core::ptr::null_mut();
                // SAFETY: `h.0` is an owned Win32 process handle.
                if unsafe {
                    DuplicateHandle(
                        GetCurrentProcess(),
                        h.0,
                        GetCurrentProcess(),
                        &raw mut out,
                        0,
                        FALSE,
                        DUPLICATE_SAME_ACCESS,
                    )
                } == 0
                {
                    None
                } else {
                    Some(OwnedHandle(out))
                }
            });
            Self {
                pid: self.pid,
                process: dup,
            }
        }
    }

    pub struct Win32SandboxedChild {
        pid: u32,
        process: OwnedHandle,
        stdout: Option<File>,
        stderr: Option<File>,
        cached_status: Option<ExitStatus>,
    }

    impl fmt::Debug for Win32SandboxedChild {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Win32SandboxedChild")
                .field("pid", &self.pid)
                .field("cached_status", &self.cached_status)
                .finish()
        }
    }

    impl Win32SandboxedChild {
        pub fn id(&self) -> u32 {
            self.pid
        }

        pub fn raw_process_handle(&self) -> HANDLE {
            self.process.0
        }

        pub fn clone_killer(&self) -> Win32ProcessKiller {
            let mut dup: HANDLE = core::ptr::null_mut();
            // SAFETY: `GetCurrentProcess()` and `self.process.0` are valid handles; `dup` is writable.
            let process = if unsafe {
                DuplicateHandle(
                    GetCurrentProcess(),
                    self.process.0,
                    GetCurrentProcess(),
                    &raw mut dup,
                    0,
                    FALSE,
                    DUPLICATE_SAME_ACCESS,
                )
            } == 0
            {
                None
            } else {
                Some(OwnedHandle(dup))
            };
            Win32ProcessKiller {
                pid: self.pid,
                process,
            }
        }

        pub fn wait(&mut self) -> io::Result<ExitStatus> {
            if let Some(status) = self.cached_status {
                return Ok(status);
            }
            // SAFETY: `self.process.0` is an owned Win32 process handle.
            let rc = unsafe { WaitForSingleObject(self.process.0, INFINITE) };
            if rc == WAIT_FAILED {
                return Err(io::Error::last_os_error());
            }
            let mut code: u32 = 0;
            // SAFETY: `self.process.0` is valid and `code` is writable.
            if unsafe { GetExitCodeProcess(self.process.0, &raw mut code) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let status = ExitStatus::from_raw(code);
            self.cached_status = Some(status);
            Ok(status)
        }

        pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
            if let Some(status) = self.cached_status {
                return Ok(Some(status));
            }
            // SAFETY: `self.process.0` is an owned Win32 process handle.
            let rc = unsafe { WaitForSingleObject(self.process.0, 0) };
            if rc == WAIT_FAILED {
                return Err(io::Error::last_os_error());
            }
            if rc == WAIT_TIMEOUT {
                return Ok(None);
            }
            if rc == WAIT_OBJECT_0 {
                let mut code: u32 = 0;
                // SAFETY: `self.process.0` is valid.
                if unsafe { GetExitCodeProcess(self.process.0, &raw mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                let status = ExitStatus::from_raw(code);
                self.cached_status = Some(status);
                return Ok(Some(status));
            }
            Ok(None)
        }

        pub fn kill(&mut self) -> io::Result<()> {
            if self.cached_status.is_some() {
                return Ok(());
            }
            // SAFETY: `self.process.0` is an owned Win32 process handle.
            if unsafe { TerminateProcess(self.process.0, 1) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub fn wait_with_output(mut self) -> io::Result<Output> {
            let stdout_file = self.stdout.take();
            let stderr_file = self.stderr.take();

            let err_thread = stderr_file.map(|mut f| {
                std::thread::spawn(move || {
                    let mut buf = Vec::new();
                    let _ = f.read_to_end(&mut buf);
                    buf
                })
            });

            let mut stdout = Vec::new();
            if let Some(mut f) = stdout_file {
                let _ = f.read_to_end(&mut stdout);
            }
            let stderr = err_thread.and_then(|h| h.join().ok()).unwrap_or_default();
            let status = self.wait()?;
            Ok(Output {
                status,
                stdout,
                stderr,
            })
        }
    }

    fn create_inheritable_pipe() -> Result<(File, OwnedHandle), SandboxError> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: core::ptr::null_mut(),
            bInheritHandle: TRUE,
        };
        let mut read_h: HANDLE = core::ptr::null_mut();
        let mut write_h: HANDLE = core::ptr::null_mut();
        // SAFETY: Valid out pointers and `SECURITY_ATTRIBUTES` with `bInheritHandle = TRUE`.
        if unsafe { CreatePipe(&raw mut read_h, &raw mut write_h, &raw const sa, 0) } == 0 {
            return Err(SandboxError::SpawnFailed(format!(
                "CreatePipe failed: {}",
                io::Error::last_os_error()
            )));
        }
        // Prevent parent's read end from being inherited by the child so EOF works cleanly.
        // SAFETY: `read_h` is an open pipe read handle.
        if unsafe { SetHandleInformation(read_h, HANDLE_FLAG_INHERIT, 0) } == 0 {
            // SAFETY: Close both ends on failure.
            unsafe {
                CloseHandle(read_h);
                CloseHandle(write_h);
            }
            return Err(SandboxError::SpawnFailed(format!(
                "SetHandleInformation failed: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: `read_h` is an exclusive valid handle wrapped into `File`.
        let reader = unsafe { File::from_raw_handle(read_h) };
        Ok((reader, OwnedHandle(write_h)))
    }

    struct WindowsSandboxGuard {
        _job: OwnedHandle,
        _app_container: Option<AppContainerGuard>,
    }

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn str_to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(super) fn probe_capabilities_native() -> SandboxCapabilities {
        // Probe Job Object creation without leaking handles.
        // SAFETY: NULL attributes/name creates an anonymous Job Object closed immediately.
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        let job_ok = !job.is_null();
        if job_ok {
            // SAFETY: `job` is non-null.
            unsafe {
                CloseHandle(job);
            }
        }

        // Probe Restricted Token derivation from current process token.
        let token_ok = create_restricted_process_token().is_ok();

        // Probe AppContainer profile derivation.
        let probe_name = str_to_wide_null("edda.sandbox.probe");
        let mut sid: PSID = core::ptr::null_mut();
        // SAFETY: `probe_name` is NUL-terminated UTF-16 and `sid` is writable out-pointer.
        let hr =
            unsafe { DeriveAppContainerSidFromAppContainerName(probe_name.as_ptr(), &raw mut sid) };
        let appcontainer_ok = hr == S_OK_HRESULT && !sid.is_null();
        if !sid.is_null() {
            // SAFETY: `sid` was returned by `DeriveAppContainerSidFromAppContainerName`.
            unsafe {
                FreeSid(sid);
            }
        }

        probe_capabilities_model(job_ok, token_ok, appcontainer_ok)
    }

    fn create_job_object(policy: &SandboxPolicy) -> Result<OwnedHandle, SandboxError> {
        // SAFETY: Anonymous Job Object creation.
        let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if raw.is_null() {
            return Err(SandboxError::BackendError(format!(
                "CreateJobObjectW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let job = OwnedHandle(raw);

        // SAFETY: Zero-initialized Win32 limit struct.
        let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if let Some(procs) = policy.max_processes {
            ext.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            ext.BasicLimitInformation.ActiveProcessLimit = u32::try_from(procs).unwrap_or(u32::MAX);
        }
        if let Some(mem) = policy.max_memory_bytes {
            ext.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            ext.ProcessMemoryLimit = usize::try_from(mem).unwrap_or(usize::MAX);
        }

        // SAFETY: `job.0` is valid and `ext` matches `JobObjectExtendedLimitInformation`.
        if unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&raw const ext).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(SandboxError::BackendError(format!(
                "SetInformationJobObject(ExtendedLimit) failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_HANDLES
                | JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_GLOBALATOMS
                | JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_EXITWINDOWS,
        };
        // SAFETY: `job.0` is valid and `ui` matches `JobObjectBasicUIRestrictions`.
        if unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectBasicUIRestrictions,
                (&raw const ui).cast(),
                std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            )
        } == 0
        {
            return Err(SandboxError::BackendError(format!(
                "SetInformationJobObject(BasicUIRestrictions) failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        Ok(job)
    }

    fn create_restricted_process_token() -> Result<OwnedHandle, SandboxError> {
        let mut current_tok: HANDLE = core::ptr::null_mut();
        // SAFETY: Opens current process token with `TOKEN_ALL_ACCESS` for `CreateRestrictedToken`.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &raw mut current_tok) }
            == 0
        {
            return Err(SandboxError::BackendError(format!(
                "OpenProcessToken failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let current_owned = OwnedHandle(current_tok);

        let mut restricted: HANDLE = core::ptr::null_mut();
        // SAFETY: `current_owned.0` is valid and `restricted` is writable out-pointer.
        if unsafe {
            CreateRestrictedToken(
                current_owned.0,
                DISABLE_MAX_PRIVILEGE | LUA_TOKEN | SANDBOX_INERT,
                0,
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
                core::ptr::null(),
                &raw mut restricted,
            )
        } == 0
        {
            return Err(SandboxError::BackendError(format!(
                "CreateRestrictedToken failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(OwnedHandle(restricted))
    }

    fn create_app_container_profile() -> Result<AppContainerGuard, SandboxError> {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!("edda.sandbox.{}.{id}", std::process::id());
        let name_w = str_to_wide_null(&name);
        let display_w = str_to_wide_null("Edda Sandboxed Process");
        let desc_w = str_to_wide_null("Isolated AppContainer profile for Edda execution sandbox");

        let mut sid: PSID = core::ptr::null_mut();
        // SAFETY: NUL-terminated UTF-16 profile strings and zero capabilities (network disabled).
        let hr = unsafe {
            CreateAppContainerProfile(
                name_w.as_ptr(),
                display_w.as_ptr(),
                desc_w.as_ptr(),
                core::ptr::null(),
                0,
                &raw mut sid,
            )
        };
        if hr != S_OK_HRESULT {
            let win32_exists = (ERROR_ALREADY_EXISTS as i32) | (0x8007_0000u32 as i32);
            if hr == win32_exists {
                // SAFETY: Derive existing AppContainer SID if name already existed.
                let hr2 = unsafe {
                    DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &raw mut sid)
                };
                if hr2 != S_OK_HRESULT || sid.is_null() {
                    return Err(SandboxError::BackendError(format!(
                        "DeriveAppContainerSidFromAppContainerName failed: 0x{hr2:08x}"
                    )));
                }
            } else {
                return Err(SandboxError::BackendError(format!(
                    "CreateAppContainerProfile failed: 0x{hr:08x}"
                )));
            }
        }
        if sid.is_null() {
            return Err(SandboxError::BackendError(
                "CreateAppContainerProfile returned null SID".to_owned(),
            ));
        }

        Ok(AppContainerGuard {
            profile_name: name_w,
            sid,
        })
    }

    /// Merges an AppContainer ACE into a workspace path's existing DACL (preserving owner,
    /// SYSTEM, and Administrators ACEs rather than overwriting the DACL).
    fn grant_appcontainer_path_acl(path: &Path, sid: PSID, writable: bool) {
        if sid.is_null() {
            return;
        }
        let wide_path = to_wide_null(path.as_os_str());
        let access = if writable {
            GENERIC_ALL_ACCESS
        } else {
            GENERIC_READ_EXEC_ACCESS
        };

        let mut old_dacl: *mut ACL = core::ptr::null_mut();
        let mut old_sd: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
        // SAFETY: Reads the existing DACL into `old_dacl` and `old_sd` (freed via `LocalFree`).
        let rc = unsafe {
            GetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut old_dacl,
                core::ptr::null_mut(),
                &raw mut old_sd,
            )
        };
        if rc != ERROR_SUCCESS_WIN32 {
            return;
        }

        let ea = ExplicitAccessW {
            grf_access_permissions: access,
            grf_access_mode: GRANT_ACCESS,
            grf_inheritance: OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
            trustee: TrusteeW {
                p_multiple_trustee: core::ptr::null_mut(),
                multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
                trustee_form: TRUSTEE_IS_SID,
                trustee_type: TRUSTEE_IS_UNKNOWN,
                ptstr_name: sid.cast(),
            },
        };

        let mut new_dacl: *mut ACL = core::ptr::null_mut();
        // SAFETY: Merges `ea` onto `old_dacl`, allocating `new_dacl` (freed via `LocalFree`).
        let merge_rc = unsafe { SetEntriesInAclW(1, &raw const ea, old_dacl, &raw mut new_dacl) };
        if merge_rc == ERROR_SUCCESS_WIN32 && !new_dacl.is_null() {
            // SAFETY: Applies the merged DACL preserving all prior ACEs on `wide_path`.
            let _ = unsafe {
                SetNamedSecurityInfoW(
                    wide_path.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    new_dacl,
                    core::ptr::null(),
                )
            };
            // SAFETY: `new_dacl` was allocated by `SetEntriesInAclW`.
            unsafe {
                LocalFree(new_dacl.cast());
            }
        }
        if !old_sd.is_null() {
            // SAFETY: `old_sd` was allocated by `GetNamedSecurityInfoW`.
            unsafe {
                LocalFree(old_sd);
            }
        }
    }

    /// Merges an AppContainer ACE into a ConPTY / inherited pipe handle's existing DACL.
    pub(super) fn grant_conpty_handle_acl(handle: HANDLE, sid: PSID) {
        if handle.is_null() || sid.is_null() {
            return;
        }
        let mut old_dacl: *mut ACL = core::ptr::null_mut();
        let mut old_sd: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
        // SAFETY: Reads the existing handle DACL into `old_dacl` and `old_sd`.
        let rc = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut old_dacl,
                core::ptr::null_mut(),
                &raw mut old_sd,
            )
        };
        if rc != ERROR_SUCCESS_WIN32 {
            return;
        }

        let ea = ExplicitAccessW {
            grf_access_permissions: GENERIC_RW_ACCESS,
            grf_access_mode: GRANT_ACCESS,
            grf_inheritance: 0,
            trustee: TrusteeW {
                p_multiple_trustee: core::ptr::null_mut(),
                multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
                trustee_form: TRUSTEE_IS_SID,
                trustee_type: TRUSTEE_IS_UNKNOWN,
                ptstr_name: sid.cast(),
            },
        };

        let mut new_dacl: *mut ACL = core::ptr::null_mut();
        // SAFETY: Merges `ea` onto `old_dacl`, allocating `new_dacl`.
        let merge_rc = unsafe { SetEntriesInAclW(1, &raw const ea, old_dacl, &raw mut new_dacl) };
        if merge_rc == ERROR_SUCCESS_WIN32 && !new_dacl.is_null() {
            // SAFETY: Applies the merged DACL preserving existing ACEs on `handle`.
            let _ = unsafe {
                SetSecurityInfo(
                    handle,
                    SE_KERNEL_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    new_dacl,
                    core::ptr::null(),
                )
            };
            // SAFETY: `new_dacl` was allocated by `SetEntriesInAclW`.
            unsafe {
                LocalFree(new_dacl.cast());
            }
        }
        if !old_sd.is_null() {
            // SAFETY: `old_sd` was allocated by `GetSecurityInfo`.
            unsafe {
                LocalFree(old_sd);
            }
        }
    }

    pub(super) fn spawn_command_native(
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
            if unsafe { InitializeProcThreadAttributeList(attr_ptr, 1, 0, &raw mut attr_size) } == 0
            {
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
            InitializeProcThreadAttributeList(
                core::ptr::null_mut(),
                num_attrs,
                0,
                &raw mut attr_size,
            );
        }
        if attr_size == 0 {
            return Err(SandboxError::BackendError(
                "InitializeProcThreadAttributeList size query returned 0".to_owned(),
            ));
        }
        let mut attr_buf = vec![0u8; attr_size];
        let attr_ptr: LPPROC_THREAD_ATTRIBUTE_LIST = attr_buf.as_mut_ptr().cast();
        // SAFETY: `attr_ptr` points to `attr_size` writable bytes.
        if unsafe { InitializeProcThreadAttributeList(attr_ptr, num_attrs, 0, &raw mut attr_size) }
            == 0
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn windows_model_distinguishes_job_lifecycle_from_isolation_and_excludes_wsl() {
        let caps = probe_capabilities_model(true, true, true);
        assert_eq!(caps.os, "windows");
        assert!(!caps.retroactive_isolation_possible);
        assert!(caps.windows_job_object.is_supported());
        assert!(caps.windows_restricted_token.is_supported());
        assert!(caps.windows_app_container.is_supported());
        assert!(matches!(
            caps.wsl_guest_isolation,
            CapabilitySupport::Unsupported(_)
        ));

        // 1. Native Windows Strict with AppContainer + Restricted Token + Job Object can launch.
        let native_policy = SandboxPolicy::strict_offline_workspace(PathBuf::from(r"C:\work"));
        let native_plan = evaluate_policy(&native_policy, &caps);
        assert!(native_plan.can_launch);
        assert_eq!(
            native_plan
                .projected_coverage
                .get(CoverageDomain::FileSystem),
            ExecutionCoverage::Enforced
        );
        assert_eq!(
            native_plan
                .projected_coverage
                .get(CoverageDomain::ProcessTree),
            ExecutionCoverage::Enforced
        );

        // 2. Job Object ONLY (without AppContainer/Restricted Token) MUST refuse Strict FS isolation!
        let job_only_caps = probe_capabilities_model(true, false, false);
        let job_only_plan = evaluate_policy(&native_policy, &job_only_caps);
        assert!(!job_only_plan.can_launch);
        assert_eq!(
            job_only_plan
                .projected_coverage
                .get(CoverageDomain::ProcessTree),
            ExecutionCoverage::Enforced
        );
        assert_eq!(
            job_only_plan
                .projected_coverage
                .get(CoverageDomain::FileSystem),
            ExecutionCoverage::Unavailable
        );

        // 3. WSL guest internals are NEVER claimed enforced and refuse Strict.
        let wsl_policy = SandboxPolicy {
            target_is_wsl_guest: true,
            ..native_policy.clone()
        };
        let wsl_plan = evaluate_policy(&wsl_policy, &caps);
        assert!(!wsl_plan.can_launch);
        assert_eq!(
            wsl_plan.projected_coverage.get(CoverageDomain::FileSystem),
            ExecutionCoverage::Unsupported
        );
        assert_eq!(
            wsl_plan.projected_coverage.get(CoverageDomain::Network),
            ExecutionCoverage::Unsupported
        );

        // 4. Strict + require_net_enforcement refuses Cooperative-only LoopbackOnly & BrokeredEndpoints,
        //    whereas Restricted allows launch with Cooperative coverage.
        let mut loopback_strict = native_policy.clone();
        loopback_strict.network_mode = NetworkMode::LoopbackOnly;
        let loopback_plan = evaluate_policy(&loopback_strict, &caps);
        assert!(!loopback_plan.can_launch);
        assert_eq!(
            loopback_plan
                .projected_coverage
                .get(CoverageDomain::Network),
            ExecutionCoverage::Cooperative
        );

        let mut brokered_strict = native_policy;
        brokered_strict.network_mode = NetworkMode::BrokeredEndpoints {
            allow_loopback: true,
            allowed_endpoints: Vec::new(),
        };
        let brokered_plan = evaluate_policy(&brokered_strict, &caps);
        assert!(!brokered_plan.can_launch);
        assert_eq!(
            brokered_plan
                .projected_coverage
                .get(CoverageDomain::Network),
            ExecutionCoverage::Cooperative
        );

        brokered_strict.level = SandboxLevel::Restricted;
        let restricted_plan = evaluate_policy(&brokered_strict, &caps);
        assert!(restricted_plan.can_launch);
    }
}
