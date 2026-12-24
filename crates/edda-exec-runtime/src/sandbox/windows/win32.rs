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
    HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LocalFree, SetHandleInformation, TRUE, WAIT_FAILED,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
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
    JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
    GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    OpenProcessToken, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION,
    ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::core::HRESULT;

use super::super::net::{LocalBrokerProxy, NetMediator, NetworkMode};
use super::*;
use crate::sandbox::{
    EDDA_NET_BROKER_ENV, LocalBrokerProxyEndpoint, SandboxCommand, SandboxError, SandboxedChild,
    SandboxedSpawn,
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

mod security;
use security::*;
mod command;
pub(super) use command::spawn_command_native;
mod conpty;
pub use conpty::{PtyInitialSize, SandboxedPtySpawn, Win32ConPtyMaster, spawn_pty_command};
