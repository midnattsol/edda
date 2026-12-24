use super::*;

pub(super) fn create_job_object(policy: &SandboxPolicy) -> Result<OwnedHandle, SandboxError> {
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

pub(super) fn create_restricted_process_token() -> Result<OwnedHandle, SandboxError> {
    let mut current_tok: HANDLE = core::ptr::null_mut();
    // SAFETY: Opens current process token with `TOKEN_ALL_ACCESS` for `CreateRestrictedToken`.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &raw mut current_tok) } == 0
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

pub(super) fn create_app_container_profile() -> Result<AppContainerGuard, SandboxError> {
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
            let hr2 =
                unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &raw mut sid) };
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
pub(super) fn grant_appcontainer_path_acl(path: &Path, sid: PSID, writable: bool) {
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
