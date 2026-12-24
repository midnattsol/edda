use super::*;

/// Probes all Linux unprivileged sandbox primitives without mutating global OS state.
pub fn probe_capabilities() -> SandboxCapabilities {
    let mut caps = SandboxCapabilities::base_for_os("linux");

    // 1. Landlock ABI probe.
    match probe_landlock_abi() {
        Ok(abi) => {
            caps.landlock = CapabilitySupport::Supported;
            caps.landlock_abi = Some(abi);
        }
        Err(reason) => {
            caps.landlock = CapabilitySupport::Unavailable(reason);
        }
    }

    // 2. Unprivileged user / mount / network / pid namespaces.
    let (user_ns, mnt_ns, net_ns, pid_ns, ns_notes) = probe_namespaces();
    caps.user_namespaces = user_ns;
    caps.mount_namespace = mnt_ns;
    caps.network_namespace = net_ns;
    caps.pid_namespace = pid_ns;
    caps.notes.extend(ns_notes);

    // 3. seccomp-bpf + PR_SET_NO_NEW_PRIVS.
    caps.no_new_privs = probe_no_new_privs();
    caps.seccomp_bpf = probe_seccomp_bpf();

    // 4. User-delegated cgroup v2.
    caps.cgroup_v2_user_slice = probe_cgroup_v2();

    // 5. setpgid + pidfd_open.
    caps.process_group_pidfd = probe_pidfd();

    caps
}

fn probe_landlock_abi() -> Result<u32, String> {
    // SAFETY: Passing NULL attr + 0 size + `LANDLOCK_CREATE_RULESET_VERSION` performs a
    // read-only ABI query without allocating or mutating process state.
    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc > 0 {
        Ok(rc as u32)
    } else {
        let err = std::io::Error::last_os_error();
        Err(format!("Landlock unavailable: {err}"))
    }
}

fn probe_namespaces() -> (
    CapabilitySupport,
    CapabilitySupport,
    CapabilitySupport,
    CapabilitySupport,
    Vec<String>,
) {
    let mut notes = Vec::new();
    if let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
        && raw.trim() == "0"
    {
        let reason =
            "sysctl kernel.unprivileged_userns_clone=0 disables unprivileged namespaces".to_owned();
        return (
            CapabilitySupport::Unavailable(reason.clone()),
            CapabilitySupport::Unavailable(reason.clone()),
            CapabilitySupport::Unavailable(reason.clone()),
            CapabilitySupport::Unavailable(reason),
            notes,
        );
    }

    if let Ok(raw) =
        std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        && raw.trim() == "1"
    {
        notes.push("kernel.apparmor_restrict_unprivileged_userns=1 detected on host".to_owned());
    }

    let user_res = empirical_unshare_probe(libc::CLONE_NEWUSER);
    let mnt_res = empirical_unshare_probe(libc::CLONE_NEWUSER | libc::CLONE_NEWNS);
    let net_res = empirical_unshare_probe(libc::CLONE_NEWUSER | libc::CLONE_NEWNET);
    let pid_res = empirical_unshare_probe(libc::CLONE_NEWUSER | libc::CLONE_NEWPID);

    (user_res, mnt_res, net_res, pid_res, notes)
}

fn empirical_unshare_probe(flags: libc::c_int) -> CapabilitySupport {
    // SAFETY: `fork()` followed immediately in the child by ONLY async-signal-safe
    // `libc::unshare` + `libc::_exit` does not touch Rust heap locks or global OS state.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return CapabilitySupport::Unavailable(format!(
            "fork probe failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    if pid == 0 {
        // SAFETY: Async-signal-safe syscalls inside forked probe child before immediate `_exit`.
        unsafe {
            let rc = libc::unshare(flags);
            if rc == 0 {
                libc::_exit(0);
            }
            let code = (*libc::__errno_location()).clamp(1, 250);
            libc::_exit(code);
        }
    }

    let mut status = 0i32;
    loop {
        // SAFETY: `pid` is a valid child PID owned by this probe.
        let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        if waited < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return CapabilitySupport::Unavailable(format!("waitpid failed: {err}"));
        }
        break;
    }

    if libc::WIFEXITED(status) {
        let code = libc::WEXITSTATUS(status);
        if code == 0 {
            CapabilitySupport::Supported
        } else {
            let err = std::io::Error::from_raw_os_error(code);
            CapabilitySupport::Unavailable(format!("unshare failed: {err}"))
        }
    } else {
        CapabilitySupport::Unavailable("unshare probe child terminated by signal".to_owned())
    }
}

fn probe_no_new_privs() -> CapabilitySupport {
    // SAFETY: `PR_GET_NO_NEW_PRIVS` (39) is a read-only prctl query.
    let rc = unsafe { libc::prctl(39, 0, 0, 0, 0) };
    if rc >= 0 {
        CapabilitySupport::Supported
    } else {
        CapabilitySupport::Unavailable(format!(
            "PR_GET_NO_NEW_PRIVS failed: {}",
            std::io::Error::last_os_error()
        ))
    }
}

fn probe_seccomp_bpf() -> CapabilitySupport {
    let mut action: u32 = libc::SECCOMP_RET_ERRNO;
    // SAFETY: `SECCOMP_GET_ACTION_AVAIL` is a read-only capability query over a valid `u32`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_GET_ACTION_AVAIL,
            0usize,
            (&raw mut action).cast::<libc::c_void>(),
        )
    };
    if rc == 0 {
        CapabilitySupport::Supported
    } else {
        CapabilitySupport::Unavailable(format!(
            "seccomp-bpf unavailable: {}",
            std::io::Error::last_os_error()
        ))
    }
}

fn probe_cgroup_v2() -> CapabilitySupport {
    if !Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        return CapabilitySupport::Unavailable(
            "cgroup v2 unified hierarchy not mounted at /sys/fs/cgroup".to_owned(),
        );
    }

    // SAFETY: `geteuid()` is always safe to call.
    let uid = unsafe { libc::geteuid() };
    let user_service_dir = PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service"
    ));

    let current_rel = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|raw| {
            raw.lines()
                .find_map(|line| line.strip_prefix("0::"))
                .map(|rel| rel.trim_start_matches('/').to_owned())
        });

    let candidates = [
        current_rel.map(|rel| PathBuf::from("/sys/fs/cgroup").join(rel)),
        Some(user_service_dir),
    ];

    for cand in candidates.into_iter().flatten() {
        if cand.is_dir()
            && let Ok(c_path) = CString::new(cand.as_os_str().as_bytes())
        {
            // SAFETY: `c_path` is a valid NUL-terminated path checking write permission only.
            if unsafe { libc::access(c_path.as_ptr(), libc::W_OK) } == 0 {
                return CapabilitySupport::Supported;
            }
        }
    }

    CapabilitySupport::Unavailable(
        "user-delegated cgroup v2 slice is not writable without privilege".to_owned(),
    )
}

fn probe_pidfd() -> CapabilitySupport {
    let self_pid = std::process::id();
    // SAFETY: `SYS_pidfd_open` opens a temporary pidfd for the current process, closed immediately.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_pidfd_open,
            self_pid as libc::pid_t,
            0 as libc::c_uint,
        )
    };
    if fd >= 0 {
        // SAFETY: `fd` was just returned by `SYS_pidfd_open`.
        unsafe { libc::close(fd as i32) };
        CapabilitySupport::Supported
    } else {
        CapabilitySupport::Partial(format!(
            "setpgid available; pidfd_open unavailable: {}",
            std::io::Error::last_os_error()
        ))
    }
}
