use super::*;

pub(super) fn prepare_sandbox_state(
    policy: &SandboxPolicy,
    plan: &SandboxPlan,
    program: &OsStr,
    cwd: Option<&Path>,
    initial_primitive: &str,
) -> Result<PreparedSandboxState, SandboxError> {
    let mut applied_primitives = vec![initial_primitive.to_owned()];
    let mut degraded_reasons = plan.missing_requirements.clone();

    let apply_confinement = matches!(
        policy.level,
        SandboxLevel::Restricted | SandboxLevel::Strict
    );

    let landlock_abi = if apply_confinement {
        plan.capabilities.landlock_abi
    } else {
        None
    };

    let prepared_rules = if let Some(abi) = landlock_abi {
        build_landlock_rules(policy, program, cwd, abi)?
    } else {
        Vec::new()
    };

    let handled_fs = if let Some(abi) = landlock_abi {
        handled_fs_for_abi(abi)
    } else {
        0
    };
    let handled_net = if let Some(abi) = landlock_abi
        && abi >= 4
        && matches!(policy.network_mode, NetworkMode::Disabled)
    {
        LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
    } else {
        0
    };

    if landlock_abi.is_some() && handled_fs != 0 {
        applied_primitives.push("landlock_fs".to_owned());
    }
    if handled_net != 0 {
        applied_primitives.push("landlock_net".to_owned());
    }

    let use_unshare_net = apply_confinement
        && plan.capabilities.network_namespace.is_supported()
        && matches!(
            policy.network_mode,
            NetworkMode::Disabled | NetworkMode::LoopbackOnly
        );
    let bring_up_loopback =
        use_unshare_net && matches!(policy.network_mode, NetworkMode::LoopbackOnly);
    if use_unshare_net {
        applied_primitives.push("unshare_netns".to_owned());
    }

    let prepared_seccomp = if apply_confinement && plan.capabilities.seccomp_bpf.is_supported() {
        let block_ip_sockets = matches!(policy.network_mode, NetworkMode::Disabled);
        if policy.seccomp_block_dangerous || block_ip_sockets {
            if let Some(filter) =
                build_seccomp_filter(policy.seccomp_block_dangerous, block_ip_sockets)
            {
                applied_primitives.push("seccomp_bpf".to_owned());
                if block_ip_sockets {
                    applied_primitives.push("seccomp_net_disable".to_owned());
                }
                Some(filter)
            } else {
                degraded_reasons.push("seccomp_bpf_unsupported_arch".to_owned());
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let apply_rlimits = policy.level != SandboxLevel::Off;
    let max_nofile = apply_rlimits.then_some(policy.max_open_files).flatten();
    let max_as = apply_rlimits.then_some(policy.max_memory_bytes).flatten();
    let max_nproc = apply_rlimits.then_some(policy.max_processes).flatten();
    if max_nofile.is_some() {
        applied_primitives.push("rlimit_nofile".to_owned());
    }
    if max_as.is_some() {
        applied_primitives.push("rlimit_as".to_owned());
    }
    if max_nproc.is_some() {
        applied_primitives.push("rlimit_nproc".to_owned());
    }

    Ok(PreparedSandboxState {
        landlock_abi,
        prepared_rules,
        handled_fs,
        handled_net,
        use_unshare_net,
        bring_up_loopback,
        prepared_seccomp,
        max_nofile,
        max_as,
        max_nproc,
        applied_primitives,
        degraded_reasons,
    })
}

/// Applies pre-built Linux rlimits, network namespace, `PR_SET_NO_NEW_PRIVS`, Landlock, and
/// seccomp-bpf inside the forked child prior to `exec`. Must remain async-signal-safe.
pub(super) fn apply_prepared_sandbox_in_child(state: &PreparedSandboxState) -> io::Result<()> {
    if let Some(limit) = state.max_nofile {
        apply_rlimit(libc::RLIMIT_NOFILE, limit)?;
    }
    if let Some(limit) = state.max_as {
        apply_rlimit(libc::RLIMIT_AS, limit)?;
    }
    if let Some(limit) = state.max_nproc {
        apply_rlimit(libc::RLIMIT_NPROC, limit)?;
    }

    if state.use_unshare_net {
        // SAFETY: `unshare(CLONE_NEWUSER | CLONE_NEWNET)` is an async-signal-safe syscall in
        // the newly forked single-threaded child before `exec`.
        if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if state.bring_up_loopback {
            bring_up_lo_interface()?;
        }
    }

    if (state.landlock_abi.is_some() || state.prepared_seccomp.is_some())
        // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, ...)` is async-signal-safe.
        && unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
    {
        return Err(io::Error::last_os_error());
    }

    if let Some(abi) = state.landlock_abi {
        apply_landlock_ruleset(
            abi,
            state.handled_fs,
            state.handled_net,
            &state.prepared_rules,
        )?;
    }

    if let Some(seccomp) = &state.prepared_seccomp {
        apply_seccomp_filter(seccomp)?;
    }

    Ok(())
}

fn handled_fs_for_abi(abi: u32) -> u64 {
    let v1 = (1u64 << 13) - 1;
    let v2 = v1 | LANDLOCK_ACCESS_FS_REFER;
    let v3 = v2 | LANDLOCK_ACCESS_FS_TRUNCATE;
    match abi {
        0 => 0,
        1 => v1,
        2 => v2,
        _ => v3,
    }
}

fn build_landlock_rules(
    policy: &SandboxPolicy,
    program: &OsStr,
    cwd: Option<&Path>,
    abi: u32,
) -> Result<Vec<PreparedLandlockRule>, SandboxError> {
    let handled = handled_fs_for_abi(abi);
    let read_mask = LANDLOCK_FS_READ_ALL & handled;
    let write_mask = LANDLOCK_FS_WRITE_ALL & handled;

    let mut merged: BTreeMap<PathBuf, u64> = BTreeMap::new();
    let mut add_path = |p: &Path, mask: u64| {
        if std::fs::symlink_metadata(p).is_ok() {
            merged
                .entry(p.to_path_buf())
                .and_modify(|m| *m |= mask)
                .or_insert(mask);
            if let Ok(canon) = std::fs::canonicalize(p)
                && canon != p
            {
                merged
                    .entry(canon)
                    .and_modify(|m| *m |= mask)
                    .or_insert(mask);
            }
        }
    };

    if policy.include_system_read_paths {
        for sys_path in SYSTEM_READ_PATHS {
            add_path(Path::new(sys_path), read_mask);
        }
        for dev_path in SYSTEM_DEV_RW_PATHS {
            add_path(Path::new(dev_path), write_mask);
        }
        // Allow executing the target binary itself when invoked by explicit path outside `/usr`.
        let prog_path = Path::new(program);
        if prog_path.components().count() > 1 {
            let full = if prog_path.is_absolute() {
                prog_path.to_path_buf()
            } else if let Some(dir) = cwd {
                dir.join(prog_path)
            } else {
                prog_path.to_path_buf()
            };
            add_path(&full, read_mask);
        }
    }

    for p in &policy.readable_paths {
        add_path(p, read_mask);
    }
    for p in &policy.writable_paths {
        add_path(p, write_mask);
    }

    let mut rules = Vec::with_capacity(merged.len());
    for (path, access) in merged {
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            SandboxError::InvalidPolicy(format!("path contains NUL byte: {}", path.display()))
        })?;
        rules.push(PreparedLandlockRule { c_path, access });
    }
    Ok(rules)
}

fn apply_rlimit(resource: libc::__rlimit_resource_t, limit: u64) -> std::io::Result<()> {
    let rlim = libc::rlimit {
        rlim_cur: limit as libc::rlim_t,
        rlim_max: limit as libc::rlim_t,
    };
    // SAFETY: `rlim` is a valid stack-allocated `libc::rlimit`.
    if unsafe { libc::setrlimit(resource, &raw const rlim) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn apply_landlock_ruleset(
    abi: u32,
    handled_fs: u64,
    handled_net: u64,
    rules: &[PreparedLandlockRule],
) -> std::io::Result<()> {
    let attr = LandlockRulesetAttr {
        handled_access_fs: handled_fs,
        handled_access_net: handled_net,
    };
    let attr_size = if abi >= 4 {
        std::mem::size_of::<LandlockRulesetAttr>()
    } else {
        std::mem::size_of::<u64>()
    };
    // SAFETY: `attr` is valid for `attr_size` bytes matching Landlock kernel UAPI.
    let ruleset_fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            (&raw const attr).cast::<libc::c_void>(),
            attr_size,
            0 as libc::c_uint,
        )
    };
    if ruleset_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let ruleset_fd = ruleset_fd as i32;

    for rule in rules {
        // SAFETY: `rule.c_path` is a pre-allocated NUL-terminated path.
        let path_fd = unsafe { libc::open(rule.c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if path_fd < 0 {
            continue;
        }

        // SAFETY: `stat_buf` is zero-initialized stack storage for `fstat`.
        let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `path_fd` is an open `O_PATH` file descriptor.
        if unsafe { libc::fstat(path_fd, &raw mut stat_buf) } != 0 {
            // SAFETY: `path_fd` is open.
            unsafe { libc::close(path_fd) };
            // SAFETY: `ruleset_fd` is open.
            unsafe { libc::close(ruleset_fd) };
            return Err(std::io::Error::last_os_error());
        }

        let is_dir = (stat_buf.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        let allowed_access = if is_dir {
            rule.access & handled_fs
        } else {
            let file_mask = if (rule.access & LANDLOCK_ACCESS_FS_WRITE_FILE) != 0 {
                LANDLOCK_FS_FILE_WRITE
            } else {
                LANDLOCK_FS_FILE_READ
            };
            rule.access & file_mask & handled_fs
        };

        if allowed_access != 0 {
            let path_attr = LandlockPathBeneathAttr {
                allowed_access,
                parent_fd: path_fd,
            };
            // SAFETY: `ruleset_fd` and `path_attr` are valid per Linux Landlock UAPI.
            let add_rc = unsafe {
                libc::syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH,
                    (&raw const path_attr).cast::<libc::c_void>(),
                    0 as libc::c_uint,
                )
            };
            if add_rc != 0 {
                let err = std::io::Error::last_os_error();
                // SAFETY: `path_fd` and `ruleset_fd` are open.
                unsafe {
                    libc::close(path_fd);
                    libc::close(ruleset_fd);
                }
                return Err(err);
            }
        }

        // SAFETY: `path_fd` is open.
        unsafe { libc::close(path_fd) };
    }

    // SAFETY: `ruleset_fd` is a valid Landlock ruleset descriptor and `PR_SET_NO_NEW_PRIVS` is set.
    let rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0 as libc::c_uint) };
    let saved_err = std::io::Error::last_os_error();
    // SAFETY: `ruleset_fd` is open.
    unsafe { libc::close(ruleset_fd) };
    if rc != 0 {
        return Err(saved_err);
    }
    Ok(())
}

fn bring_up_lo_interface() -> std::io::Result<()> {
    // SAFETY: Opening an AF_INET SOCK_DGRAM socket inside the newly unshared netns.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `ifreq` is zero-initialized and populated with `"lo\0"`.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    ifr.ifr_name[0] = b'l' as libc::c_char;
    ifr.ifr_name[1] = b'o' as libc::c_char;
    // SAFETY: `ifr_ifru.ifru_flags` is valid for `SIOCGIFFLAGS` / `SIOCSIFFLAGS`.
    let rc = unsafe {
        if libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &raw mut ifr) != 0 {
            -1
        } else {
            ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &raw mut ifr)
        }
    };
    let err = std::io::Error::last_os_error();
    // SAFETY: `sock` is an open socket FD.
    unsafe { libc::close(sock) };
    if rc != 0 {
        return Err(err);
    }
    Ok(())
}

fn build_seccomp_filter(block_dangerous: bool, block_ip_sockets: bool) -> Option<PreparedSeccomp> {
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86"
    )))]
    {
        let _ = (block_dangerous, block_ip_sockets);
        return None;
    }

    #[cfg(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86"
    ))]
    {
        let ret_allow = SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ALLOW,
        };
        let ret_eperm = SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32),
        };
        let ret_kill = SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_KILL_PROCESS,
        };

        let mut filters = Vec::new();
        // 1. Verify syscall ABI architecture matches host arch.
        filters.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: SECCOMP_DATA_ARCH_OFFSET,
        });
        filters.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 1,
            jf: 0,
            k: AUDIT_ARCH_CURRENT,
        });
        filters.push(ret_kill);

        // 2. If IP sockets are disabled, inspect `SYS_socket` arg0 (`domain`).
        if block_ip_sockets {
            filters.push(SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: SECCOMP_DATA_NR_OFFSET,
            });
            // If nr == SYS_socket, check domain; else skip the 9 domain-check instructions.
            filters.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 0,
                jf: 9,
                k: libc::SYS_socket as u32,
            });
            filters.push(SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: SECCOMP_DATA_ARG0_OFFSET,
            });
            filters.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 4,
                jf: 0,
                k: libc::AF_INET as u32,
            });
            filters.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 3,
                jf: 0,
                k: libc::AF_INET6 as u32,
            });
            filters.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 2,
                jf: 0,
                k: libc::AF_NETLINK as u32,
            });
            filters.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 1,
                jf: 0,
                k: libc::AF_PACKET as u32,
            });
            filters.push(ret_allow);
            filters.push(ret_eperm);
            // Make sure if nr != SYS_socket we land AFTER `ret_eperm`!
            // Let's verify count from the `nr == SYS_socket` instruction:
            // +0: ld arg0
            // +1: jeq AF_INET (jt=4 -> +6 ret_eperm)
            // +2: jeq AF_INET6 (jt=3 -> +6 ret_eperm)
            // +3: jeq AF_NETLINK (jt=2 -> +6 ret_eperm)
            // +4: jeq AF_PACKET (jt=1 -> +6 ret_eperm)
            // +5: ret_allow
            // +6: ret_eperm
            // So `jf` on `nr == SYS_socket` should skip 7 instructions! Let's fix `jf: 7`.
            let len = filters.len();
            filters[len - 8].jf = 7;
        }

        // 3. Block dangerous privilege/kernel/tracing syscalls.
        if block_dangerous {
            filters.push(SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: SECCOMP_DATA_NR_OFFSET,
            });
            let denied: &[libc::c_long] = &[
                libc::SYS_ptrace,
                libc::SYS_mount,
                libc::SYS_umount2,
                libc::SYS_pivot_root,
                libc::SYS_kexec_load,
                libc::SYS_init_module,
                libc::SYS_finit_module,
                libc::SYS_delete_module,
                libc::SYS_bpf,
                libc::SYS_keyctl,
                libc::SYS_add_key,
                libc::SYS_request_key,
                libc::SYS_perf_event_open,
                libc::SYS_unshare,
                libc::SYS_setns,
            ];
            let total = denied.len();
            for (idx, &nr) in denied.iter().enumerate() {
                let jump_to_eperm = (total - idx) as u8;
                filters.push(SockFilter {
                    code: BPF_JMP_JEQ_K,
                    jt: jump_to_eperm,
                    jf: 0,
                    k: nr as u32,
                });
            }
            filters.push(ret_allow);
            filters.push(ret_eperm);
        } else {
            filters.push(ret_allow);
        }

        Some(PreparedSeccomp { filters })
    }
}

fn apply_seccomp_filter(seccomp: &PreparedSeccomp) -> std::io::Result<()> {
    let prog = SockFprog {
        len: u16::try_from(seccomp.filters.len()).unwrap_or(u16::MAX),
        filter: seccomp.filters.as_ptr(),
    };
    // SAFETY: `prog` points to a pre-allocated static-layout BPF filter program and
    // `PR_SET_NO_NEW_PRIVS` was already enabled above.
    if unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &raw const prog,
            0,
            0,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
