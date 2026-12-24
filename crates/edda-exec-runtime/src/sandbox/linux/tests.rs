use super::*;
use crate::sandbox::ExecutionSandbox;
use std::ffi::OsString;
use std::net::TcpListener;
use std::sync::atomic::{AtomicU64, Ordering};

fn fresh_temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "edda-linux-sandbox-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn find_python_or_sh() -> Option<(&'static str, bool)> {
    if Path::new("/usr/bin/python3").exists() {
        Some(("/usr/bin/python3", true))
    } else if Path::new("/bin/sh").exists() {
        Some(("/bin/sh", false))
    } else {
        None
    }
}

#[test]
fn probes_linux_capabilities_honestly() {
    let sb = ExecutionSandbox::new("edda");
    let caps = sb.probe_capabilities();
    eprintln!(
        "probed_host_sandbox_capabilities={}",
        crate::sandbox::sandbox_capabilities_summary(&caps)
    );
    assert_eq!(caps.os, "linux");
    assert!(!caps.retroactive_isolation_possible);
    assert!(caps.no_new_privs.is_supported());
    assert!(caps.process_group_pidfd.is_usable());
    assert!(caps.wsl_guest_isolation.detail().is_some());
}

#[test]
fn strict_refuses_launch_when_required_primitive_unavailable() {
    let root = fresh_temp_dir("strict-refuse");
    let sb = ExecutionSandbox::new("edda");
    let caps = sb.probe_capabilities();

    let true_cmd = SandboxCommand {
        program: OsStr::new("/bin/true"),
        args: &[],
        cwd: Some(&root),
        env_clear: true,
        envs: &[],
    };

    // 1. WSL guest target must always refuse in Strict mode.
    let wsl_policy = SandboxPolicy {
        target_is_wsl_guest: true,
        ..SandboxPolicy::strict_offline_workspace(root.clone())
    };
    let err = sb.spawn_command(None, &wsl_policy, &true_cmd).unwrap_err();
    assert!(matches!(
        err,
        SandboxError::StrictRequirementsUnavailable { .. }
    ));

    // 2. When unprivileged CLONE_NEWNET is blocked on this kernel/container, requiring
    //    network namespace in Strict mode MUST refuse launch cleanly.
    if !caps.network_namespace.is_supported() {
        let mut netns_policy = SandboxPolicy::strict_offline_workspace(root.clone());
        netns_policy.require_network_namespace = true;
        let err2 = sb
            .spawn_command(None, &netns_policy, &true_cmd)
            .unwrap_err();
        assert!(matches!(
            err2,
            SandboxError::StrictRequirementsUnavailable { .. }
        ));

        let loop_policy = SandboxPolicy {
            level: SandboxLevel::Strict,
            network_mode: NetworkMode::LoopbackOnly,
            readable_paths: vec![root.clone()],
            writable_paths: vec![root.clone()],
            ..SandboxPolicy::default()
        };
        let err3 = sb.spawn_command(None, &loop_policy, &true_cmd).unwrap_err();
        assert!(matches!(
            err3,
            SandboxError::StrictRequirementsUnavailable { .. }
        ));
    }

    // 3. Strict with require_net_enforcement=true and BrokeredEndpoints (Cooperative only)
    //    MUST refuse launch, whereas Restricted allows launch with Cooperative coverage.
    let brokered_strict = SandboxPolicy {
        level: SandboxLevel::Strict,
        network_mode: NetworkMode::BrokeredEndpoints {
            allow_loopback: true,
            allowed_endpoints: Vec::new(),
        },
        readable_paths: vec![root.clone()],
        writable_paths: vec![root.clone()],
        require_net_enforcement: true,
        ..SandboxPolicy::default()
    };
    let err_brokered = sb
        .spawn_command(None, &brokered_strict, &true_cmd)
        .unwrap_err();
    assert!(matches!(
        err_brokered,
        SandboxError::StrictRequirementsUnavailable { .. }
    ));

    let mut brokered_netns = brokered_strict.clone();
    brokered_netns.require_net_enforcement = false;
    brokered_netns.require_network_namespace = true;
    let plan_brokered_netns = sb.evaluate_policy(&brokered_netns);
    assert!(!plan_brokered_netns.can_launch);

    let mut brokered_restricted = brokered_strict;
    brokered_restricted.level = SandboxLevel::Restricted;
    let plan_restricted = sb.evaluate_policy(&brokered_restricted);
    assert!(plan_restricted.can_launch);
    assert_eq!(
        plan_restricted
            .projected_coverage
            .get(CoverageDomain::Network),
        ExecutionCoverage::Cooperative
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn disposable_child_enforces_positive_and_negative_fs_and_offline_network_restrictions() {
    let sb = ExecutionSandbox::new("edda");
    let caps = sb.probe_capabilities();
    if !caps.landlock.is_supported() || !caps.seccomp_bpf.is_supported() {
        return;
    }
    let Some((prog, has_python)) = find_python_or_sh() else {
        return;
    };

    let root = fresh_temp_dir("enforce");
    let allowed_dir = root.join("allowed");
    let readonly_dir = root.join("readonly");
    let forbidden_dir = root.join("forbidden");
    std::fs::create_dir_all(&allowed_dir).unwrap();
    std::fs::create_dir_all(&readonly_dir).unwrap();
    std::fs::create_dir_all(&forbidden_dir).unwrap();
    std::fs::write(readonly_dir.join("ro.txt"), b"readonly-ok").unwrap();
    std::fs::write(forbidden_dir.join("secret.txt"), b"top-secret").unwrap();

    // Offline local listener on 127.0.0.1 to prove Disabled sandbox blocks even loopback
    // TCP sockets at the kernel level!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let mut policy = SandboxPolicy::strict_offline_workspace(allowed_dir.clone());
    policy.readable_paths.push(readonly_dir.clone());

    let allowed_file = allowed_dir.join("written.txt");
    let ro_file = readonly_dir.join("ro.txt");
    let forbidden_file = forbidden_dir.join("secret.txt");

    if has_python {
        let script = format!(
            concat!(
                "import socket, sys\n",
                "# 1. Positive write in allowed workspace\n",
                "with open({allowed:?}, 'w') as f: f.write('ok')\n",
                "# 2. Positive read in read-only path\n",
                "assert open({ro:?}).read() == 'readonly-ok'\n",
                "# 3. Negative write in read-only path\n",
                "try:\n",
                "    open({ro:?}, 'a').write('x')\n",
                "    sys.exit(10)\n",
                "except PermissionError: pass\n",
                "# 4. Negative read in forbidden sibling path\n",
                "try:\n",
                "    open({forbidden:?}).read()\n",
                "    sys.exit(11)\n",
                "except PermissionError: pass\n",
                "# 5. Negative network connect in Disabled mode\n",
                "try:\n",
                "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
                "    s.connect(('127.0.0.1', {port}))\n",
                "    sys.exit(12)\n",
                "except PermissionError: pass\n",
                "except OSError: pass\n",
                "print('ALL_SANDBOX_CHECKS_PASSED')\n",
            ),
            allowed = allowed_file.to_string_lossy(),
            ro = ro_file.to_string_lossy(),
            forbidden = forbidden_file.to_string_lossy(),
            port = port,
        );
        let args = vec![OsString::from("-c"), OsString::from(script)];
        let cmd = SandboxCommand {
            program: OsStr::new(prog),
            args: &args,
            cwd: Some(&allowed_dir),
            env_clear: true,
            envs: &[],
        };
        let spawned = sb.spawn_command(None, &policy, &cmd).unwrap();
        let child_pid = spawned.child.id();
        // Verify child has its own process group (`pgid == pid`).
        // SAFETY: `getpgid` with valid child PID.
        let pgid = unsafe { libc::getpgid(child_pid as libc::pid_t) };
        assert_eq!(pgid, child_pid as libc::pid_t);

        let output = spawned.child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "sandboxed child failed (status={}): stdout={}, stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("ALL_SANDBOX_CHECKS_PASSED"));
        assert_eq!(std::fs::read_to_string(&allowed_file).unwrap(), "ok");
    } else {
        let script = format!(
            "echo ok > '{}' && cat '{}' >/dev/null && ! cat '{}' 2>/dev/null",
            allowed_file.display(),
            ro_file.display(),
            forbidden_file.display()
        );
        let args = vec![OsString::from("-c"), OsString::from(script)];
        let cmd = SandboxCommand {
            program: OsStr::new(prog),
            args: &args,
            cwd: Some(&allowed_dir),
            env_clear: true,
            envs: &[],
        };
        let spawned = sb.spawn_command(None, &policy, &cmd).unwrap();
        let output = spawned.child.wait_with_output().unwrap();
        assert!(output.status.success());
        assert_eq!(std::fs::read_to_string(&allowed_file).unwrap().trim(), "ok");
    }

    drop(listener);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn pty_spawn_enforces_strict_landlock_resize_signals_and_brokered_net() {
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};

    let sb = ExecutionSandbox::new("edda");
    let caps = sb.probe_capabilities();
    let root = fresh_temp_dir("pty-enforce");
    let allowed_dir = root.join("allowed");
    let forbidden_dir = root.join("forbidden");
    std::fs::create_dir_all(&allowed_dir).unwrap();
    std::fs::create_dir_all(&forbidden_dir).unwrap();
    std::fs::write(forbidden_dir.join("secret.txt"), b"top-secret").unwrap();

    // 1. Observe mode spawns interactive PTY without Landlock/seccomp, scrubs adapter env.
    let obs_policy = SandboxPolicy {
        level: SandboxLevel::Observe,
        ..SandboxPolicy::default()
    };
    let obs_plan = sb.evaluate_policy(&obs_policy);
    assert!(obs_plan.can_launch);
    let obs_args = vec![
        OsString::from("-c"),
        OsString::from("stty size && echo TOKEN=$EDDA_ADAPTER_TOKEN"),
    ];
    let obs_envs = vec![(
        OsString::from("EDDA_ADAPTER_TOKEN"),
        OsString::from("leaked-token"),
    )];
    let obs_cmd = SandboxCommand {
        program: OsStr::new("/bin/sh"),
        args: &obs_args,
        cwd: Some(&allowed_dir),
        env_clear: false,
        envs: &obs_envs,
    };
    let mut obs_spawned = spawn_pty_command(
        &obs_policy,
        &obs_plan,
        &obs_cmd,
        PtyInitialSize {
            cols: 92,
            rows: 31,
            pixel_width: 736,
            pixel_height: 496,
        },
        &["EDDA_ADAPTER_TOKEN".to_owned()],
        None,
    )
    .unwrap();
    assert!(
        !obs_spawned
            .applied_primitives
            .iter()
            .any(|p| p == "landlock_fs")
    );
    // Verify scrub_env_keys overrides both parent env and command.envs.
    let mut obs_reader = obs_spawned.master.try_clone_reader().unwrap();
    let mut obs_out = String::new();
    let _ = obs_reader.read_to_string(&mut obs_out);
    let _ = obs_spawned.child.wait();
    assert!(obs_out.contains("31 92"), "stty size output: {obs_out:?}");
    assert!(
        !obs_out.contains("leaked-token") && obs_out.contains("TOKEN="),
        "scrub_env_keys must strip EDDA_ADAPTER_TOKEN even when supplied in command.envs: {obs_out:?}"
    );

    // 2. Restricted + BrokeredEndpoints starts LocalBrokerProxy and injects EDDA_NET_BROKER.
    let broker_policy = SandboxPolicy {
        level: SandboxLevel::Restricted,
        network_mode: NetworkMode::BrokeredEndpoints {
            allow_loopback: true,
            allowed_endpoints: Vec::new(),
        },
        readable_paths: vec![allowed_dir.clone()],
        writable_paths: vec![allowed_dir.clone()],
        ..SandboxPolicy::default()
    };
    let broker_plan = sb.evaluate_policy(&broker_policy);
    assert!(broker_plan.can_launch);
    let br_args = vec![
        OsString::from("-c"),
        OsString::from("echo BROKER=$EDDA_NET_BROKER"),
    ];
    let br_cmd = SandboxCommand {
        program: OsStr::new("/bin/sh"),
        args: &br_args,
        cwd: Some(&allowed_dir),
        env_clear: true,
        envs: &[],
    };
    let mut br_spawned = spawn_pty_command(
        &broker_policy,
        &broker_plan,
        &br_cmd,
        PtyInitialSize {
            cols: 80,
            rows: 24,
            pixel_width: 640,
            pixel_height: 384,
        },
        &[],
        None,
    )
    .unwrap();
    let broker_addr = br_spawned.broker_addr.expect("broker proxy should start");
    assert!(br_spawned.broker_proxy.is_some());
    let mut br_reader = br_spawned.master.try_clone_reader().unwrap();
    let mut br_out = String::new();
    let _ = br_reader.read_to_string(&mut br_out);
    let _ = br_spawned.child.wait();
    assert!(
        br_out.contains(&format!("BROKER=tcp://{broker_addr}")),
        "broker output: {br_out:?}"
    );
    // Dropping `br_spawned` shuts down the LocalBrokerProxy listener cleanly.
    drop(br_spawned);
    assert!(
        std::net::TcpStream::connect_timeout(&broker_addr, Duration::from_millis(200)).is_err()
    );

    // 3. Strict PTY with Landlock + seccomp enforces FS boundaries, resize, and SIGINT.
    if caps.landlock.is_supported() && caps.seccomp_bpf.is_supported() {
        let strict_policy = SandboxPolicy::strict_offline_workspace(allowed_dir.clone());
        let strict_plan = sb.evaluate_policy(&strict_policy);
        assert!(strict_plan.can_launch);

        let args = vec![OsString::from("-i")];
        let path_env = vec![(
            OsString::from("PATH"),
            OsString::from("/usr/local/bin:/usr/bin:/bin"),
        )];
        let cmd = SandboxCommand {
            program: OsStr::new("/bin/sh"),
            args: &args,
            cwd: Some(&allowed_dir),
            env_clear: true,
            envs: &path_env,
        };
        let mut spawned = spawn_pty_command(
            &strict_policy,
            &strict_plan,
            &cmd,
            PtyInitialSize {
                cols: 80,
                rows: 24,
                pixel_width: 640,
                pixel_height: 384,
            },
            &[],
            None,
        )
        .unwrap();
        assert!(
            spawned
                .applied_primitives
                .iter()
                .any(|p| p == "landlock_fs")
        );
        assert!(
            spawned
                .applied_primitives
                .iter()
                .any(|p| p == "seccomp_bpf")
        );

        let mut reader = spawned.master.try_clone_reader().unwrap();
        let mut writer = spawned.master.try_clone_writer().unwrap();

        // Resize master and verify TIOCGWINSZ + interactive execution.
        spawned
            .master
            .resize(PtyInitialSize {
                cols: 111,
                rows: 37,
                pixel_width: 888,
                pixel_height: 592,
            })
            .unwrap();
        assert_eq!(spawned.master.get_size().unwrap().cols, 111);

        let out_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let out_bg = std::sync::Arc::clone(&out_buf);
        let reader_thread = std::thread::spawn(move || {
            let mut tmp = [0u8; 4096];
            while let Ok(n) = reader.read(&mut tmp) {
                if n == 0 {
                    break;
                }
                out_bg.lock().unwrap().extend_from_slice(&tmp[..n]);
            }
        });

        let allowed_file = allowed_dir.join("pty_ok.txt");
        let forbidden_file = forbidden_dir.join("secret.txt");
        let script_cmd = format!(
            "echo ok > '{}' 2>/dev/null; cat '{}' >/dev/null 2>&1 || echo FORBIDDEN_BLOCKED; stty size; exit\n",
            allowed_file.display(),
            forbidden_file.display()
        );
        writer.write_all(script_cmd.as_bytes()).unwrap();
        writer.flush().unwrap();

        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            if spawned.child.try_wait().unwrap().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        drop(writer);
        let status = spawned.child.wait().unwrap();
        let _ = reader_thread.join();
        let captured = String::from_utf8_lossy(&out_buf.lock().unwrap()).into_owned();
        assert!(status.success(), "strict PTY shell failed: {captured:?}");
        assert_eq!(std::fs::read_to_string(&allowed_file).unwrap().trim(), "ok");
        assert!(
            captured.contains("FORBIDDEN_BLOCKED"),
            "forbidden read should fail under Landlock: {captured:?}"
        );
        assert!(
            captured.contains("37 111"),
            "resize should propagate to PTY child: {captured:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}
