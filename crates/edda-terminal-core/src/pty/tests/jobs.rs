use super::*;

#[cfg(unix)]
#[test]
fn device_queries_work_in_raw_mode_and_stop_after_echo_returns() {
    let (wake, _) = async_channel::bounded(1);
    let command = r#"stty raw -echo; printf '\033[c'; dd bs=1 count=16 2>/dev/null | od -An -tu1; stty sane; printf '\033[c\033[c\033[cREADY'; read line; printf 'done:%s' "$line""#;
    let session = PtySession::spawn_with_shell_integration(
        &std::env::temp_dir(),
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        crate::pty::ShellOptions {
            shell_override: None,
            command: Some(("/bin/sh", &["-c".into(), command.into()])),
            extra_env: &[],
            shell_integration: false,
            wsl_cwd: None,
        },
        wake,
    )
    .unwrap();
    let wait = |marker: &str| {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let text = session.recent_plain_text(24);
            if text.contains(marker) {
                return text;
            }
            assert!(Instant::now() < deadline, "missing {marker}: {text:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    assert!(wait("READY").contains("27"));
    session.write_input(b"ok\n");
    assert!(!wait("done:ok").contains("62;"));
}

#[cfg(unix)]
#[test]
fn direct_command_without_children_is_a_running_job() {
    let (wake, _) = async_channel::bounded(1);
    let session = PtySession::spawn_with_shell_integration(
        &std::env::temp_dir(),
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        crate::pty::ShellOptions {
            shell_override: None,
            command: Some(("/bin/sleep", &["10".into()])),
            extra_env: &[],
            shell_integration: false,
            wsl_cwd: None,
        },
        wake,
    )
    .unwrap();
    assert!(session.has_running_job_with(edda_platform::has_child_process));
}

#[cfg(target_os = "linux")]
#[test]
fn retained_local_pane_reaps_shell_and_rejects_input() {
    let (wake, _) = async_channel::bounded(1);
    let session = PtySession::spawn_with_shell_integration(
        &std::env::temp_dir(),
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        crate::pty::ShellOptions {
            shell_override: None,
            command: Some(("/bin/sh", &["-c".into(), "exit 0".into()])),
            extra_env: &[],
            shell_integration: false,
            wsl_cwd: None,
        },
        wake,
    )
    .unwrap();
    let pid = session.shell_pid.unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !session.is_exited() || std::path::Path::new(&format!("/proc/{pid}")).exists() {
        assert!(Instant::now() < deadline, "local child not reaped");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!session.has_running_job_with(edda_platform::has_child_process));
    assert!(session.try_write_input(b"lost").is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn foreground_command_changes_without_replacing_the_directory() {
    let (wake, _) = async_channel::bounded(1);
    let shell = if std::path::Path::new("/usr/bin/zsh").exists() {
        "/usr/bin/zsh"
    } else {
        "/bin/sh"
    };
    let session = PtySession::spawn_with_shell_integration(
        &std::env::temp_dir(),
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        crate::pty::ShellOptions {
            shell_override: None,
            command: Some((shell, &["-f".into(), "-i".into()])),
            extra_env: &[],
            shell_integration: false,
            wsl_cwd: None,
        },
        wake,
    )
    .unwrap();
    let pid = session.shell_pid.unwrap();
    let wait = |condition: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !condition() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for shell job control"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    session.write_input(b"sleep 6 &\r");
    wait(&|| edda_platform::has_child_process(pid));
    assert!(linux_foreground_child(pid).is_none());
    let before = session.snapshot();
    assert_eq!(
        before.cwd.as_ref().unwrap().path,
        std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .to_string_lossy()
    );
    session.write_input(b"sleep 5\r");
    wait(&|| linux_foreground_child(pid).is_some_and(|(name, _)| name == "sleep"));
    let running = session.snapshot();
    assert_eq!(running.title, before.title);
    assert_eq!(running.cwd, before.cwd);
    session.write_input(b"\x03");
    wait(&|| linux_foreground_child(pid).is_none());
    assert!(edda_platform::has_child_process(pid));

    // Populate the cwd cache as the user types, then submit a fast shell built-in.
    session.write_input(b"cd /");
    let _ = session.snapshot();
    session.write_input(b"\r");
    wait(&|| edda_platform::process_cwd(pid).as_deref() == Some(std::path::Path::new("/")));
    assert_eq!(session.snapshot().title, "/");
}

#[test]
fn interactive_shell_round_trips_input_through_native_pty() {
    // Expansion makes it impossible for local echo alone to pass this check.
    #[cfg(windows)]
    let (shell, args, input) = (
        "cmd.exe",
        vec!["/D".into(), "/Q".into()],
        "echo EDDA_%EDDA_TEST_VALUE%\r",
    );
    #[cfg(target_os = "macos")]
    let (shell, args, input) = (
        "/bin/zsh",
        vec!["-f".into(), "-i".into()],
        "echo EDDA_$EDDA_TEST_VALUE\r",
    );
    #[cfg(not(any(windows, target_os = "macos")))]
    let (shell, args, input) = ("/bin/sh", vec!["-i".into()], "echo EDDA_$EDDA_TEST_VALUE\r");
    let (wake, _rx) = async_channel::bounded(1);
    let session = PtySession::spawn_with_shell_integration(
        &std::env::temp_dir(),
        crate::pty::TerminalSize {
            cols: 100,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        crate::pty::ShellOptions {
            shell_override: None,
            command: Some((shell, &args)),
            extra_env: &[("EDDA_TEST_VALUE", "PTY_OK")],
            shell_integration: false,
            wsl_cwd: None,
        },
        wake,
    )
    .unwrap();
    session.write_input(input.as_bytes());
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let text = session.recent_plain_text(24);
        if text.contains("EDDA_PTY_OK") {
            session.write_input(b"exit\r");
            break;
        }
        assert!(Instant::now() < deadline, "no reply from {shell}: {text:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}
