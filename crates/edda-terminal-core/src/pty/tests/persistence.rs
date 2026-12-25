use super::*;

#[test]
fn extended_device_queries_work_in_raw_mode_and_stop_after_echo_returns() {
    let (wake, _) = async_channel::bounded(1);
    let command = r#"stty raw -echo; printf '\033[?u\033[?2026$p'; dd bs=1 count=16 2>/dev/null | od -An -tu1; stty sane; printf '\033[?u\033[?2026$p\033[>0qREADY'; read line; printf 'done:%s' "$line""#;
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
    let done = wait("done:ok");
    assert!(!done.contains("$y") && !done.contains("?0u") && !done.contains(">|"));
}

#[test]
fn dropped_daemon_session_falls_back_to_sync_kill_after_writer_broken_pipe() {
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    let (client, srv) = UnixStream::pair().unwrap();
    let writer_stream = Arc::new(Mutex::new(client.try_clone().unwrap()));
    let writer = crate::pty::writer::PtyWriter::for_remote(
        Box::new(edda_daemon::client::DaemonPtyWriter::new(Arc::clone(
            &writer_stream,
        ))),
        async_channel::unbounded().0,
        None,
    )
    .unwrap();

    // Break the remote pipe and trigger a write so writer.failed becomes true.
    drop(srv);
    session_trigger_broken_pipe(&writer);

    let kill_calls = Arc::new(AtomicUsize::new(0));
    let kill_calls_cb = Arc::clone(&kill_calls);
    let session = make_test_daemon_session(
        99,
        writer,
        writer_stream,
        false,
        Arc::new(move |id, _timeout| {
            assert_eq!(id, 99);
            kill_calls_cb.fetch_add(1, Ordering::AcqRel);
        }),
    );
    drop(session);
    assert_eq!(
        kill_calls.load(Ordering::Acquire),
        1,
        "Drop must fall back to kill_pane_sync when writer has failed"
    );

    // mark_killed_on_drop() skips both writer.control and kill_pane_sync.
    let (client2, srv2) = UnixStream::pair().unwrap();
    let writer_stream2 = Arc::new(Mutex::new(client2.try_clone().unwrap()));
    let writer2 = crate::pty::writer::PtyWriter::for_remote(
        Box::new(edda_daemon::client::DaemonPtyWriter::new(Arc::clone(
            &writer_stream2,
        ))),
        async_channel::unbounded().0,
        None,
    )
    .unwrap();
    drop(srv2);
    session_trigger_broken_pipe(&writer2);
    let kill_calls2 = Arc::new(AtomicUsize::new(0));
    let kill_calls2_cb = Arc::clone(&kill_calls2);
    let session2 = make_test_daemon_session(
        100,
        writer2,
        writer_stream2,
        false,
        Arc::new(move |_, _| {
            kill_calls2_cb.fetch_add(1, Ordering::AcqRel);
        }),
    );
    session2.mark_killed_on_drop();
    drop(session2);
    assert_eq!(kill_calls2.load(Ordering::Acquire), 0);
}

fn session_trigger_broken_pipe(writer: &crate::pty::writer::PtyWriter) {
    let _ = writer.input(b"x".as_slice().into());
    let deadline = Instant::now() + Duration::from_secs(2);
    while !writer.take_failure() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for BrokenPipe failure"
        );
        std::thread::sleep(Duration::from_millis(5));
        let _ = writer.input(b"x".as_slice().into());
    }
    // Wait until control() returns false (writer saw failure and set failed flag;
    // take_failure() cleared it, so send one more input on the shut-down socket).
    let _ = writer.input(b"x".as_slice().into());
    let deadline = Instant::now() + Duration::from_secs(2);
    while writer.control(|| {}) {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for writer.control to reject"
        );
        std::thread::sleep(Duration::from_millis(5));
        let _ = writer.input(b"x".as_slice().into());
    }
}

fn make_test_daemon_session(
    id: u64,
    writer: crate::pty::writer::PtyWriter,
    stream: std::sync::Arc<std::sync::Mutex<std::os::unix::net::UnixStream>>,
    detach: bool,
    hook: std::sync::Arc<dyn Fn(u64, Duration) + Send + Sync>,
) -> PtySession {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
    use std::sync::{Arc, Mutex, OnceLock};

    let (wake_tx, _) = async_channel::bounded(1);
    let dirty = Arc::new(AtomicBool::new(false));
    let bell = Arc::new(AtomicBool::new(false));
    let osc52_clipboard = Arc::new(Mutex::new(None));
    let exited = Arc::new(AtomicBool::new(false));
    let timing = Arc::new(Mutex::new(SyncTiming::default()));
    let osc133 = Arc::new(Mutex::new(Osc133State::default()));
    let progress = Arc::new(Mutex::new(None));
    let osc7 = Arc::new(Mutex::new(None));
    let tmux_events = Arc::new(Mutex::new(Vec::new()));
    let has_tmux_events = Arc::new(AtomicBool::new(false));
    let textures = Arc::new(Mutex::new(HashMap::new()));
    let retired_textures = Arc::new(Mutex::new(Vec::new()));
    let has_retired_textures = Arc::new(AtomicBool::new(false));
    let listener = crate::pty::listener::EddaEventListener {
        device: crate::pty::device::Device::new(Default::default(), 80, 24, 640, 384),
        writer: writer.clone(),
        textures: Arc::clone(&textures),
        retired_textures: Arc::clone(&retired_textures),
        has_retired_textures: Arc::clone(&has_retired_textures),
        dirty: Arc::clone(&dirty),
        bell: Arc::clone(&bell),
        replaying: Arc::new(AtomicBool::new(false)),
        osc52_clipboard: Arc::clone(&osc52_clipboard),
        wake_tx: wake_tx.clone(),
        pending_pty_writes: Arc::new(Mutex::new(Vec::new())),
        pending_graphics: Arc::new(Mutex::new(Vec::new())),
    };
    let cw = Crosswords::new(
        make_crosswords_size(80, 24, 640, 384, 8, 16),
        CursorShape::Block,
        listener.clone(),
        WindowId::from(0),
        0,
        100,
    );
    let cached_mode = Arc::new(AtomicU32::new(cw.mode().bits()));
    PtySession {
        turn_monitor: None,
        profile: None,
        title: "test".to_owned(),
        term: Arc::new(Mutex::new(cw)),
        listener,
        cached_mode,
        history_epoch: Arc::new(AtomicU64::new(0)),
        textures,
        retired_textures,
        has_retired_textures,
        dirty,
        bell,
        osc52_clipboard,
        exited,
        timing,
        osc133,
        progress,
        osc7,
        local_host: None,
        tmux_events,
        has_tmux_events,
        tmux_cmd_queue: crate::tmux::TmuxCmdQueue::new(),
        tmux_gateway_sink: OnceLock::new(),
        virtual_parser: None,
        wake_tx,
        writer,
        master: None,
        child: None,
        daemon_handle: Some(crate::pty::session::DaemonHandle {
            id,
            stream,
            detach: Arc::new(AtomicBool::new(detach)),
            killed: Arc::new(AtomicBool::new(false)),
            kill_sync_hook: Some(hook),
        }),
        last_size: (80, 24, 8, 16),
        shell_pid: None,
        direct_command: false,
        wsl_distro: None,
        sandbox_meta: Default::default(),
    }
}
