use super::*;

#[test]
fn mission_control_distinguishes_shell_echo_from_running_commands() {
    let session = small_terminal();
    let now = Instant::now();
    {
        let mut timing = session.timing.lock().unwrap();
        timing.record_output(now - Duration::from_millis(MIN_WORKING_BURST_MS));
        timing.record_output(now);
    }
    let status = |edit| session.live_status_after_edit(None, edit);
    assert!(matches!(status(Some(now)), PaneLiveStatus::Idle));
    assert!(matches!(status(None), PaneLiveStatus::Working { .. }));
    session.feed_output(b"\x1b]133;C\x07");
    assert!(matches!(status(Some(now)), PaneLiveStatus::Working { .. }));
}

#[test]
fn title_uses_confirmed_exit_until_acknowledged() {
    let session = small_terminal();
    let status = |active| session.title_activity(active, PaneActivity::Idle, None, None);
    session.feed_output(b"\x1b]133;D;0\x07");
    assert_eq!(status(false), TitleActivity::Idle);
    session.feed_output(b"\x1b]133;C\x07");
    assert_eq!(status(false), TitleActivity::Working);
    session.feed_output(b"\x1b]133;D;1\x07\x1b]133;A\x07");
    assert_eq!(status(false), TitleActivity::Failed);
    session.acknowledge_attention();
    assert_eq!(status(false), TitleActivity::Idle);
    assert_eq!(session.last_exit_code(), Some(1));
    session.feed_output(b"\x1b]133;C\x07\x1b]133;D;0\x07");
    assert_eq!(status(false), TitleActivity::Done);
    assert_eq!(status(true), TitleActivity::Idle);
    assert_eq!(status(false), TitleActivity::Idle);
}

#[test]
fn agent_composer_stops_sweep_only_when_ready_for_input() {
    let session = small_terminal();
    let stale = session.snapshot();
    let status = || session.title_activity(false, session.activity_state(), None, Some(&stale));
    session.feed_output(b"\x1b]133;C\x07");
    for (header, expected) in [
        ("Working (esc to interrupt)", TitleActivity::Working),
        ("Finished.", TitleActivity::Waiting),
        ("Working (esc to interrupt)", TitleActivity::Working),
    ] {
        session.feed_output(
            format!("\x1b[2J\x1b[H{header}\r\n› Explain this code\r\n  gpt-5 · 84% context left")
                .as_bytes(),
        );
        session.timing.lock().unwrap().last_activity_at =
            Some(Instant::now() - Duration::from_secs(2));
        assert_eq!(status(), expected);
        assert_eq!(
            matches!(
                session.live_status(Some(&stale)),
                PaneLiveStatus::NeedsInput { .. }
            ),
            expected == TitleActivity::Waiting
        );
    }
}

#[test]
fn agent_shortcuts_and_approval_menu_override_lingering_progress() {
    let session = small_terminal();
    session.feed_output(b"\x1b]133;C\x07");
    for (screen, expected) in [
        (
            "Thinking... (esc to cancel)\r\n? for shortcuts",
            TitleActivity::Working,
        ),
        ("? for shortcuts", TitleActivity::Waiting),
        (
            "Yes, allow once\r\nEnter to select / Esc to cancel",
            TitleActivity::Waiting,
        ),
        ("building", TitleActivity::Working),
    ] {
        session.feed_output(format!("\x1b[2J\x1b[H{screen}").as_bytes());
        session.timing.lock().unwrap().last_activity_at =
            Some(Instant::now() - Duration::from_secs(2));
        let snap = session.snapshot();
        assert_eq!(
            detect_needs_input(&snap.lines).is_some(),
            expected == TitleActivity::Waiting
        );
        assert_eq!(
            session.title_activity(
                false,
                session.activity_state(),
                Some(ProgressStatus::Indeterminate),
                Some(&snap)
            ),
            expected
        );
    }
}

#[test]
fn quiet_prompt_stops_sweep_until_output_resumes() {
    let session = small_terminal();
    let status = || session.title_activity(false, PaneActivity::Idle, None, None);
    session.feed_output(b"\x1b]133;C\x07Password:");
    session.timing.lock().unwrap().last_activity_at = Some(Instant::now() - Duration::from_secs(4));
    assert_eq!(status(), TitleActivity::Waiting);
    session.feed_output(b"\r\nworking");
    assert_eq!(status(), TitleActivity::Working);
}

#[test]
fn bracketed_paste_sanitizer_strips_nested_and_start_sequences() {
    use crate::pty::input::sanitize_bracketed_paste_into;

    let cases = [
        ("plain text 123", b"plain text 123".as_slice()),
        ("\x1b[20\x1b[201~1~", b"".as_slice()),
        ("\x1b\x1b[201~", b"\x1b".as_slice()),
        ("\x1b[200~", b"".as_slice()),
        ("\x1b[200\x1b[201~~", b"".as_slice()),
        (
            "before\x1b[20\x1b[201~1~after\x1b[200~ok",
            b"beforeafterok".as_slice(),
        ),
    ];
    for (input, expected) in cases {
        let mut out = Vec::new();
        sanitize_bracketed_paste_into(input, &mut out);
        assert_eq!(out, expected, "input={input:?}");
        assert!(
            !out.windows(6)
                .any(|w| w == b"\x1b[201~" || w == b"\x1b[200~")
        );
    }

    // End-to-end write_paste in bracketed paste mode wraps cleanly without inner ESC[200~/201~.
    struct CaptureWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (wake, _) = async_channel::bounded(1);
    let session = PtySession::spawn_virtual(
        "paste".into(),
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        10,
        Box::new(CaptureWriter(std::sync::Arc::clone(&captured))),
        wake,
    )
    .unwrap();
    session.feed_output(b"\x1b[?2004h");
    session.write_paste("hi\x1b[20\x1b[201~1~!\x1b[200~");
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if captured.lock().unwrap().len() >= b"\x1b[200~hi!\x1b[201~".len() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for bracketed paste write"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        captured.lock().unwrap().as_slice(),
        b"\x1b[200~hi!\x1b[201~"
    );
}

#[test]
fn x10_mouse_release_preserves_modifier_and_motion_bits() {
    use crate::pty::input::encode_x10_mouse_event;

    // Left (0) + shift (4) + alt (8) + ctrl (16) + motion (32) = 60 -> release sets low 2 bits to 3 (63).
    assert_eq!(
        encode_x10_mouse_event(60, false, 10, 5),
        Some([0x1b, b'[', b'M', 63 + 32, 42, 37])
    );
    // Middle (1) + shift (4) = 5 -> (5 & !3) | 3 = 7.
    assert_eq!(
        encode_x10_mouse_event(5, false, 1, 1),
        Some([0x1b, b'[', b'M', 7 + 32, 33, 33])
    );
    // Right (2) + ctrl (16) = 18 -> (18 & !3) | 3 = 19.
    assert_eq!(
        encode_x10_mouse_event(18, false, 1, 1),
        Some([0x1b, b'[', b'M', 19 + 32, 33, 33])
    );
    // Press keeps original button bits.
    assert_eq!(
        encode_x10_mouse_event(4, true, 1, 1),
        Some([0x1b, b'[', b'M', 4 + 32, 33, 33])
    );
    // Coordinates above 223 are omitted in X10 mode.
    assert_eq!(encode_x10_mouse_event(0, false, 224, 1), None);
}

#[test]
fn clear_screen_clears_atlas_placements_and_retires_exposed_textures() {
    use image::RgbaImage;
    use rio_vt::ansi::graphics::AtlasPlacement;

    let session = small_terminal();
    let mk_img = |fill: u8| {
        let rgba = RgbaImage::from_raw(2, 2, vec![fill; 16]).unwrap();
        std::sync::Arc::new(TerminalImage::new(rgba))
    };
    let exposed_img = mk_img(10);
    let exposed_id = exposed_img.id;
    let unexposed_img = mk_img(20);

    {
        let mut guard = session.lock_term();
        guard.graphics.atlas_placements.push(AtlasPlacement {
            image_key: 1,
            abs_row: 0,
            col: 0,
            columns: 2,
            rows: 2,
            src_x: 0,
            src_y: 0,
            src_width: 2,
            src_height: 2,
            total_width: 2,
            total_height: 2,
            insert_cell_w: 8,
            insert_cell_h: 16,
        });
    }
    {
        let mut textures = session.textures.lock().unwrap();
        textures.insert(1, (exposed_img, true));
        textures.insert(2, (unexposed_img, false));
    }

    session.clear_screen();

    assert!(session.lock_term().graphics.atlas_placements.is_empty());
    assert!(session.textures.lock().unwrap().is_empty());
    assert!(
        session
            .has_retired_textures
            .load(std::sync::atomic::Ordering::Acquire)
    );
    let retired = session.drain_retired_textures();
    assert_eq!(retired.len(), 1);
    assert_eq!(retired[0].id, exposed_id);
}

#[test]
fn spawn_trims_shell_override_and_strips_vk_driver_files_when_edda_set() {
    use std::ffi::OsStr;
    use std::path::Path;

    assert_eq!(
        crate::pty::spawn::resolve_shell_spec(Some("   \t\n ")),
        edda_platform::default_shell()
    );
    assert_eq!(
        crate::pty::spawn::resolve_shell_spec(Some("  /bin/zsh  ")),
        "/bin/zsh"
    );

    let mut cmd_stripped = portable_pty::CommandBuilder::new("sh");
    cmd_stripped.env("VK_DRIVER_FILES", "/usr/share/vulkan/icd.d/intel_icd.json");
    crate::pty::spawn::configure_spawn_env_with_vk_guard(
        &mut cmd_stripped,
        Path::new("."),
        &[],
        &[],
        true,
    );
    assert!(cmd_stripped.get_env("VK_DRIVER_FILES").is_none());

    let mut cmd_kept = portable_pty::CommandBuilder::new("sh");
    cmd_kept.env("VK_DRIVER_FILES", "/custom/user.json");
    crate::pty::spawn::configure_spawn_env_with_vk_guard(
        &mut cmd_kept,
        Path::new("."),
        &[],
        &[],
        false,
    );
    assert_eq!(
        cmd_kept.get_env("VK_DRIVER_FILES"),
        Some(OsStr::new("/custom/user.json"))
    );
}

#[test]
fn shell_integration_write_if_changed_and_zsh_zdotdir_guards() {
    use crate::pty::shell_integration::{prepare_zsh_with_orig, write_if_changed};

    let tmp = std::env::temp_dir().join(format!("edda-si-r310-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let file = tmp.join("test.zsh");
    write_if_changed(&file, "hello").unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "hello");

    #[cfg(unix)]
    let ino_before = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&file).unwrap().ino()
    };
    write_if_changed(&file, "hello").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            std::fs::metadata(&file).unwrap().ino(),
            ino_before,
            "write_if_changed must not rewrite identical file"
        );
    }
    write_if_changed(&file, "changed").unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "changed");

    let root = tmp.join("si-root");
    let zsh_dir = root.join("zsh");
    let zsh_dir_str = zsh_dir.to_string_lossy().into_owned();

    // When ZDOTDIR already equals Edda's zsh dir, EDDA_ORIG_ZDOTDIR must NOT be pushed.
    let same_plan = prepare_zsh_with_orig("/bin/zsh", &root, Some(&zsh_dir_str)).unwrap();
    assert!(
        same_plan
            .extra_env
            .iter()
            .any(|(k, v)| k == "ZDOTDIR" && v == &zsh_dir_str)
    );
    assert!(
        !same_plan
            .extra_env
            .iter()
            .any(|(k, _)| k == "EDDA_ORIG_ZDOTDIR"),
        "must skip EDDA_ORIG_ZDOTDIR when orig == dir"
    );

    // When ZDOTDIR is a custom user directory, EDDA_ORIG_ZDOTDIR is preserved.
    let custom_plan = prepare_zsh_with_orig("/bin/zsh", &root, Some("/custom/zdotdir")).unwrap();
    assert!(
        custom_plan
            .extra_env
            .iter()
            .any(|(k, v)| k == "EDDA_ORIG_ZDOTDIR" && v == "/custom/zdotdir")
    );

    // Both .zshenv and .zshrc must guard against EDDA_ORIG_ZDOTDIR == dir.
    let zshenv = std::fs::read_to_string(zsh_dir.join(".zshenv")).unwrap();
    let zshrc = std::fs::read_to_string(zsh_dir.join(".zshrc")).unwrap();
    let guard = format!("!= '{zsh_dir_str}'");
    assert!(
        zshenv.contains(&guard),
        ".zshenv missing recursion guard: {zshenv}"
    );
    assert!(
        zshrc.contains(&guard),
        ".zshrc missing recursion guard: {zshrc}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
