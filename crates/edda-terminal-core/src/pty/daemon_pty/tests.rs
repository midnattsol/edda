use super::*;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use edda_daemon::protocol::{Frame, read_frame, write_data, write_json};

fn make_attachment(id: u64, replay: Vec<u8>) -> (DaemonAttachment, UnixStream) {
    let (client, server) = UnixStream::pair().unwrap();
    let writer_clone = client.try_clone().unwrap();
    (
        DaemonAttachment {
            profile: None,
            daemon_pane_id: id,
            direct_command: false,
            shell_pid: None,
            alive: true,
            device_replies: false,
            replay_end: Some(replay.len() as u64),
            replay,
            reader: client,
            writer: Arc::new(Mutex::new(writer_clone)),
            protection_override: Default::default(),
            protection_origin: Default::default(),
            effective_protected: false,
            coverage: None,
            session_id: None,
            sandbox_applied: None,
            process_registration: None,
        },
        server,
    )
}

#[test]
fn unexpected_eof_reattaches_without_duplicating_scrollback_and_recovers_writer() {
    let (att1, mut srv1) = make_attachment(42, Vec::new());
    let (mut att2, mut srv2) = make_attachment(42, b"line1\r\nmissed\r\n".to_vec());
    let prefix = b"retained\r\n";
    att2.replay_end = Some((prefix.len() + att2.replay.len()) as u64);
    let att2_slot = Arc::new(Mutex::new(Some(att2)));
    let att2_slot_bg = Arc::clone(&att2_slot);

    let (wake_tx, _wake_rx) = async_channel::unbounded();
    let session = PtySession::from_daemon_attachment_with(
        "test".into(),
        att1,
        AttachmentSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
            width_px: 640,
            height_px: 384,
        },
        1000,
        wake_tx,
        move |_, _, _, _, _| {
            att2_slot_bg
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| "no more attachments".to_owned())
        },
    )
    .unwrap();

    write_data(&mut srv1, prefix).unwrap();
    write_data(&mut srv1, b"line1\r\n").unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while !session.recent_plain_text(50).contains("line1") {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }

    // Unexpected EOF without DaemonResp::Exited.
    drop(srv1);

    // New stream sends line2 and accepts input from recovered writer.
    write_data(&mut srv2, b"line2\r\n").unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while !session.recent_plain_text(50).contains("line2") {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
    assert!(!session.is_exited());

    let text = session.recent_plain_text(50);
    assert_eq!(
        text.matches("line1").count(),
        1,
        "replay must not duplicate scrollback: {text:?}"
    );

    assert!(
        text.contains("retained") && text.contains("missed"),
        "{text}"
    );
    session.write_input(b"recovered");
    assert_eq!(
        read_frame(&mut srv2).unwrap(),
        Frame::Data(b"recovered".to_vec())
    );

    write_json(&mut srv2, &DaemonResp::Exited { id: 42 }).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while !session.is_exited() {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn unexpected_eof_with_unreachable_daemon_does_not_mark_exited() {
    let (att, srv) = make_attachment(43, Vec::new());
    let (wake_tx, wake_rx) = async_channel::unbounded();
    let session = PtySession::from_daemon_attachment_with(
        "test".into(),
        att,
        AttachmentSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
            width_px: 640,
            height_px: 384,
        },
        1000,
        wake_tx,
        |_, _, _, _, _| Err("Connection refused".to_owned()),
    )
    .unwrap();

    drop(srv);
    // Wait for reader to finish its 2 reattach attempts (50 ms apart) and wake UI.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if wake_rx.try_recv().is_ok() {
            // Give reader thread a moment after final wake.
            thread::sleep(Duration::from_millis(20));
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !session.is_exited(),
        "transport failure must not falsely mark PTY as exited"
    );
}

#[test]
fn unexpected_eof_when_daemon_reports_pane_gone_marks_exited() {
    let (att, srv) = make_attachment(44, Vec::new());
    let (wake_tx, _wake_rx) = async_channel::unbounded();
    let session = PtySession::from_daemon_attachment_with(
        "test".into(),
        att,
        AttachmentSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
            width_px: 640,
            height_px: 384,
        },
        1000,
        wake_tx,
        |id, _, _, _, _| Err(format!("pane {id} not found or exited")),
    )
    .unwrap();

    drop(srv);
    let deadline = Instant::now() + Duration::from_secs(2);
    while !session.is_exited() {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn attach_coverage_registry_unifies_daemon_reattach_session_id() {
    use edda_exec_runtime::process_supervision::{
        ProcessRegistration, ProcessSupervisor, ProcessTransport, SupervisionBackendKind,
    };
    use edda_exec_runtime::sandbox::{LaunchTarget, SandboxAppliedReport, SandboxLevel};
    use edda_security_core::execution::{
        CoverageDomain, CoverageRegistry, ExecutionCoverage, ExecutionSessionId,
        SessionCoverageSnapshot,
    };

    let old_sid = ExecutionSessionId::new("pane-old-5");
    let new_sid = ExecutionSessionId::new("pane-new-1");

    let mut cov = SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Enforced);
    cov.update(
        CoverageDomain::Network,
        ExecutionCoverage::Cooperative,
        "brokered",
    );

    let (mut att, _srv) = make_attachment(55, Vec::new());
    att.session_id = Some(old_sid.clone());
    att.sandbox_applied = Some(SandboxAppliedReport {
        session_id: old_sid.clone(),
        target: LaunchTarget::DaemonPty,
        requested_level: SandboxLevel::Strict,
        applied_level: SandboxLevel::Strict,
        applied_primitives: vec!["landlock_fs".to_owned()],
        degraded_reasons: Vec::new(),
        coverage: cov.clone(),
        broker_addr: None,
    });
    att.process_registration = Some(ProcessRegistration {
        session_id: old_sid.clone(),
        fingerprint: ProcessSupervisor::read_fingerprint(std::process::id()).unwrap(),
        pgid: Some(4242),
        program: "/bin/sh".to_owned(),
        transport: ProcessTransport::DaemonPty,
        coverage: ExecutionCoverage::Enforced,
        backend: SupervisionBackendKind::LinuxPidfd,
    });

    let (wake_tx, _wake_rx) = async_channel::unbounded();
    let session = PtySession::from_daemon_attachment_with(
        "test".into(),
        att,
        AttachmentSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
            width_px: 640,
            height_px: 384,
        },
        1000,
        wake_tx,
        |_, _, _, _, _| Err("gone".to_owned()),
    )
    .unwrap();

    let reg = Arc::new(CoverageRegistry::new());
    reg.set_session_snapshot(old_sid.clone(), cov.clone());
    session.attach_coverage_registry(Arc::clone(&reg), new_sid.clone());

    assert_eq!(session.execution_session_id().as_ref(), Some(&new_sid));
    assert_eq!(
        session.sandbox_applied_report().unwrap().session_id,
        new_sid
    );
    assert_eq!(
        session.daemon_process_registration().unwrap().session_id,
        new_sid
    );
    assert!(reg.snapshot(&old_sid).domains.is_empty());
    assert_eq!(
        reg.snapshot(&new_sid).get(CoverageDomain::FileSystem),
        ExecutionCoverage::Enforced
    );
    reg.update_domain(
        &new_sid,
        CoverageDomain::ProcessTree,
        ExecutionCoverage::Degraded,
        "pgid escape",
    );
    assert_eq!(
        session
            .execution_coverage_snapshot()
            .get(CoverageDomain::ProcessTree),
        ExecutionCoverage::Degraded
    );
}
