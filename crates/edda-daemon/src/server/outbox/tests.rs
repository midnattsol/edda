use super::*;

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn healthy_sockets_need_no_worker_and_keep_wire_order() {
    let (a, mut b) = UnixStream::pair().unwrap();
    let mut out = Outbox::new(a);
    out.send(Outgoing::Response(Box::new(DaemonResp::Ok)))
        .unwrap();
    assert!(matches!(out.try_send_data(b"hello"), TrySendData::Sent));
    assert!(out.worker.is_none());
    let Frame::Json(json) = read_frame(&mut b).unwrap() else {
        panic!("missing response")
    };
    assert!(matches!(
        serde_json::from_slice(&json).unwrap(),
        DaemonResp::Ok
    ));
    assert_eq!(read_frame(&mut b).unwrap(), Frame::Data(b"hello".to_vec()));
}

#[cfg(target_os = "linux")]
#[test]
fn partial_packet_is_completed_before_later_frames() {
    let (a, mut b) = UnixStream::pair().unwrap();
    let cap: libc::c_int = 4096;
    // SAFETY: valid socket, integer option with its exact size.
    let rc = unsafe {
        libc::setsockopt(
            a.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&raw const cap).cast(),
            std::mem::size_of_val(&cap) as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0);
    b.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut out = Outbox::new(a);
    let bytes = (0..256 * 1024).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    assert!(matches!(out.try_send_data(&bytes), TrySendData::Sent));
    assert!(out.worker.is_some());
    out.send(Outgoing::Response(Box::new(DaemonResp::Ok)))
        .unwrap();
    assert!(matches!(out.try_send_data(b"tail"), TrySendData::Sent));
    assert_eq!(read_frame(&mut b).unwrap(), Frame::Data(bytes));
    assert!(matches!(read_frame(&mut b).unwrap(), Frame::Json(_)));
    assert_eq!(read_frame(&mut b).unwrap(), Frame::Data(b"tail".to_vec()));
}

#[test]
fn outbox_drop_closes_worker_thread_and_socket_fd() {
    use std::io::Read;

    let (srv, mut peer) = UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();

    let mut outbox = Outbox::new(srv);
    let mut packet = Vec::new();
    crate::protocol::write_json(&mut packet, &DaemonResp::Ok).unwrap();
    outbox.start_worker(packet).unwrap();

    // Dropping Outbox without explicit flush_and_close must wake and join
    // `edda-daemon-output` and close its cloned UnixStream FD so peer sees EOF.
    drop(outbox);

    let Frame::Json(raw) = read_frame(&mut peer).unwrap() else {
        panic!("expected Ok frame");
    };
    assert!(matches!(
        serde_json::from_slice::<DaemonResp>(&raw),
        Ok(DaemonResp::Ok)
    ));
    let mut buf = [0u8; 8];
    assert_eq!(
        peer.read(&mut buf).unwrap(),
        0,
        "expected EOF after Outbox drop"
    );
}
