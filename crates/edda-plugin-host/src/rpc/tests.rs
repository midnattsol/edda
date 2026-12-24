use super::*;
use std::io::Cursor;

#[test]
fn initialize_params_preserve_v10_and_deserialize_v11_host_fields() {
    let v10_json = serde_json::json!({
        "protocol_version": "1.0",
        "edda_version": "0.1.0",
        "plugin_id": "com.example.demo",
        "granted_capabilities": ["context.read"],
        "subscribed_events": [],
        "settings": {},
        "locale": "en"
    });
    let parsed: InitializeParams = serde_json::from_value(v10_json).unwrap();
    assert_eq!(parsed.host_app_id, None);
    assert!(parsed.host_capabilities.is_empty());

    let v11 = InitializeParams {
        protocol_version: RPC_PROTOCOL_VERSION_1_1.to_owned(),
        edda_version: "0.1.0".to_owned(),
        plugin_id: "com.edda.aws-shield".to_owned(),
        granted_capabilities: vec!["execution.evaluate".to_owned()],
        subscribed_events: vec![],
        settings: BTreeMap::new(),
        locale: "en".to_owned(),
        host_app_id: Some("headless-workspace-host".to_owned()),
        host_capabilities: vec!["workspace".to_owned(), "agent".to_owned()],
    };
    let encoded = serde_json::to_value(&v11).unwrap();
    let roundtrip: InitializeParams = serde_json::from_value(encoded).unwrap();
    assert_eq!(roundtrip, v11);
}

#[test]
fn bounded_ndjson_reader_rejects_oversized_frames_with_32600_without_oom() {
    let mut payload = vec![b'a'; MAX_FRAME_BYTES + 128];
    payload.push(b'\n');
    payload.extend_from_slice(br#"{"jsonrpc":"2.0","method":"ping"}"#);
    payload.push(b'\n');

    let mut reader = BufReader::new(Cursor::new(payload));
    let err = read_ndjson_line_bounded(&mut reader).unwrap_err();
    assert!(matches!(err, FrameReadError::FrameTooLarge { .. }));

    let err_obj = RpcErrorObject::frame_too_large(MAX_FRAME_BYTES + 128);
    assert_eq!(err_obj.code, -32600);
    assert_eq!(err_obj.message, "FrameTooLarge");

    let next = read_ndjson_line_bounded(&mut reader)
        .unwrap()
        .expect("second line should be present");
    let parsed = parse_incoming_rpc_line(&next).unwrap();
    assert!(matches!(parsed, IncomingRpcMessage::Notification(_)));
}

#[test]
fn diagnostic_ringbuffer_enforces_line_and_byte_caps() {
    let ring = DiagnosticRingBuffer::new();
    for i in 0..400 {
        ring.push_line(&format!("stderr line {i}\n"));
    }
    let snap = ring.snapshot();
    assert_eq!(snap.len(), STDERR_MAX_LINES);
    assert_eq!(snap.first().map(String::as_str), Some("stderr line 144"));
    assert_eq!(snap.last().map(String::as_str), Some("stderr line 399"));
}

#[test]
fn outbound_encoder_rejects_oversized_frame() {
    let huge = "x".repeat(MAX_FRAME_BYTES + 64);
    let notif = RpcNotification {
        jsonrpc: JSONRPC_VERSION.to_owned(),
        method: "test".to_owned(),
        params: serde_json::json!({ "blob": huge }),
    };
    let err = encode_ndjson_frame(&notif).unwrap_err();
    assert_eq!(err.code, -32600);
    assert_eq!(err.message, "FrameTooLarge");
}

#[test]
fn stderr_reader_handles_invalid_utf8_and_caps_long_lines() {
    let mut raw = Vec::new();
    raw.extend_from_slice(b"\xff\xfe invalid utf8\n");
    raw.extend(std::iter::repeat_n(b'a', STDERR_MAX_LINE_BYTES + 500));
    raw.push(b'\n');
    raw.extend_from_slice(b"tail line\n");

    let mut reader = BufReader::new(Cursor::new(raw));
    let l1 = read_stderr_line_bounded(&mut reader).unwrap();
    assert!(l1.contains("invalid utf8"));
    let l2 = read_stderr_line_bounded(&mut reader).unwrap();
    assert!(l2.ends_with("..."));
    assert!(l2.len() <= STDERR_MAX_LINE_BYTES + 3);
    let l3 = read_stderr_line_bounded(&mut reader).unwrap();
    assert_eq!(l3, "tail line");
    assert!(read_stderr_line_bounded(&mut reader).is_none());
}
