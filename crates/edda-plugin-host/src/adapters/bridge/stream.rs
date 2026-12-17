use super::*;

pub(super) fn process_bridge_stream<R: Read, W: Write>(
    reader_stream: R,
    writer_stream: &mut W,
    peer: &BridgePeerIdentity,
    expected_token: &str,
    allow_legacy_token: bool,
    token_registry: &Arc<ScopedAdapterTokenRegistry>,
    handler: &Arc<dyn AdapterBridgeHandler>,
) {
    let mut reader = BufReader::new(reader_stream);
    let line = match read_ndjson_line_bounded(&mut reader) {
        Ok(Some(l)) => l,
        Ok(None) => return,
        Err(FrameReadError::FrameTooLarge { bytes_seen }) => {
            let resp = RpcResponse::err(
                RpcId::Number(0),
                RpcErrorObject::frame_too_large(bytes_seen),
            );
            if let Ok(frame) = encode_ndjson_frame(&resp) {
                let _ = writer_stream.write_all(&frame);
                let _ = writer_stream.flush();
            }
            return;
        }
        Err(FrameReadError::Io(_)) => return,
    };

    let req: BridgeRequestFrame = match serde_json::from_slice(&line) {
        Ok(r) => r,
        Err(err) => {
            let resp = RpcResponse::err(
                RpcId::Number(0),
                RpcErrorObject::new(ERR_PARSE, format!("invalid bridge frame: {err}")),
            );
            if let Ok(frame) = encode_ndjson_frame(&resp) {
                let _ = writer_stream.write_all(&frame);
                let _ = writer_stream.flush();
            }
            return;
        }
    };

    if req.jsonrpc != JSONRPC_VERSION {
        let resp = RpcResponse::err(
            req.id,
            RpcErrorObject::new(ERR_INVALID_REQUEST, "expected jsonrpc \"2.0\""),
        );
        if let Ok(frame) = encode_ndjson_frame(&resp) {
            let _ = writer_stream.write_all(&frame);
            let _ = writer_stream.flush();
        }
        return;
    }

    let scoped_grant = match token_registry.verify_token(&req.token, peer, None, None, None) {
        Ok(grant) => Some(grant),
        Err(err) => {
            if allow_legacy_token
                && !expected_token.is_empty()
                && constant_time_eq(req.token.as_bytes(), expected_token.as_bytes())
            {
                None
            } else {
                let resp = RpcResponse::err(req.id, err);
                if let Ok(frame) = encode_ndjson_frame(&resp) {
                    let _ = writer_stream.write_all(&frame);
                    let _ = writer_stream.flush();
                }
                return;
            }
        }
    };

    let resp = match handler.handle_authenticated_request(
        peer,
        scoped_grant.as_ref(),
        &req.method,
        req.params,
    ) {
        Ok(val) => RpcResponse::ok(req.id, val),
        Err(err) => RpcResponse::err(req.id, err),
    };
    match encode_ndjson_frame(&resp) {
        Ok(frame) => {
            let _ = writer_stream.write_all(&frame);
            let _ = writer_stream.flush();
        }
        Err(_) => {
            let fallback = RpcResponse::err(
                resp.id,
                RpcErrorObject::new(ERR_FRAME_TOO_LARGE, "FrameTooLarge"),
            );
            if let Ok(frame) = encode_ndjson_frame(&fallback) {
                let _ = writer_stream.write_all(&frame);
                let _ = writer_stream.flush();
            }
        }
    }
}
