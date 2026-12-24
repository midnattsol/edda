use super::*;

/// Bounded ringbuffer storing `stderr` diagnostic lines without mixing them into stdout RPC.
#[derive(Debug, Default)]
struct RingInner {
    lines: VecDeque<String>,
    total_bytes: usize,
}

#[derive(Debug, Clone, Default)]
pub struct DiagnosticRingBuffer {
    inner: Arc<Mutex<RingInner>>,
}

impl DiagnosticRingBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_line(&self, raw_line: &str) {
        let mut line = raw_line.trim_end_matches(['\r', '\n']).to_owned();
        if line.len() > STDERR_MAX_LINE_BYTES {
            let mut end = STDERR_MAX_LINE_BYTES;
            while end > 0 && !line.is_char_boundary(end) {
                end -= 1;
            }
            line.truncate(end);
            line.push_str("...");
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let line_bytes = line.len();
        while guard.lines.len() >= STDERR_MAX_LINES
            || (guard.total_bytes.saturating_add(line_bytes) > STDERR_MAX_BYTES
                && !guard.lines.is_empty())
        {
            if let Some(removed) = guard.lines.pop_front() {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.len());
            }
        }
        guard.total_bytes = guard.total_bytes.saturating_add(line_bytes);
        guard.lines.push_back(line);
    }

    pub fn snapshot(&self) -> Vec<String> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.lines.iter().cloned().collect()
    }

    pub fn clear(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.lines.clear();
        guard.total_bytes = 0;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameReadError {
    FrameTooLarge { bytes_seen: usize },
    Io(String),
}

/// Reads a single NDJSON line from `reader` with a hard `MAX_FRAME_BYTES` cap,
/// draining any oversized line without allocating unbounded memory.
pub fn read_ndjson_line_bounded<R: Read>(
    reader: &mut BufReader<R>,
) -> Result<Option<Vec<u8>>, FrameReadError> {
    let mut buf = Vec::new();
    let mut total_seen = 0usize;
    let mut oversized = false;

    loop {
        let available = reader
            .fill_buf()
            .map_err(|e| FrameReadError::Io(e.to_string()))?;
        if available.is_empty() {
            if oversized {
                return Err(FrameReadError::FrameTooLarge {
                    bytes_seen: total_seen,
                });
            }
            if buf.is_empty() {
                return Ok(None);
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(Some(buf));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            total_seen = total_seen.saturating_add(nl_pos + 1);
            if !oversized {
                if buf.len().saturating_add(nl_pos + 1) > MAX_FRAME_BYTES {
                    oversized = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(&available[..nl_pos]);
                }
            }
            reader.consume(nl_pos + 1);
            if oversized {
                return Err(FrameReadError::FrameTooLarge {
                    bytes_seen: total_seen,
                });
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(Some(buf));
        }

        let chunk_len = available.len();
        total_seen = total_seen.saturating_add(chunk_len);
        if !oversized {
            if buf.len().saturating_add(chunk_len) > MAX_FRAME_BYTES {
                oversized = true;
                buf.clear();
            } else {
                buf.extend_from_slice(available);
            }
        }
        reader.consume(chunk_len);
    }
}

/// Encodes a JSON-RPC message into an NDJSON line enforcing [`MAX_FRAME_BYTES`].
pub fn encode_ndjson_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, RpcErrorObject> {
    let mut bytes = serde_json::to_vec(msg)
        .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, format!("serialize frame: {e}")))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(RpcErrorObject::frame_too_large(bytes.len()));
    }
    Ok(bytes)
}

pub(super) fn read_stderr_line_bounded<R: Read>(reader: &mut BufReader<R>) -> Option<String> {
    let mut buf = Vec::new();
    let mut truncated = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(avail) => avail,
            Err(_) => {
                if buf.is_empty() {
                    return None;
                }
                break;
            }
        };
        if available.is_empty() {
            if buf.is_empty() {
                return None;
            }
            break;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if !truncated {
                let take = nl_pos.min(STDERR_MAX_LINE_BYTES.saturating_sub(buf.len()));
                buf.extend_from_slice(&available[..take]);
                if take < nl_pos {
                    truncated = true;
                }
            }
            reader.consume(nl_pos + 1);
            break;
        }
        let chunk_len = available.len();
        if !truncated {
            let remaining = STDERR_MAX_LINE_BYTES.saturating_sub(buf.len());
            let take = chunk_len.min(remaining);
            buf.extend_from_slice(&available[..take]);
            if take < chunk_len {
                truncated = true;
            }
        }
        reader.consume(chunk_len);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if truncated {
        text.push_str("...");
    }
    Some(text)
}

#[derive(Debug)]
pub enum IncomingRpcMessage {
    Request(RpcRequest),
    Notification(RpcNotification),
    Response(RpcResponse),
}

pub fn parse_incoming_rpc_line(line: &[u8]) -> Result<IncomingRpcMessage, RpcErrorObject> {
    let raw_str = std::str::from_utf8(line)
        .map_err(|e| RpcErrorObject::new(ERR_PARSE, format!("invalid UTF-8: {e}")))?;
    let val: serde_json::Value = serde_json::from_str(raw_str)
        .map_err(|e| RpcErrorObject::new(ERR_PARSE, format!("invalid JSON: {e}")))?;
    let Some(obj) = val.as_object() else {
        return Err(RpcErrorObject::new(
            ERR_INVALID_REQUEST,
            "JSON-RPC frame must be a JSON object",
        ));
    };
    if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some(JSONRPC_VERSION) {
        return Err(RpcErrorObject::new(
            ERR_INVALID_REQUEST,
            "missing or unsupported jsonrpc version (expected \"2.0\")",
        ));
    }

    let has_method = obj.contains_key("method");
    let has_id = obj.contains_key("id");
    if has_method {
        if has_id {
            let req: RpcRequest = serde_json::from_value(val)
                .map_err(|e| RpcErrorObject::new(ERR_INVALID_REQUEST, e.to_string()))?;
            Ok(IncomingRpcMessage::Request(req))
        } else {
            let notif: RpcNotification = serde_json::from_value(val)
                .map_err(|e| RpcErrorObject::new(ERR_INVALID_REQUEST, e.to_string()))?;
            Ok(IncomingRpcMessage::Notification(notif))
        }
    } else if has_id {
        let resp: RpcResponse = serde_json::from_value(val)
            .map_err(|e| RpcErrorObject::new(ERR_INVALID_REQUEST, e.to_string()))?;
        Ok(IncomingRpcMessage::Response(resp))
    } else {
        Err(RpcErrorObject::new(
            ERR_INVALID_REQUEST,
            "JSON-RPC object must have 'method' or 'id'",
        ))
    }
}
