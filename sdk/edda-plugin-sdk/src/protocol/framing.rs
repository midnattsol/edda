use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameReadError {
    FrameTooLarge { bytes_seen: usize },
    Io(String),
}

impl fmt::Display for FrameReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge { bytes_seen } => {
                write!(
                    f,
                    "NDJSON frame exceeded {MAX_FRAME_BYTES} bytes ({bytes_seen})"
                )
            }
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

/// Reads a single NDJSON line bounded to [`MAX_FRAME_BYTES`], draining oversized lines cleanly.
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

/// Encodes any serializable JSON-RPC / Bridge frame as a single NDJSON line capped at [`MAX_FRAME_BYTES`].
pub fn encode_ndjson_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, RpcErrorObject> {
    let mut bytes = serde_json::to_vec(msg)
        .map_err(|e| RpcErrorObject::internal(format!("serialize frame: {e}")))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(RpcErrorObject::frame_too_large(bytes.len()));
    }
    Ok(bytes)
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

/// Parses an incoming NDJSON line from the host adapter bridge into a [`BridgeResponseFrame`].
pub fn parse_bridge_response_line(line: &[u8]) -> Result<BridgeResponseFrame, RpcErrorObject> {
    let raw_str = std::str::from_utf8(line)
        .map_err(|e| RpcErrorObject::new(ERR_PARSE, format!("invalid UTF-8: {e}")))?;
    let resp: BridgeResponseFrame = serde_json::from_str(raw_str).map_err(|e| {
        RpcErrorObject::new(ERR_INVALID_REQUEST, format!("invalid bridge response: {e}"))
    })?;
    if resp.jsonrpc != JSONRPC_VERSION {
        return Err(RpcErrorObject::new(
            ERR_INVALID_REQUEST,
            "missing or unsupported jsonrpc version (expected \"2.0\")",
        ));
    }
    Ok(resp)
}

/// Computes the standard SHA-256 digest of `data` as 32 raw bytes.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let compress_block = |block: &[u8; 64], s: &mut [u32; 8]| {
        let mut w = [0u32; 64];
        let (chunks, _) = block.as_chunks::<4>();
        for (i, chunk) in chunks.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *s;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        s[0] = s[0].wrapping_add(a);
        s[1] = s[1].wrapping_add(b);
        s[2] = s[2].wrapping_add(c);
        s[3] = s[3].wrapping_add(d);
        s[4] = s[4].wrapping_add(e);
        s[5] = s[5].wrapping_add(f);
        s[6] = s[6].wrapping_add(g);
        s[7] = s[7].wrapping_add(h);
    };

    let full_blocks = data.len() / 64;
    for i in 0..full_blocks {
        let mut block = [0u8; 64];
        block.copy_from_slice(&data[i * 64..(i + 1) * 64]);
        compress_block(&block, &mut state);
    }

    let rem = &data[full_blocks * 64..];
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let total_len_bits = (data.len() as u64).wrapping_mul(8);
    let pad_blocks = if rem.len() < 56 { 1 } else { 2 };
    let len_offset = pad_blocks * 64 - 8;
    pad[len_offset..len_offset + 8].copy_from_slice(&total_len_bits.to_be_bytes());

    for b_idx in 0..pad_blocks {
        let mut block = [0u8; 64];
        block.copy_from_slice(&pad[b_idx * 64..(b_idx + 1) * 64]);
        compress_block(&block, &mut state);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes the lowercase hexadecimal SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256_bytes(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    out
}
