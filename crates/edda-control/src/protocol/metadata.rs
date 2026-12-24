use super::*;

/// Redacts secrets FIRST and bounds preview length to `max_chars`, returning `(preview, truncated)`.
pub fn sanitize_and_bound_preview(raw: &str, max_chars: usize) -> (String, bool) {
    let (redacted, _) = edda_security_core::redact::redact_secrets(raw);
    if max_chars == 0 {
        return (String::new(), !redacted.is_empty());
    }
    let char_count = redacted.chars().count();
    if char_count <= max_chars {
        return (redacted, false);
    }
    let keep = max_chars.saturating_sub(3);
    let end = redacted
        .char_indices()
        .nth(keep)
        .map_or(redacted.len(), |(idx, _)| idx);
    let mut out = redacted[..end].to_owned();
    out.push_str("...");
    (out, true)
}

pub(super) fn push_unique_u64(dst: &mut Vec<u64>, val: u64) {
    if !dst.contains(&val) {
        dst.push(val);
    }
}

pub(super) fn push_unique_nonempty_str(dst: &mut Vec<String>, raw: &str) {
    let trimmed = raw.trim();
    if !trimmed.is_empty() && !dst.iter().any(|s| s == trimmed) {
        dst.push(trimmed.to_owned());
    }
}

/// Extracts explicit pane, group, profile, and tab targets from JSON parameters.
pub fn extract_targets_from_params(
    params: &Value,
) -> (Vec<u64>, Vec<String>, Option<String>, Option<u64>) {
    let mut panes = Vec::new();
    let mut groups = Vec::new();
    let mut profile = None;
    let mut tab = None;

    if let Some(obj) = params.as_object() {
        if let Some(id) = obj.get("pane_id").and_then(Value::as_u64) {
            push_unique_u64(&mut panes, id);
        }
        for key in ["pane_ids", "panes", "target_panes"] {
            if let Some(arr) = obj.get(key).and_then(Value::as_array) {
                for item in arr {
                    if let Some(id) = item.as_u64() {
                        push_unique_u64(&mut panes, id);
                    }
                }
            }
        }
        if let Some(g) = obj.get("group").and_then(Value::as_str) {
            push_unique_nonempty_str(&mut groups, g);
        }
        for key in ["groups", "target_groups"] {
            if let Some(arr) = obj.get(key).and_then(Value::as_array) {
                for item in arr {
                    if let Some(g) = item.as_str() {
                        push_unique_nonempty_str(&mut groups, g);
                    }
                }
            }
        }
        for key in ["profile", "target_profile"] {
            if profile.is_none()
                && let Some(p) = obj
                    .get(key)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                profile = Some(p.to_owned());
            }
        }
        for key in ["tab_id", "tab", "target_tab"] {
            if tab.is_none() {
                tab = obj.get(key).and_then(Value::as_u64);
            }
        }
    }

    (panes, groups, profile, tab)
}

/// Strips `CONTROL_EXEC_METADATA_KEY` from `params` to obtain clean canonical parameters.
pub fn strip_metadata_from_params(params: &Value) -> Value {
    match params {
        Value::Object(map) if map.contains_key(CONTROL_EXEC_METADATA_KEY) => {
            let mut clean = map.clone();
            clean.remove(CONTROL_EXEC_METADATA_KEY);
            Value::Object(clean)
        }
        other => other.clone(),
    }
}

pub(crate) fn request_is_bare_shell_spawn(req: &ControlRequest) -> bool {
    match req {
        ControlRequest::SpawnTab { cmd, .. } | ControlRequest::SpawnSplit { cmd, .. } => {
            cmd.as_deref().is_none_or(|c| c.trim().is_empty())
        }
        _ => false,
    }
}

/// Builds sanitized, bounded `ControlExecutionMetadata` from a `ControlRequest` and optional raw params.
pub fn build_control_metadata_from_request(
    req: &ControlRequest,
    raw_params: Option<&Value>,
    origin_str: &str,
    tool_name: Option<&str>,
    provider: Option<&str>,
    client_id: Option<&str>,
    correlation_id: Option<&str>,
) -> ControlExecutionMetadata {
    let clean_params = raw_params.map(strip_metadata_from_params);
    let canonical_payload = if let Some(ref v) = clean_params {
        serde_json::to_string(v).unwrap_or_else(|_| req.canonical_payload_string())
    } else {
        req.canonical_payload_string()
    };
    let payload_bytes = canonical_payload.len();
    let payload_sha256 = Some(edda_security_core::protection::sha256_hex(
        canonical_payload.as_bytes(),
    ));
    let (args_preview, args_truncated) =
        sanitize_and_bound_preview(&canonical_payload, CONTROL_ARGS_PREVIEW_MAX_CHARS);

    let (mut target_panes, mut target_groups, target_profile, target_tab) = clean_params
        .as_ref()
        .map(extract_targets_from_params)
        .unwrap_or_default();

    match req {
        ControlRequest::Send { pane_id, .. } | ControlRequest::ProposeSend { pane_id, .. } => {
            if !target_panes.contains(pane_id) {
                target_panes.insert(0, *pane_id);
            }
        }
        ControlRequest::Read {
            pane_id: Some(id), ..
        }
        | ControlRequest::Status { pane_id: Some(id) }
        | ControlRequest::Wait {
            pane_id: Some(id), ..
        }
        | ControlRequest::SpawnSplit {
            pane_id: Some(id), ..
        }
        | ControlRequest::Notify {
            pane_id: Some(id), ..
        } => {
            if !target_panes.contains(id) {
                target_panes.insert(0, *id);
            }
        }
        ControlRequest::SpawnTab { group: Some(g), .. } => {
            push_unique_nonempty_str(&mut target_groups, g);
        }
        _ => {}
    }

    let adapter_id = if request_is_bare_shell_spawn(req) {
        None
    } else {
        clean_params
            .as_ref()
            .and_then(|v| v.get("adapter_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| sanitize_and_bound_preview(s, 128).0)
    };

    ControlExecutionMetadata {
        fields: None,
        retry_key: None,
        origin: Some(origin_str.to_owned()),
        tool_name: tool_name.map(str::to_owned),
        provider: provider.map(str::to_owned),
        client_id: client_id.map(str::to_owned),
        operation: Some(req.op_name().to_owned()),
        correlation_id: correlation_id.map(str::to_owned),
        adapter_id,
        verified_caller_identity: None,
        args_preview: (!args_preview.is_empty()).then_some(args_preview),
        args_truncated,
        payload_sha256,
        payload_bytes,
        target_panes,
        target_groups,
        target_profile,
        target_tab,
        risk_hint: Some(req.default_risk_hint().to_owned()),
    }
}

/// Returns `true` when an incoming parameter key attempts to spoof a single-use human
/// confirmation token or bypass host confirmation gates.
pub fn is_forbidden_approval_param(key: &str) -> bool {
    matches!(
        key,
        "auto_approve"
            | "bypass_confirmation"
            | "confirm_token"
            | "confirmation_token"
            | "human_authorization_token"
            | "human_token"
            | "authorization_token"
            | "authorization_id"
            | "force_confirm"
            | "skip_confirmation"
            | "approve"
            | "bypass"
    )
}

fn validate_no_forged_approval_value(val: &Value, depth: usize) -> Result<(), String> {
    if depth > MAX_APPROVAL_SCAN_DEPTH {
        return Err(format!(
            "Control/MCP request exceeds maximum JSON nesting depth ({MAX_APPROVAL_SCAN_DEPTH}) for approval inspection"
        ));
    }
    match val {
        Value::Object(obj) => {
            for (key, child) in obj {
                if is_forbidden_approval_param(key) {
                    return Err(format!(
                        "parameter '{key}' is forbidden: confirmation tokens and approvals are strictly host-controlled"
                    ));
                }
                if key == CONTROL_EXEC_METADATA_KEY
                    && child
                        .get("verified_caller_identity")
                        .is_some_and(|v| !v.is_null())
                {
                    return Err(
                        "parameter 'verified_caller_identity' is forbidden: caller identity is strictly server-verified"
                            .to_owned(),
                    );
                }
                validate_no_forged_approval_value(child, depth + 1)?;
            }
        }
        Value::Array(items) => {
            for child in items {
                validate_no_forged_approval_value(child, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn validate_no_forged_approval(op: &str, params: &Value) -> Result<(), String> {
    if matches!(
        op,
        "approve"
            | "confirm"
            | "authorize"
            | "auto_approve"
            | "bypass"
            | "bypass_confirmation"
            | "approve_proposal"
            | "set_protection"
            | "reload_config"
    ) {
        return Err(format!(
            "operation '{op}' is host-only and cannot be invoked over control/MCP APIs"
        ));
    }
    validate_no_forged_approval_value(params, 0)
}
