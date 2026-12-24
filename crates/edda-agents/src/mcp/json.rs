use super::{EDDA_MANAGED_MARKER_KEY, Entry, FORWARDED_ENV, Harness, InstallError, McpFormat};
use serde_json::{Map, Value, json};

pub(super) fn encode<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, InstallError> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|err| InstallError::ParseError(err.to_string()))?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn object<'a>(item: &'a mut Value, key: &str) -> Result<&'a mut Map<String, Value>, InstallError> {
    item.as_object_mut()
        .ok_or_else(|| InstallError::ParseError(format!("expected a JSON object at {key}")))
}

fn classify(kind: Harness, entry: &Value, command: Option<&str>) -> Entry {
    let Some(command) = command else {
        return Entry::Foreign;
    };
    if entry.get("url").is_some() {
        return Entry::Foreign;
    }
    if kind.mcp.format == McpFormat::JsonLocal {
        if entry["type"] != "local" || entry["command"] != json!([command, "mcp"]) {
            return Entry::Foreign;
        }
        let complete = FORWARDED_ENV
            .iter()
            .all(|&key| entry["environment"][key] == format!("{{env:{key}}}"));
        Entry::Managed { complete }
    } else if entry[EDDA_MANAGED_MARKER_KEY] == kind.mcp_managed_id()
        && entry["command"] == command
        && entry["args"] == json!(["mcp"])
        && entry.get("type").is_none_or(|value| value == "stdio")
    {
        Entry::Managed { complete: true }
    } else {
        Entry::Foreign
    }
}

pub(super) fn read(
    raw: &[u8],
    kind: Harness,
    command: Option<&str>,
) -> Result<(Value, Entry), InstallError> {
    let mut root = if raw.iter().all(u8::is_ascii_whitespace) {
        json!({})
    } else {
        serde_json::from_slice(raw).map_err(|e| InstallError::ParseError(e.to_string()))?
    };
    let mut parent = object(&mut root, "root")?;
    for key in &kind.mcp.servers {
        let Some(child) = parent.get_mut(key) else {
            return Ok((root, Entry::Absent));
        };
        parent = object(child, key)?;
    }
    let entry = parent
        .get("edda")
        .map_or(Entry::Absent, |value| classify(kind, value, command));
    Ok((root, entry))
}

pub(super) fn update(
    root: &mut Value,
    kind: Harness,
    command: Option<&str>,
) -> Result<Vec<u8>, InstallError> {
    let mut parent = object(root, "root")?;
    for key in &kind.mcp.servers {
        parent = object(parent.entry(key.as_str()).or_insert_with(|| json!({})), key)?;
    }
    if let Some(command) = command {
        let entry = object(parent.entry("edda").or_insert_with(|| json!({})), "edda")?;
        if kind.mcp.format == McpFormat::JsonLocal {
            entry.insert("type".into(), json!("local"));
            entry.insert("command".into(), json!([command, "mcp"]));
            let env = object(
                entry.entry("environment").or_insert_with(|| json!({})),
                "environment",
            )?;
            for key in FORWARDED_ENV {
                env.insert(key.to_owned(), json!(format!("{{env:{key}}}")));
            }
        } else {
            entry.insert("command".into(), json!(command));
            entry.insert("args".into(), json!(["mcp"]));
            entry.insert(EDDA_MANAGED_MARKER_KEY.into(), json!(kind.mcp_managed_id()));
        }
    } else {
        parent.remove("edda");
    }
    encode(root)
}
