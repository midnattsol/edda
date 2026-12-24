use super::{EDDA_MANAGED_MARKER_KEY, Entry, FORWARDED_ENV, InstallError, Mcp};
use toml_edit::{Array, DocumentMut, Item, Table, value};

fn marker(spec: &Mcp) -> String {
    format!("# {EDDA_MANAGED_MARKER_KEY} = \"{}\"", spec.id)
}

fn invalid_table(key: &str) -> InstallError {
    InstallError::ParseError(format!("expected a TOML table at {key}"))
}

fn classify(doc: &DocumentMut, spec: &Mcp, command: Option<&str>) -> Result<Entry, InstallError> {
    let key = spec.servers[0].as_str();
    let Some(servers) = doc.get(key) else {
        return Ok(Entry::Absent);
    };
    let servers = servers.as_table().ok_or_else(|| invalid_table(key))?;
    let Some(entry) = servers.get("edda") else {
        return Ok(Entry::Absent);
    };
    let Some(table) = entry.as_table() else {
        return Ok(Entry::Foreign);
    };
    let expected = marker(spec);
    let marked = table
        .decor()
        .prefix()
        .and_then(|s| s.as_str())
        .is_some_and(|s| s.lines().any(|line| line.trim() == expected));
    let mcp_args = table
        .get("args")
        .and_then(Item::as_array)
        .is_some_and(|args| {
            args.len() == 1 && args.get(0).and_then(|arg| arg.as_str()) == Some("mcp")
        });
    if !marked
        || !mcp_args
        || command.is_none()
        || table.get("command").and_then(Item::as_str) != command
    {
        return Ok(Entry::Foreign);
    }

    let complete = !spec.incompatible.iter().any(|key| table.contains_key(key))
        && table
            .get("env_vars")
            .and_then(Item::as_array)
            .is_some_and(|vars| {
                FORWARDED_ENV
                    .iter()
                    .all(|required| vars.iter().any(|v| v.as_str() == Some(required)))
            });
    Ok(Entry::Managed { complete })
}

pub(super) fn read(
    raw: &[u8],
    spec: &Mcp,
    command: Option<&str>,
) -> Result<(DocumentMut, Entry), InstallError> {
    let text = std::str::from_utf8(raw).map_err(|e| InstallError::ParseError(e.to_string()))?;
    let doc = text
        .parse::<DocumentMut>()
        .map_err(|e| InstallError::ParseError(e.to_string()))?;
    let entry = classify(&doc, spec, command)?;
    Ok((doc, entry))
}

fn set_stdio(table: &mut Table, spec: &Mcp, command: &str) -> Result<(), InstallError> {
    // Only repair a mixed transport when command and args still match our installation.
    for key in &spec.incompatible {
        table.remove(key);
    }
    if table.get("command").and_then(Item::as_str) != Some(command) {
        let mut next = toml_edit::Value::from(command);
        if let Some(previous) = table.get("command").and_then(Item::as_value) {
            *next.decor_mut() = previous.decor().clone();
        }
        table.insert("command", Item::Value(next));
    }
    table
        .entry("args")
        .or_insert_with(|| value(Array::from_iter(["mcp"])));
    let vars = table
        .entry("env_vars")
        .or_insert_with(|| value(Array::new()))
        .as_array_mut()
        .ok_or_else(|| InstallError::ParseError("expected an env_vars array".into()))?;
    for required in FORWARDED_ENV {
        if !vars.iter().any(|v| v.as_str() == Some(required)) {
            vars.push(required);
        }
    }
    Ok(())
}

pub(super) fn update(
    doc: &mut DocumentMut,
    spec: &Mcp,
    command: Option<&str>,
) -> Result<Vec<u8>, InstallError> {
    let leading = if doc.is_empty() { "" } else { "\n" };
    let key = spec.servers[0].as_str();
    let servers = doc
        .as_table_mut()
        .entry(key)
        .or_insert_with(|| {
            let mut table = Table::new();
            table.set_implicit(true);
            Item::Table(table)
        })
        .as_table_mut()
        .ok_or_else(|| invalid_table(key))?;
    if let Some(command) = command {
        let table = servers
            .entry("edda")
            .or_insert_with(|| {
                let mut table = Table::new();
                table
                    .decor_mut()
                    .set_prefix(format!("{leading}{}\n", marker(spec)));
                Item::Table(table)
            })
            .as_table_mut()
            .ok_or_else(|| invalid_table(&format!("{key}.edda")))?;
        set_stdio(table, spec, command)?;
    } else {
        servers.remove("edda");
    }
    let text = doc.to_string();
    toml::from_str::<toml::Table>(&text)
        .map_err(|e| InstallError::ParseError(format!("invalid TOML config after edit: {e}")))?;
    Ok(text.into_bytes())
}
