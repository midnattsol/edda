use super::*;

/// Generates a process-wide globally unique window ID (`>= 1`).
pub fn next_global_window_id() -> u64 {
    static NEXT_WINDOW_ID: AtomicU64 = AtomicU64::new(1);
    NEXT_WINDOW_ID.fetch_add(1, Ordering::Relaxed)
}

/// Kind of entity addressed by a composite external identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalEntityKind {
    Window,
    Tab,
    Pane,
    Group,
}

/// Globally unique composite identifier for Context API, EventBus, and external RPCs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExternalEntityId {
    pub window_id: u64,
    pub kind: ExternalEntityKind,
    pub local_id: u64,
}

impl ExternalEntityId {
    pub const fn window(window_id: u64) -> Self {
        Self {
            window_id,
            kind: ExternalEntityKind::Window,
            local_id: window_id,
        }
    }

    pub const fn tab(window_id: u64, tab_id: u64) -> Self {
        Self {
            window_id,
            kind: ExternalEntityKind::Tab,
            local_id: tab_id,
        }
    }

    pub const fn pane(window_id: u64, pane_id: u64) -> Self {
        Self {
            window_id,
            kind: ExternalEntityKind::Pane,
            local_id: pane_id,
        }
    }

    pub const fn group(window_id: u64, group_id: u64) -> Self {
        Self {
            window_id,
            kind: ExternalEntityKind::Group,
            local_id: group_id,
        }
    }
}

impl fmt::Display for ExternalEntityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            ExternalEntityKind::Window => write!(f, "win:{}", self.window_id),
            ExternalEntityKind::Tab => write!(f, "win:{}:tab:{}", self.window_id, self.local_id),
            ExternalEntityKind::Pane => write!(f, "win:{}:pane:{}", self.window_id, self.local_id),
            ExternalEntityKind::Group => write!(f, "win:{}:grp:{}", self.window_id, self.local_id),
        }
    }
}

/// Formats an `ExternalEntityId` into its canonical composite string representation.
pub fn format_external_id(id: ExternalEntityId) -> String {
    id.to_string()
}

/// Parses a canonical composite external ID (`win:<w>`, `win:<w>:tab:<t>`, `win:<w>:pane:<p>`,
/// or `win:<w>:grp:<g>`).
pub fn parse_external_id(raw: &str) -> Option<ExternalEntityId> {
    let mut parts = raw.split(':');
    if parts.next()? != "win" {
        return None;
    }
    let window_id: u64 = parts.next()?.parse().ok()?;
    let Some(kind_str) = parts.next() else {
        return Some(ExternalEntityId::window(window_id));
    };
    let local_id: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let kind = match kind_str {
        "tab" => ExternalEntityKind::Tab,
        "pane" => ExternalEntityKind::Pane,
        "grp" => ExternalEntityKind::Group,
        _ => return None,
    };
    Some(ExternalEntityId {
        window_id,
        kind,
        local_id,
    })
}
