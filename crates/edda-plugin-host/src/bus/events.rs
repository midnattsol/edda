use super::*;

/// Lifecycle phase emitted in [`PluginEventPayload::AdapterLifecycleChanged`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterLifecyclePhase {
    Registered,
    SessionStarted,
    SessionClosed,
    Degraded,
    CleanedUp,
}

/// Canonical plugin event topics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PluginEventKind {
    #[serde(rename = "tab.focused")]
    TabFocused,
    #[serde(rename = "tab.protection_changed")]
    TabProtectionChanged,
    #[serde(rename = "group.protection_changed")]
    GroupProtectionChanged,
    #[serde(rename = "terminal.cwd_changed")]
    TerminalCwdChanged,
    #[serde(rename = "terminal.command_lifecycle")]
    TerminalCommandLifecycle,
    #[serde(rename = "tab.closed")]
    TabClosed,
    #[serde(rename = "window.closed")]
    WindowClosed,
    #[serde(rename = "app.ready")]
    AppReady,
    #[serde(rename = "window.created")]
    WindowCreated,
    #[serde(rename = "workspace.opened")]
    WorkspaceOpened,
    #[serde(rename = "tab.created")]
    TabCreated,
    #[serde(rename = "tab.moved")]
    TabMoved,
    #[serde(rename = "group.created")]
    GroupCreated,
    #[serde(rename = "group.changed")]
    GroupChanged,
    #[serde(rename = "group.removed")]
    GroupRemoved,
    #[serde(rename = "profile.changed")]
    ProfileChanged,
    #[serde(rename = "pane.created")]
    PaneCreated,
    #[serde(rename = "pane.closed")]
    PaneClosed,
    #[serde(rename = "pane.focused")]
    PaneFocused,
    #[serde(rename = "session.detached")]
    SessionDetached,
    #[serde(rename = "session.reattached")]
    SessionReattached,
    #[serde(rename = "execution.coverage_changed")]
    ExecutionCoverageChanged,
    #[serde(rename = "execution.decision_recorded")]
    ExecutionDecisionRecorded,
    #[serde(rename = "adapter.lifecycle_changed")]
    AdapterLifecycleChanged,
}

impl PluginEventKind {
    pub const ALL: [Self; 24] = [
        Self::TabFocused,
        Self::TabProtectionChanged,
        Self::GroupProtectionChanged,
        Self::TerminalCwdChanged,
        Self::TerminalCommandLifecycle,
        Self::TabClosed,
        Self::WindowClosed,
        Self::AppReady,
        Self::WindowCreated,
        Self::WorkspaceOpened,
        Self::TabCreated,
        Self::TabMoved,
        Self::GroupCreated,
        Self::GroupChanged,
        Self::GroupRemoved,
        Self::ProfileChanged,
        Self::PaneCreated,
        Self::PaneClosed,
        Self::PaneFocused,
        Self::SessionDetached,
        Self::SessionReattached,
        Self::ExecutionCoverageChanged,
        Self::ExecutionDecisionRecorded,
        Self::AdapterLifecycleChanged,
    ];

    #[inline]
    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn as_topic(self) -> &'static str {
        match self {
            Self::TabFocused => "tab.focused",
            Self::TabProtectionChanged => "tab.protection_changed",
            Self::GroupProtectionChanged => "group.protection_changed",
            Self::TerminalCwdChanged => "terminal.cwd_changed",
            Self::TerminalCommandLifecycle => "terminal.command_lifecycle",
            Self::TabClosed => "tab.closed",
            Self::WindowClosed => "window.closed",
            Self::AppReady => "app.ready",
            Self::WindowCreated => "window.created",
            Self::WorkspaceOpened => "workspace.opened",
            Self::TabCreated => "tab.created",
            Self::TabMoved => "tab.moved",
            Self::GroupCreated => "group.created",
            Self::GroupChanged => "group.changed",
            Self::GroupRemoved => "group.removed",
            Self::ProfileChanged => "profile.changed",
            Self::PaneCreated => "pane.created",
            Self::PaneClosed => "pane.closed",
            Self::PaneFocused => "pane.focused",
            Self::SessionDetached => "session.detached",
            Self::SessionReattached => "session.reattached",
            Self::ExecutionCoverageChanged => "execution.coverage_changed",
            Self::ExecutionDecisionRecorded => "execution.decision_recorded",
            Self::AdapterLifecycleChanged => "adapter.lifecycle_changed",
        }
    }

    pub fn from_topic(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_topic() == raw.trim())
    }

    /// Required API capability to subscribe to this event topic.
    pub const fn required_capability(self) -> PluginCapability {
        match self {
            Self::TerminalCommandLifecycle => PluginCapability::TerminalOutputMeta,
            Self::ExecutionCoverageChanged => PluginCapability::ExecutionCoverage,
            Self::ExecutionDecisionRecorded => PluginCapability::ExecutionObserve,
            Self::AdapterLifecycleChanged => PluginCapability::AgentObserve,
            _ => PluginCapability::ContextRead,
        }
    }

    /// Returns `true` if `caps` authorizes subscribing to this event topic.
    pub fn is_authorized_by(self, caps: &[PluginCapability]) -> bool {
        match self {
            Self::TerminalCommandLifecycle => {
                caps.contains(&PluginCapability::TerminalOutputMeta)
                    || caps.contains(&PluginCapability::ShellTelemetry)
            }
            Self::ExecutionCoverageChanged => {
                caps.contains(&PluginCapability::ExecutionCoverage)
                    || caps.contains(&PluginCapability::ExecutionObserve)
            }
            Self::ExecutionDecisionRecorded => {
                caps.contains(&PluginCapability::ExecutionObserve)
                    || caps.contains(&PluginCapability::PolicyObserve)
            }
            Self::AdapterLifecycleChanged => {
                caps.contains(&PluginCapability::AgentObserve)
                    || caps.contains(&PluginCapability::AgentRegister)
                    || caps.contains(&PluginCapability::ExecutionObserve)
            }
            _ => caps.contains(&self.required_capability()),
        }
    }

    /// Whether rapid updates on this topic are coalesced over [`EVENT_COALESCE_WINDOW`].
    pub const fn is_coalescible(self) -> bool {
        matches!(self, Self::TabFocused | Self::TerminalCwdChanged)
    }
}

impl fmt::Display for PluginEventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_topic())
    }
}

/// Versioned event payload emitted over `event.emit` notifications.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "topic", rename_all = "snake_case")]
pub enum PluginEventPayload {
    #[serde(rename = "tab.focused")]
    TabFocused {
        schema_version: u32,
        window_id: String,
        tab_id: String,
        group_id: Option<String>,
        effective_protection: EffectiveProtection,
    },
    #[serde(rename = "tab.protection_changed")]
    TabProtectionChanged {
        schema_version: u32,
        window_id: String,
        tab_id: String,
        old: EffectiveProtection,
        new: EffectiveProtection,
        origin: ProtectionOrigin,
    },
    #[serde(rename = "group.protection_changed")]
    GroupProtectionChanged {
        schema_version: u32,
        window_id: String,
        group_id: String,
        default_protected: bool,
        summary: GroupProtectionSummary,
    },
    #[serde(rename = "terminal.cwd_changed")]
    TerminalCwdChanged {
        schema_version: u32,
        pane_id: String,
        cwd: String,
        hostname: Option<String>,
        is_remote: bool,
    },
    #[serde(rename = "terminal.command_lifecycle")]
    TerminalCommandLifecycle {
        schema_version: u32,
        pane_id: String,
        phase: CommandLifecyclePhase,
        shell_kind: Option<String>,
        command_preview: Option<String>,
        exit_code: Option<i32>,
        duration_ms: Option<u64>,
    },
    #[serde(rename = "tab.closed")]
    TabClosed {
        schema_version: u32,
        window_id: String,
        tab_id: String,
        was_protected: bool,
    },
    #[serde(rename = "window.closed")]
    WindowClosed {
        schema_version: u32,
        window_id: String,
    },
    #[serde(rename = "app.ready")]
    AppReady { schema_version: u32 },
    #[serde(rename = "window.created")]
    WindowCreated {
        schema_version: u32,
        window_id: String,
    },
    #[serde(rename = "workspace.opened")]
    WorkspaceOpened {
        schema_version: u32,
        window_id: String,
        workspace: String,
    },
    #[serde(rename = "tab.created")]
    TabCreated {
        schema_version: u32,
        window_id: String,
        tab_id: String,
        group_id: Option<String>,
    },
    #[serde(rename = "tab.moved")]
    TabMoved {
        schema_version: u32,
        window_id: String,
        tab_id: String,
        old_group_id: Option<String>,
        group_id: Option<String>,
        index: usize,
    },
    #[serde(rename = "group.created")]
    GroupCreated {
        schema_version: u32,
        window_id: String,
        group_id: String,
    },
    #[serde(rename = "group.changed")]
    GroupChanged {
        schema_version: u32,
        window_id: String,
        group_id: String,
    },
    #[serde(rename = "group.removed")]
    GroupRemoved {
        schema_version: u32,
        window_id: String,
        group_id: String,
    },
    #[serde(rename = "profile.changed")]
    ProfileChanged {
        schema_version: u32,
        window_id: String,
        group_id: String,
        profile_id: Option<String>,
    },
    #[serde(rename = "pane.created")]
    PaneCreated {
        schema_version: u32,
        window_id: String,
        tab_id: String,
        pane_id: String,
    },
    #[serde(rename = "pane.closed")]
    PaneClosed {
        schema_version: u32,
        window_id: String,
        tab_id: String,
        pane_id: String,
    },
    #[serde(rename = "pane.focused")]
    PaneFocused {
        schema_version: u32,
        window_id: String,
        tab_id: String,
        pane_id: String,
    },
    #[serde(rename = "session.detached")]
    SessionDetached {
        schema_version: u32,
        window_id: String,
        daemon_pane_id: u64,
    },
    #[serde(rename = "session.reattached")]
    SessionReattached {
        schema_version: u32,
        window_id: String,
        daemon_pane_id: u64,
    },
    #[serde(rename = "execution.coverage_changed")]
    ExecutionCoverageChanged {
        schema_version: u32,
        host_app_id: String,
        session_id: String,
        domain: CoverageDomain,
        previous: ExecutionCoverage,
        current: ExecutionCoverage,
        is_downgrade: bool,
        reason: String,
    },
    #[serde(rename = "execution.decision_recorded")]
    ExecutionDecisionRecorded {
        schema_version: u32,
        host_app_id: String,
        request_id: u64,
        hook: ExecutionHookKind,
        action: ExecutionAction,
        decision: ExecutionDecision,
        coverage_at_eval: ExecutionCoverage,
        outcome_code: String,
    },
    #[serde(rename = "adapter.lifecycle_changed")]
    AdapterLifecycleChanged {
        schema_version: u32,
        host_app_id: String,
        adapter_id: String,
        session_id: Option<String>,
        phase: AdapterLifecyclePhase,
        coverage: ExecutionCoverage,
        detail: Option<String>,
    },
}

impl PluginEventPayload {
    pub const fn kind(&self) -> PluginEventKind {
        match self {
            Self::TabFocused { .. } => PluginEventKind::TabFocused,
            Self::TabProtectionChanged { .. } => PluginEventKind::TabProtectionChanged,
            Self::GroupProtectionChanged { .. } => PluginEventKind::GroupProtectionChanged,
            Self::TerminalCwdChanged { .. } => PluginEventKind::TerminalCwdChanged,
            Self::TerminalCommandLifecycle { .. } => PluginEventKind::TerminalCommandLifecycle,
            Self::TabClosed { .. } => PluginEventKind::TabClosed,
            Self::WindowClosed { .. } => PluginEventKind::WindowClosed,
            Self::AppReady { .. } => PluginEventKind::AppReady,
            Self::WindowCreated { .. } => PluginEventKind::WindowCreated,
            Self::WorkspaceOpened { .. } => PluginEventKind::WorkspaceOpened,
            Self::TabCreated { .. } => PluginEventKind::TabCreated,
            Self::TabMoved { .. } => PluginEventKind::TabMoved,
            Self::GroupCreated { .. } => PluginEventKind::GroupCreated,
            Self::GroupChanged { .. } => PluginEventKind::GroupChanged,
            Self::GroupRemoved { .. } => PluginEventKind::GroupRemoved,
            Self::ProfileChanged { .. } => PluginEventKind::ProfileChanged,
            Self::PaneCreated { .. } => PluginEventKind::PaneCreated,
            Self::PaneClosed { .. } => PluginEventKind::PaneClosed,
            Self::PaneFocused { .. } => PluginEventKind::PaneFocused,
            Self::SessionDetached { .. } => PluginEventKind::SessionDetached,
            Self::SessionReattached { .. } => PluginEventKind::SessionReattached,
            Self::ExecutionCoverageChanged { .. } => PluginEventKind::ExecutionCoverageChanged,
            Self::ExecutionDecisionRecorded { .. } => PluginEventKind::ExecutionDecisionRecorded,
            Self::AdapterLifecycleChanged { .. } => PluginEventKind::AdapterLifecycleChanged,
        }
    }

    pub(super) fn coalesce_entity_key(&self) -> String {
        match self {
            Self::TabFocused { window_id, .. } => format!("win:{window_id}"),
            Self::TerminalCwdChanged { pane_id, .. } => format!("pane:{pane_id}"),
            Self::TabProtectionChanged { tab_id, .. } | Self::TabClosed { tab_id, .. } => {
                tab_id.clone()
            }
            Self::GroupProtectionChanged { group_id, .. } => group_id.clone(),
            Self::TerminalCommandLifecycle { pane_id, .. } => pane_id.clone(),
            Self::WindowClosed { window_id, .. } => window_id.clone(),
            _ => String::new(),
        }
    }
}

/// Phase reported by `terminal.command_lifecycle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandLifecyclePhase {
    Prompt,
    CommandStart,
    PreExec,
    Finished,
}

/// Delivery envelope handed to a subscribed plugin sink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchedEvent {
    pub seq: u64,
    pub topic: PluginEventKind,
    pub payload: PluginEventPayload,
}
