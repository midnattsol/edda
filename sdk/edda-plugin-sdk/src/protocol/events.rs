use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterLifecyclePhase {
    Registered,
    SessionStarted,
    SessionClosed,
    Degraded,
    CleanedUp,
}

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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandLifecyclePhase {
    Prompt,
    CommandStart,
    PreExec,
    Finished,
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchedEvent {
    pub seq: u64,
    pub topic: PluginEventKind,
    pub payload: PluginEventPayload,
}
