//! Zero-cost subscription event bus for Edda plugins and host-agnostic adapters.
//!
//! When zero plugins are subscribed to a topic, [`PluginEventBus::has_subscribers`] returns `false`
//! via a single atomic load, skipping payload construction, serialization, and IPC completely.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use edda_security_core::execution::{
    CoverageDomain, ExecutionAction, ExecutionCoverage, ExecutionDecision, ExecutionHookKind,
};
use edda_security_core::protection::{
    EffectiveProtection, GroupProtectionSummary, ProtectionOrigin,
};
use serde::{Deserialize, Serialize};

use crate::capabilities::PluginCapability;

/// Coalescing window for high-frequency focus and CWD update events (`50ms`).
pub const EVENT_COALESCE_WINDOW: Duration = Duration::from_millis(50);
/// Per-subscriber bounded outbound event queue capacity.
pub const SUBSCRIBER_EVENT_QUEUE_CAPACITY: usize = 64;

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

    fn coalesce_entity_key(&self) -> String {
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

/// Trait implemented by an active plugin transport sink to accept dispatched events without blocking.
pub trait EventSubscriberSink: Send + Sync {
    fn try_send_event(&self, event: DispatchedEvent) -> bool;
}

struct SubscriberEntry {
    topics: [bool; PluginEventKind::ALL.len()],
    sink: Arc<dyn EventSubscriberSink>,
    dropped_count: Arc<AtomicU64>,
}

enum BusControl {
    Publish {
        seq: u64,
        kind: PluginEventKind,
        payload: PluginEventPayload,
    },
    FlushCoalesced,
    Shutdown,
}

struct CoalescedPending {
    seq: u64,
    kind: PluginEventKind,
    payload: PluginEventPayload,
    deliver_at: Instant,
}

struct DispatcherState {
    tx: mpsc::Sender<BusControl>,
    handle: Option<JoinHandle<()>>,
}

/// Error returned by [`PluginEventBus::try_subscribe`] when the bus is shutting down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BusShutdownError;

impl fmt::Display for BusShutdownError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("plugin event bus is shutting down")
    }
}

impl std::error::Error for BusShutdownError {}

/// Thread-safe, zero-cost event bus supporting per-topic atomic subscription checks,
/// 50ms coalescing for focus/CWD events, FIFO delivery for protection/lifecycle events,
/// and bounded drop accounting.
pub struct PluginEventBus {
    counts: [AtomicUsize; PluginEventKind::ALL.len()],
    subscribers: Arc<Mutex<BTreeMap<String, SubscriberEntry>>>,
    next_seq: AtomicU64,
    total_delivered: Arc<AtomicU64>,
    total_dropped: Arc<AtomicU64>,
    dispatcher: Mutex<Option<DispatcherState>>,
    shutting_down: AtomicBool,
    coalesce_window: Duration,
}

impl Default for PluginEventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl PluginEventBus {
    pub fn new() -> Self {
        Self::with_coalesce_window(EVENT_COALESCE_WINDOW)
    }

    pub fn with_coalesce_window(coalesce_window: Duration) -> Self {
        Self {
            counts: std::array::from_fn(|_| AtomicUsize::new(0)),
            subscribers: Arc::new(Mutex::new(BTreeMap::new())),
            next_seq: AtomicU64::new(1),
            total_delivered: Arc::new(AtomicU64::new(0)),
            total_dropped: Arc::new(AtomicU64::new(0)),
            dispatcher: Mutex::new(None),
            shutting_down: AtomicBool::new(false),
            coalesce_window,
        }
    }

    /// Ultra-cheap lock-free check used by terminal/UI call sites before building any payload.
    #[inline]
    pub fn has_subscribers(&self, kind: PluginEventKind) -> bool {
        self.counts[kind.index()].load(Ordering::Relaxed) > 0
    }

    pub fn subscriber_count(&self, kind: PluginEventKind) -> usize {
        self.counts[kind.index()].load(Ordering::Relaxed)
    }

    pub fn total_delivered(&self) -> u64 {
        self.total_delivered.load(Ordering::Relaxed)
    }

    pub fn total_dropped(&self) -> u64 {
        self.total_dropped.load(Ordering::Relaxed)
    }

    /// Re-enables the bus after a shutdown (invoked explicitly by `PluginHost::reload`).
    pub fn reopen(&self) {
        self.shutting_down.store(false, Ordering::Release);
    }

    /// Registers or replaces a plugin's event subscriptions if the bus is not shutting down.
    /// Returns `Err(BusShutdownError)` if the bus is currently shutting down.
    pub fn try_subscribe(
        &self,
        plugin_id: &str,
        topics: &[PluginEventKind],
        sink: Arc<dyn EventSubscriberSink>,
    ) -> Result<Arc<AtomicU64>, BusShutdownError> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(BusShutdownError);
        }
        let mut topic_mask = [false; PluginEventKind::ALL.len()];
        for &topic in topics {
            topic_mask[topic.index()] = true;
        }
        let dropped = Arc::new(AtomicU64::new(0));
        {
            let mut guard = self
                .subscribers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.shutting_down.load(Ordering::Acquire) {
                return Err(BusShutdownError);
            }
            guard.insert(
                plugin_id.to_owned(),
                SubscriberEntry {
                    topics: topic_mask,
                    sink,
                    dropped_count: Arc::clone(&dropped),
                },
            );
            self.recompute_counts_locked(&guard);
        }
        if !self.ensure_dispatcher_started() {
            self.unsubscribe(plugin_id);
            return Err(BusShutdownError);
        }
        Ok(dropped)
    }

    /// Registers or replaces a plugin's event subscriptions, returning its drop counter handle.
    /// If the bus is shutting down, no subscription is recorded.
    pub fn subscribe(
        &self,
        plugin_id: &str,
        topics: &[PluginEventKind],
        sink: Arc<dyn EventSubscriberSink>,
    ) -> Arc<AtomicU64> {
        self.try_subscribe(plugin_id, topics, sink)
            .unwrap_or_else(|BusShutdownError| Arc::new(AtomicU64::new(0)))
    }

    /// Removes all subscriptions for `plugin_id` (e.g., on disable, crash, or shutdown).
    pub fn unsubscribe(&self, plugin_id: &str) {
        let mut guard = self
            .subscribers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.remove(plugin_id).is_some() {
            self.recompute_counts_locked(&guard);
        }
    }

    /// Publishes an event only if at least one plugin is currently subscribed to `kind`.
    #[inline]
    pub fn publish_with<F>(&self, kind: PluginEventKind, build_payload: F)
    where
        F: FnOnce() -> PluginEventPayload,
    {
        if !self.has_subscribers(kind) || self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let payload = build_payload();
        self.dispatch_payload(kind, payload);
    }

    /// Publishes an already-constructed event payload if any plugin is subscribed to its topic.
    pub fn publish(&self, payload: PluginEventPayload) {
        let kind = payload.kind();
        if !self.has_subscribers(kind) || self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        self.dispatch_payload(kind, payload);
    }

    /// Flushes any pending coalesced events immediately (useful for deterministic testing).
    pub fn flush_coalesced(&self) {
        let guard = self
            .dispatcher
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = guard.as_ref() {
            let _ = state.tx.send(BusControl::FlushCoalesced);
        }
    }

    /// Stops the background dispatcher thread cleanly and clears subscribers.
    pub fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        {
            let mut guard = self
                .subscribers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.clear();
            self.recompute_counts_locked(&guard);
        }
        let state = {
            let mut guard = self
                .dispatcher
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.take()
        };
        if let Some(mut st) = state {
            let _ = st.tx.send(BusControl::Shutdown);
            if let Some(handle) = st.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn recompute_counts_locked(&self, map: &BTreeMap<String, SubscriberEntry>) {
        let mut counts = [0usize; PluginEventKind::ALL.len()];
        for entry in map.values() {
            for (idx, enabled) in entry.topics.iter().enumerate() {
                if *enabled {
                    counts[idx] += 1;
                }
            }
        }
        for (idx, val) in counts.into_iter().enumerate() {
            self.counts[idx].store(val, Ordering::Release);
        }
    }

    fn dispatch_payload(&self, kind: PluginEventKind, payload: PluginEventPayload) {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let guard = self
            .dispatcher
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = guard.as_ref() {
            let _ = state.tx.send(BusControl::Publish { seq, kind, payload });
        }
    }

    fn ensure_dispatcher_started(&self) -> bool {
        let mut guard = self
            .dispatcher
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.shutting_down.load(Ordering::Acquire) {
            return false;
        }
        if guard.is_some() {
            return true;
        }
        let (tx, rx) = mpsc::channel::<BusControl>();
        let subscribers = Arc::clone(&self.subscribers);
        let total_delivered = Arc::clone(&self.total_delivered);
        let total_dropped = Arc::clone(&self.total_dropped);
        let coalesce_window = self.coalesce_window;

        let spawned = thread::Builder::new()
            .name("edda-plugin-bus".to_owned())
            .spawn(move || {
                run_dispatcher_loop(
                    rx,
                    subscribers,
                    total_delivered,
                    total_dropped,
                    coalesce_window,
                );
            });

        if let Ok(handle) = spawned {
            *guard = Some(DispatcherState {
                tx,
                handle: Some(handle),
            });
            true
        } else {
            false
        }
    }
}

impl Drop for PluginEventBus {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn deliver_to_subscribers(
    subscribers: &Arc<Mutex<BTreeMap<String, SubscriberEntry>>>,
    total_delivered: &Arc<AtomicU64>,
    total_dropped: &Arc<AtomicU64>,
    seq: u64,
    kind: PluginEventKind,
    payload: PluginEventPayload,
) {
    let sinks: Vec<(Arc<dyn EventSubscriberSink>, Arc<AtomicU64>)> = {
        let guard = subscribers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .values()
            .filter(|entry| entry.topics[kind.index()])
            .map(|entry| (Arc::clone(&entry.sink), Arc::clone(&entry.dropped_count)))
            .collect()
    };

    if sinks.is_empty() {
        return;
    }

    let event = DispatchedEvent {
        seq,
        topic: kind,
        payload,
    };

    for (sink, dropped_counter) in sinks {
        if sink.try_send_event(event.clone()) {
            total_delivered.fetch_add(1, Ordering::Relaxed);
        } else {
            dropped_counter.fetch_add(1, Ordering::Relaxed);
            total_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn run_dispatcher_loop(
    rx: mpsc::Receiver<BusControl>,
    subscribers: Arc<Mutex<BTreeMap<String, SubscriberEntry>>>,
    total_delivered: Arc<AtomicU64>,
    total_dropped: Arc<AtomicU64>,
    coalesce_window: Duration,
) {
    let mut coalesced: HashMap<(PluginEventKind, String), CoalescedPending> = HashMap::new();

    loop {
        let next_deadline = coalesced.values().map(|c| c.deliver_at).min();
        let msg = match next_deadline {
            Some(deadline) => {
                let now = Instant::now();
                if deadline <= now {
                    flush_due_coalesced(
                        &mut coalesced,
                        now,
                        false,
                        &subscribers,
                        &total_delivered,
                        &total_dropped,
                    );
                    continue;
                }
                match rx.recv_timeout(deadline.saturating_duration_since(now)) {
                    Ok(m) => m,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        flush_due_coalesced(
                            &mut coalesced,
                            Instant::now(),
                            false,
                            &subscribers,
                            &total_delivered,
                            &total_dropped,
                        );
                        continue;
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            None => match rx.recv() {
                Ok(m) => m,
                Err(_) => break,
            },
        };

        match msg {
            BusControl::Publish { seq, kind, payload } => {
                if kind.is_coalescible() && !coalesce_window.is_zero() {
                    let entity_key = payload.coalesce_entity_key();
                    let deliver_at = Instant::now() + coalesce_window;
                    coalesced.insert(
                        (kind, entity_key),
                        CoalescedPending {
                            seq,
                            kind,
                            payload,
                            deliver_at,
                        },
                    );
                } else {
                    deliver_to_subscribers(
                        &subscribers,
                        &total_delivered,
                        &total_dropped,
                        seq,
                        kind,
                        payload,
                    );
                }
            }
            BusControl::FlushCoalesced => {
                flush_due_coalesced(
                    &mut coalesced,
                    Instant::now(),
                    true,
                    &subscribers,
                    &total_delivered,
                    &total_dropped,
                );
            }
            BusControl::Shutdown => {
                coalesced.clear();
                break;
            }
        }
    }
}

fn flush_due_coalesced(
    coalesced: &mut HashMap<(PluginEventKind, String), CoalescedPending>,
    now: Instant,
    force_all: bool,
    subscribers: &Arc<Mutex<BTreeMap<String, SubscriberEntry>>>,
    total_delivered: &Arc<AtomicU64>,
    total_dropped: &Arc<AtomicU64>,
) {
    let due_keys: Vec<(PluginEventKind, String)> = coalesced
        .iter()
        .filter(|(_, item)| force_all || item.deliver_at <= now)
        .map(|(k, _)| k.clone())
        .collect();

    let mut due_items = Vec::with_capacity(due_keys.len());
    for key in due_keys {
        if let Some(item) = coalesced.remove(&key) {
            due_items.push(item);
        }
    }
    due_items.sort_by_key(|item| item.seq);

    for item in due_items {
        deliver_to_subscribers(
            subscribers,
            total_delivered,
            total_dropped,
            item.seq,
            item.kind,
            item.payload,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edda_security_core::protection::{ProtectionOverride, resolve_protection};
    use std::sync::atomic::AtomicBool;

    struct CollectingSink {
        tx: mpsc::SyncSender<DispatchedEvent>,
        accept: Arc<AtomicBool>,
    }

    impl EventSubscriberSink for CollectingSink {
        fn try_send_event(&self, event: DispatchedEvent) -> bool {
            if !self.accept.load(Ordering::Relaxed) {
                return false;
            }
            self.tx.try_send(event).is_ok()
        }
    }

    #[test]
    fn zero_cost_when_unsubscribed_skips_closure_and_allocations() {
        let bus = PluginEventBus::new();
        assert!(!bus.has_subscribers(PluginEventKind::TabFocused));
        assert!(!bus.has_subscribers(PluginEventKind::ExecutionCoverageChanged));
        assert!(!bus.has_subscribers(PluginEventKind::ExecutionDecisionRecorded));
        assert!(!bus.has_subscribers(PluginEventKind::AdapterLifecycleChanged));

        let called = Arc::new(AtomicBool::new(false));
        let called_clone = Arc::clone(&called);
        bus.publish_with(PluginEventKind::TabFocused, || {
            called_clone.store(true, Ordering::SeqCst);
            PluginEventPayload::TabFocused {
                schema_version: 1,
                window_id: "win:1".to_owned(),
                tab_id: "win:1:tab:1".to_owned(),
                group_id: None,
                effective_protection: resolve_protection(
                    ProtectionOverride::Inherit,
                    ProtectionOrigin::None,
                    false,
                ),
            }
        });
        assert!(!called.load(Ordering::SeqCst));
        assert_eq!(bus.total_delivered(), 0);
        assert_eq!(bus.total_dropped(), 0);
    }

    #[test]
    fn fifo_protection_events_and_50ms_focus_coalescing() {
        let bus = PluginEventBus::with_coalesce_window(Duration::from_millis(50));
        let (tx, rx) = mpsc::sync_channel(64);
        let sink = Arc::new(CollectingSink {
            tx,
            accept: Arc::new(AtomicBool::new(true)),
        });
        bus.subscribe(
            "demo.plugin",
            &[
                PluginEventKind::TabFocused,
                PluginEventKind::TabProtectionChanged,
                PluginEventKind::ExecutionCoverageChanged,
            ],
            sink,
        );

        let unprot = resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false);
        let prot = resolve_protection(
            ProtectionOverride::Protected,
            ProtectionOrigin::TabOverride,
            false,
        );

        bus.publish(PluginEventPayload::TabProtectionChanged {
            schema_version: 1,
            window_id: "win:1".to_owned(),
            tab_id: "win:1:tab:1".to_owned(),
            old: unprot,
            new: prot,
            origin: ProtectionOrigin::TabOverride,
        });
        bus.publish(PluginEventPayload::ExecutionCoverageChanged {
            schema_version: 1,
            host_app_id: "edda".to_owned(),
            session_id: "ses-1".to_owned(),
            domain: CoverageDomain::ToolCall,
            previous: ExecutionCoverage::Enforced,
            current: ExecutionCoverage::Degraded,
            is_downgrade: true,
            reason: "sandbox dropped".to_owned(),
        });

        let ev1 = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let ev2 = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(ev1.seq < ev2.seq);
        assert_eq!(ev1.topic, PluginEventKind::TabProtectionChanged);
        assert_eq!(ev2.topic, PluginEventKind::ExecutionCoverageChanged);

        for tab_num in 1..=5 {
            bus.publish(PluginEventPayload::TabFocused {
                schema_version: 1,
                window_id: "win:1".to_owned(),
                tab_id: format!("win:1:tab:{tab_num}"),
                group_id: None,
                effective_protection: prot,
            });
        }
        let coalesced = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        match coalesced.payload {
            PluginEventPayload::TabFocused { tab_id, .. } => {
                assert_eq!(tab_id, "win:1:tab:5");
            }
            other => panic!("unexpected payload: {other:?}"),
        }
        assert!(rx.recv_timeout(Duration::from_millis(80)).is_err());

        bus.unsubscribe("demo.plugin");
        assert!(!bus.has_subscribers(PluginEventKind::TabFocused));
        bus.shutdown();
    }

    #[test]
    fn accounts_for_dropped_events_when_subscriber_queue_full() {
        let bus = PluginEventBus::with_coalesce_window(Duration::ZERO);
        let (tx, _rx) = mpsc::sync_channel(1);
        let sink = Arc::new(CollectingSink {
            tx,
            accept: Arc::new(AtomicBool::new(true)),
        });
        let dropped = bus.subscribe("slow.plugin", &[PluginEventKind::TabClosed], sink);

        for i in 0..10 {
            bus.publish(PluginEventPayload::TabClosed {
                schema_version: 1,
                window_id: "win:1".to_owned(),
                tab_id: format!("win:1:tab:{i}"),
                was_protected: false,
            });
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        while bus.total_delivered() + bus.total_dropped() < 10 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(bus.total_delivered(), 1);
        assert_eq!(bus.total_dropped(), 9);
        assert_eq!(dropped.load(Ordering::Relaxed), 9);
        bus.shutdown();
    }

    #[test]
    fn event_topics_have_unique_indices_and_round_trip_on_the_wire() {
        assert_eq!(PluginEventKind::ALL.len(), 24);
        for (index, kind) in PluginEventKind::ALL.into_iter().enumerate() {
            assert_eq!(kind.index(), index);
            assert_eq!(PluginEventKind::from_topic(kind.as_topic()), Some(kind));
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.as_topic());
        }
    }
}
