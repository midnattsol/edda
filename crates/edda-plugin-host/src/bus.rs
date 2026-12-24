//! Zero-cost subscription event bus for Edda plugins and host-agnostic adapters.
//!
//! When zero plugins are subscribed to a topic, [`PluginEventBus::has_subscribers`] returns `false`
//! via a single atomic load, skipping payload construction, serialization, and IPC completely.

mod events;

pub use events::*;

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
mod tests;
