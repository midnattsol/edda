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
