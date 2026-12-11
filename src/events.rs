//! In-process events for discoveries and regressions.
//!
//! The scheduler publishes after a trace is committed. Subscribers are how
//! notifications will leave the process later (webhook, desktop, mail)
//! without the prober knowing about them. v1 ships a log subscriber; the
//! store writes the same events into the `events` table so the dashboard can
//! show them after a restart.
//!
//! Subscribers must not block for long and must not call back into the store
//! while holding its lock. The scheduler publishes only after the ingest
//! transaction commits, which is the safe window.

use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

/// Something a notifier might care about. Payloads are serde-tagged so a
/// future subscriber can forward the JSON unchanged.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PathEvent {
    PathDiscovered {
        ts_ms: i64,
        target: String,
        dst: String,
        protocol: String,
        flow: String,
        hops: usize,
        summary: String,
    },
    PathChanged {
        ts_ms: i64,
        target: String,
        dst: String,
        protocol: String,
        flow: String,
        summary: String,
    },
    PlaceholderResolved {
        ts_ms: i64,
        placeholder: String,
        ip: String,
        summary: String,
    },
    NewEdge {
        ts_ms: i64,
        from: String,
        to: String,
        summary: String,
    },
    LatencySpike {
        ts_ms: i64,
        node_id: i64,
        ip: Option<String>,
        rtt_us: u64,
        baseline_us: u64,
        summary: String,
    },
    ProbeCompleted {
        ts_ms: i64,
        target: String,
        traces: usize,
        summary: String,
    },
    ProbeFailed {
        ts_ms: i64,
        target: String,
        error: String,
        summary: String,
    },
    /// A round has started. The graph is about to grow hop by hop.
    ProbeStarted {
        ts_ms: i64,
        target: String,
        dst: String,
        protocol: String,
        flows: u16,
        summary: String,
    },
    /// One TTL came back (or timed out) and has been written to the graph.
    HopObserved {
        ts_ms: i64,
        target: String,
        dst: String,
        protocol: String,
        flow: String,
        ttl: u8,
        hop: String,
        rtt_us: Option<u64>,
        timeout: bool,
        node_id: Option<i64>,
        edge_id: Option<i64>,
        fresh: bool,
        summary: String,
    },
    ProbeRequested {
        ts_ms: i64,
        target: String,
        summary: String,
    },
    TargetPaused {
        ts_ms: i64,
        target: String,
        summary: String,
    },
    TargetResumed {
        ts_ms: i64,
        target: String,
        summary: String,
    },
    TargetUpdated {
        ts_ms: i64,
        target: String,
        summary: String,
    },
    TargetRemoved {
        ts_ms: i64,
        target: String,
        purged: bool,
        summary: String,
    },
    /// The machine moved to a different interface, source address, or gateway.
    OriginChanged {
        ts_ms: i64,
        from_label: String,
        to_label: String,
        to_key: String,
        summary: String,
    },
}

impl PathEvent {
    pub fn kind(&self) -> &'static str {
        match self {
            PathEvent::PathDiscovered { .. } => "path_discovered",
            PathEvent::PathChanged { .. } => "path_changed",
            PathEvent::PlaceholderResolved { .. } => "placeholder_resolved",
            PathEvent::NewEdge { .. } => "new_edge",
            PathEvent::LatencySpike { .. } => "latency_spike",
            PathEvent::ProbeCompleted { .. } => "probe_completed",
            PathEvent::ProbeFailed { .. } => "probe_failed",
            PathEvent::ProbeStarted { .. } => "probe_started",
            PathEvent::HopObserved { .. } => "hop_observed",
            PathEvent::ProbeRequested { .. } => "probe_requested",
            PathEvent::TargetPaused { .. } => "target_paused",
            PathEvent::TargetResumed { .. } => "target_resumed",
            PathEvent::TargetUpdated { .. } => "target_updated",
            PathEvent::TargetRemoved { .. } => "target_removed",
            PathEvent::OriginChanged { .. } => "origin_changed",
        }
    }

    /// Round-level lines belong on the terminal at info. Hop lines are for
    /// the dashboard feed; logging every TTL at info hides the round.
    pub fn log_at_info(&self) -> bool {
        !matches!(
            self,
            PathEvent::HopObserved { .. } | PathEvent::NewEdge { .. }
        )
    }

    pub fn summary(&self) -> &str {
        match self {
            PathEvent::PathDiscovered { summary, .. }
            | PathEvent::PathChanged { summary, .. }
            | PathEvent::PlaceholderResolved { summary, .. }
            | PathEvent::NewEdge { summary, .. }
            | PathEvent::LatencySpike { summary, .. }
            | PathEvent::ProbeCompleted { summary, .. }
            | PathEvent::ProbeFailed { summary, .. }
            | PathEvent::ProbeStarted { summary, .. }
            | PathEvent::HopObserved { summary, .. }
            | PathEvent::ProbeRequested { summary, .. }
            | PathEvent::TargetPaused { summary, .. }
            | PathEvent::TargetResumed { summary, .. }
            | PathEvent::TargetUpdated { summary, .. }
            | PathEvent::TargetRemoved { summary, .. }
            | PathEvent::OriginChanged { summary, .. } => summary,
        }
    }

    pub fn ts_ms(&self) -> i64 {
        match self {
            PathEvent::PathDiscovered { ts_ms, .. }
            | PathEvent::PathChanged { ts_ms, .. }
            | PathEvent::PlaceholderResolved { ts_ms, .. }
            | PathEvent::NewEdge { ts_ms, .. }
            | PathEvent::LatencySpike { ts_ms, .. }
            | PathEvent::ProbeCompleted { ts_ms, .. }
            | PathEvent::ProbeFailed { ts_ms, .. }
            | PathEvent::ProbeStarted { ts_ms, .. }
            | PathEvent::HopObserved { ts_ms, .. }
            | PathEvent::ProbeRequested { ts_ms, .. }
            | PathEvent::TargetPaused { ts_ms, .. }
            | PathEvent::TargetResumed { ts_ms, .. }
            | PathEvent::TargetUpdated { ts_ms, .. }
            | PathEvent::TargetRemoved { ts_ms, .. }
            | PathEvent::OriginChanged { ts_ms, .. } => *ts_ms,
        }
    }
}

/// Extension point for notifiers and extra collectors that react to the graph.
///
/// Implement this and register it on [`EventBus`]. Return `Err` only for a
/// failure of the subscriber itself; pathweb logs it and continues with the
/// others. Do not panic.
pub trait Subscriber: Send + Sync {
    fn name(&self) -> &str;
    fn on_event(&self, event: &PathEvent) -> std::result::Result<(), String>;
}

/// Fan-out list plus a broadcast channel for the dashboard SSE stream.
/// Cloning the bus clones the `Arc`, not the subscriber list.
#[derive(Clone)]
pub struct EventBus {
    subs: Arc<Mutex<Vec<Arc<dyn Subscriber>>>>,
    live: broadcast::Sender<PathEvent>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    pub fn new() -> Self {
        let (live, _) = broadcast::channel(512);
        Self {
            subs: Arc::new(Mutex::new(Vec::new())),
            live,
        }
    }

    pub fn subscribe(&self, sub: Arc<dyn Subscriber>) {
        self.subs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(sub);
    }

    /// A receiver for one dashboard client. Lagged clients should resync
    /// the graph; the channel does not block the prober.
    pub fn subscribe_live(&self) -> broadcast::Receiver<PathEvent> {
        self.live.subscribe()
    }

    pub fn publish(&self, event: &PathEvent) {
        let _ = self.live.send(event.clone());
        let subs = self.subs.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for sub in subs {
            if let Err(err) = sub.on_event(event) {
                tracing::warn!(subscriber = sub.name(), %err, "event subscriber failed");
            }
        }
    }
}

/// Remembers which event-table ids have already been pushed to [`EventBus`],
/// so a row written by the CLI is announced once and a row this process just
/// wrote is not announced twice.
///
/// [`LiveHub::sync`] is the only publisher. It walks the `events` table in id
/// order under one lock, which is what keeps a hop line from leaping ahead of
/// the edge that was inserted a moment earlier.
#[derive(Clone)]
pub struct LiveHub {
    bus: EventBus,
    cursor: Arc<Mutex<i64>>,
    gate: Arc<Mutex<()>>,
}

impl LiveHub {
    pub fn new(bus: EventBus, cursor: i64) -> Self {
        Self {
            bus,
            cursor: Arc::new(Mutex::new(cursor)),
            gate: Arc::new(Mutex::new(())),
        }
    }

    pub fn bus(&self) -> EventBus {
        self.bus.clone()
    }

    pub fn cursor(&self) -> i64 {
        *self.cursor.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Publish every stored event newer than the cursor, in id order.
    /// A second caller waits, then finds nothing left to send.
    pub fn sync(&self, store: &crate::store::SqliteStore) -> crate::error::Result<()> {
        let _gate = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let rows = store.events_after(self.cursor())?;
            if rows.is_empty() {
                break;
            }
            for (id, event) in rows {
                {
                    let mut cursor = self.cursor.lock().unwrap_or_else(|e| e.into_inner());
                    if id <= *cursor {
                        continue;
                    }
                    *cursor = id;
                }
                self.bus.publish(&event);
            }
        }
        Ok(())
    }
}

/// Writes one line per event at info. This is the stand-in for a real
/// notifier: copy it, swap `tracing` for a webhook, and register the result.
pub struct LogSubscriber;

impl Subscriber for LogSubscriber {
    fn name(&self) -> &str {
        "log"
    }

    fn on_event(&self, event: &PathEvent) -> std::result::Result<(), String> {
        if event.log_at_info() {
            tracing::info!("{}", event.summary());
        } else {
            tracing::debug!("{}", event.summary());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountSub(AtomicUsize);

    impl Subscriber for CountSub {
        fn name(&self) -> &str {
            "count"
        }
        fn on_event(&self, _event: &PathEvent) -> std::result::Result<(), String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn publish_reaches_subscribers() {
        let bus = EventBus::new();
        let sub = Arc::new(CountSub(AtomicUsize::new(0)));
        bus.subscribe(sub.clone());
        bus.publish(&PathEvent::ProbeCompleted {
            ts_ms: 1,
            target: "example.com".into(),
            traces: 2,
            summary: "probed example.com (2 traces)".into(),
        });
        assert_eq!(sub.0.load(Ordering::SeqCst), 1);
        assert_eq!(
            PathEvent::ProbeCompleted {
                ts_ms: 1,
                target: "example.com".into(),
                traces: 2,
                summary: "x".into(),
            }
            .kind(),
            "probe_completed"
        );
    }

    #[test]
    fn hop_lines_stay_off_the_info_log() {
        let hop = PathEvent::HopObserved {
            ts_ms: 1,
            target: "example.com".into(),
            dst: "192.0.2.1".into(),
            protocol: "udp".into(),
            flow: "udp:50000:33434".into(),
            ttl: 1,
            hop: "*".into(),
            rtt_us: None,
            timeout: true,
            node_id: None,
            edge_id: None,
            fresh: true,
            summary: "example.com udp ttl 1 *".into(),
        };
        assert!(!hop.log_at_info());
        let started = PathEvent::ProbeStarted {
            ts_ms: 1,
            target: "example.com".into(),
            dst: String::new(),
            protocol: "udp".into(),
            flows: 2,
            summary: "round started example.com".into(),
        };
        assert!(started.log_at_info());
    }
}
