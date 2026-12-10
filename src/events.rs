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
        }
    }

    pub fn summary(&self) -> &str {
        match self {
            PathEvent::PathDiscovered { summary, .. }
            | PathEvent::PathChanged { summary, .. }
            | PathEvent::PlaceholderResolved { summary, .. }
            | PathEvent::NewEdge { summary, .. }
            | PathEvent::LatencySpike { summary, .. }
            | PathEvent::ProbeCompleted { summary, .. }
            | PathEvent::ProbeFailed { summary, .. } => summary,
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
            | PathEvent::ProbeFailed { ts_ms, .. } => *ts_ms,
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

/// Fan-out list. Cloning the bus clones the `Arc`, not the subscriber list.
#[derive(Clone, Default)]
pub struct EventBus {
    subs: Arc<Mutex<Vec<Arc<dyn Subscriber>>>>,
}

impl EventBus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn subscribe(&self, sub: Arc<dyn Subscriber>) {
        self.subs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(sub);
    }

    pub fn publish(&self, event: &PathEvent) {
        let subs = self.subs.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for sub in subs {
            if let Err(err) = sub.on_event(event) {
                tracing::warn!(subscriber = sub.name(), %err, "event subscriber failed");
            }
        }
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
        tracing::info!(kind = event.kind(), summary = event.summary(), "path event");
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
}
