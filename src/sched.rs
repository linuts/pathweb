//! The monitoring loop.
//!
//! Each target has its own interval. The loop wakes once a second, claims
//! whatever is due, and traces it before sleeping again. Claiming
//! (`last_probe_at`) happens before the trace so a slow target is not started
//! a second time by the next tick — probes run one target at a time, which
//! keeps the raw sockets and the packet rate limit honest.
//!
//! Live mode resolves the host, traces every requested protocol and address
//! family, ingests each flow, then enriches new addresses off the probe path
//! (DNS can block). Mock mode skips sockets and DNS and replays the built-in
//! fabric so the dashboard moves without `CAP_NET_RAW`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;

use crate::config::ProbeSettings;
use crate::enrich::{Enricher, HostInfo};
use crate::error::Result;
use crate::events::{EventBus, PathEvent};
use crate::model::{now_ms, Target};
use crate::probe::mock::{self, MockProber};
use crate::probe::{resolve_host, RealProber, TraceJob};
use crate::store::{IngestOpts, SqliteStore};

pub enum Mode {
    Live(RealProber),
    Mock(MockProber),
}

pub struct Scheduler {
    pub store: Arc<SqliteStore>,
    pub bus: EventBus,
    pub settings: ProbeSettings,
    pub mode: Mode,
    pub enricher: Arc<dyn Enricher>,
    cache: Mutex<HashMap<IpAddr, HostInfo>>,
}

impl Scheduler {
    pub fn new(
        store: Arc<SqliteStore>,
        bus: EventBus,
        settings: ProbeSettings,
        mode: Mode,
        enricher: Arc<dyn Enricher>,
    ) -> Self {
        Self {
            store,
            bus,
            settings,
            mode,
            enricher,
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                break;
            }
            if let Err(err) = self.tick().await {
                tracing::error!(%err, "scheduler tick failed");
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    }

    async fn tick(&self) -> Result<()> {
        let due = self.store.due_targets(now_ms())?;
        for target in due {
            // Claim before tracing. A crash mid-trace waits one interval
            // instead of hot-looping the same target.
            self.store.mark_probed(target.id, now_ms())?;
            match self.probe_target(&target).await {
                Ok(traces) => {
                    let event = PathEvent::ProbeCompleted {
                        ts_ms: now_ms(),
                        target: target.host.clone(),
                        traces,
                        summary: format!("probed {} ({} traces)", target.host, traces),
                    };
                    self.store.record_event(&event)?;
                    self.bus.publish(&event);
                }
                Err(err) => {
                    let event = PathEvent::ProbeFailed {
                        ts_ms: now_ms(),
                        target: target.host.clone(),
                        error: err.to_string(),
                        summary: format!("probe failed for {}: {err}", target.host),
                    };
                    self.store.record_event(&event)?;
                    self.bus.publish(&event);
                    tracing::warn!(target = %target.host, %err, "target probe failed");
                }
            }
        }
        Ok(())
    }

    async fn probe_target(&self, target: &Target) -> Result<usize> {
        let opts = IngestOpts {
            record_events: true,
            detect_spikes: true,
            spike_factor: self.settings.spike_factor,
            spike_floor_us: self.settings.spike_floor_ms.saturating_mul(1000),
            phase: crate::store::IngestPhase::Complete,
        };
        match &self.mode {
            Mode::Mock(prober) => {
                let traces = prober.traces_for(
                    target.id,
                    &target.host,
                    now_ms(),
                    &self.settings.ip_versions,
                    &self.settings.protocols,
                    self.settings.flows,
                );
                let n = traces.len();
                for trace in traces {
                    self.finish_trace(&trace, &opts).await?;
                }
                mock::apply_labels(&self.store)?;
                Ok(n)
            }
            Mode::Live(prober) => {
                let addrs = resolve_host(&target.host, &self.settings.ip_versions).await?;
                self.store.replace_addrs(target.id, &addrs, now_ms())?;
                let mut n = 0usize;
                for addr in addrs {
                    for proto in &self.settings.protocols {
                        let job = TraceJob {
                            target_host: target.host.clone(),
                            target_id: target.id,
                            dst: addr,
                            proto: *proto,
                            max_ttl: self.settings.max_ttl,
                            timeout: Duration::from_millis(self.settings.timeout_ms.max(50)),
                            flows: self.settings.flows.max(1),
                            udp_port: self.settings.udp_port,
                            tcp_port: self.settings.tcp_port,
                        };
                        let traces = prober.trace(&job).await?;
                        for trace in traces {
                            self.finish_trace(&trace, &opts).await?;
                            n += 1;
                        }
                    }
                }
                Ok(n)
            }
        }
    }

    async fn finish_trace(&self, trace: &crate::model::RawTrace, opts: &IngestOpts) -> Result<()> {
        let outcome = self.store.ingest(trace, opts)?;
        for event in &outcome.events {
            self.bus.publish(event);
        }
        self.enrich(trace).await;
        Ok(())
    }

    async fn enrich(&self, trace: &crate::model::RawTrace) {
        for hop in &trace.hops {
            let Some(ip) = hop.addr else { continue };
            let cached = self
                .cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&ip)
                .cloned();
            let info = if let Some(info) = cached {
                info
            } else {
                let enricher = Arc::clone(&self.enricher);
                let looked = tokio::time::timeout(
                    Duration::from_millis(1500),
                    tokio::task::spawn_blocking(move || enricher.enrich(ip)),
                )
                .await;
                let info = match looked {
                    Ok(Ok(info)) => info,
                    Ok(Err(err)) => {
                        tracing::debug!(%err, %ip, "enrichment task failed");
                        HostInfo::default()
                    }
                    Err(_) => {
                        tracing::debug!(%ip, "enrichment timed out");
                        HostInfo::default()
                    }
                };
                self.cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(ip, info.clone());
                info
            };
            if !info.is_empty() {
                if let Err(err) = self.store.apply_enrichment(ip, &info) {
                    tracing::debug!(%err, %ip, "could not store enrichment");
                }
            }
        }
    }
}
