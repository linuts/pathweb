//! The monitoring loop.
//!
//! Each target has its own interval. The loop wakes several times a second,
//! claims whatever is due, and traces it. A newly added host, or one with
//! `probe_requested` set by the CLI or the dashboard, is due immediately.
//! Claiming (`begin_probe`) happens before the trace so a slow target is not
//! started a second time by the next tick — probes run one target at a time,
//! which keeps the raw sockets and the packet rate limit honest.
//!
//! Each TTL is ingested as soon as it returns ([`IngestPhase::Growing`]) and
//! the closed path is written when the flow finishes ([`IngestPhase::Finalize`]).
//! The dashboard hears those rows through [`crate::events::LiveHub`].
//!
//! Mock mode skips sockets and DNS and replays the built-in fabric one hop at
//! a time so the same live path runs without `CAP_NET_RAW`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;

use crate::config::ProbeSettings;
use crate::enrich::{Enricher, HostInfo};
use crate::error::Result;
use crate::events::{LiveHub, PathEvent};
use crate::model::{flow_key, now_ms, Protocol, RawTrace, Target};
use crate::probe::mock::{self, MockProber};
use crate::probe::{flow_ports, resolve_host, RealProber, TraceJob};
use crate::store::{IngestOpts, IngestOutcome, IngestPhase, SqliteStore};

pub enum Mode {
    Live(RealProber),
    Mock(MockProber),
}

/// The probe settings for one round, after per-target overrides replace the
/// process-wide config. `None` on the target means "inherit".
#[derive(Clone, Debug)]
pub struct RoundPlan {
    pub protocols: Vec<Protocol>,
    pub versions: Vec<u8>,
    pub flows: u16,
    pub max_ttl: u8,
    pub timeout: Duration,
    pub udp_port: u16,
    pub tcp_port: u16,
}

pub fn round_plan(target: &Target, settings: &ProbeSettings) -> RoundPlan {
    let protocols = target
        .protocol_list()
        .filter(|list| !list.is_empty())
        .unwrap_or_else(|| settings.protocols.clone());
    let versions = target
        .version_list()
        .filter(|list| !list.is_empty())
        .unwrap_or_else(|| settings.ip_versions.clone());
    let flows = u16::try_from(
        target
            .flows
            .unwrap_or(i64::from(settings.flows))
            .clamp(1, 32),
    )
    .unwrap_or(1);
    let max_ttl = u8::try_from(
        target
            .max_ttl
            .unwrap_or(i64::from(settings.max_ttl))
            .clamp(1, 64),
    )
    .unwrap_or(1);
    let timeout_ms = u64::try_from(
        target
            .timeout_ms
            .unwrap_or(i64::try_from(settings.timeout_ms).unwrap_or(i64::MAX))
            .clamp(50, 30_000),
    )
    .unwrap_or(50);
    RoundPlan {
        protocols,
        versions,
        flows,
        max_ttl,
        timeout: Duration::from_millis(timeout_ms),
        udp_port: settings.udp_port,
        tcp_port: settings.tcp_port,
    }
}

pub struct Scheduler {
    pub store: Arc<SqliteStore>,
    pub hub: LiveHub,
    pub settings: ProbeSettings,
    pub mode: Mode,
    pub enricher: Arc<dyn Enricher>,
    cache: Mutex<HashMap<IpAddr, HostInfo>>,
    public_ip: Mutex<Option<(i64, Option<String>)>>,
}

impl Scheduler {
    pub fn new(
        store: Arc<SqliteStore>,
        hub: LiveHub,
        settings: ProbeSettings,
        mode: Mode,
        enricher: Arc<dyn Enricher>,
    ) -> Self {
        Self {
            store,
            hub,
            settings,
            mode,
            enricher,
            cache: Mutex::new(HashMap::new()),
            public_ip: Mutex::new(None),
        }
    }

    async fn note_origin(&self) -> Result<crate::store::OriginUpdate> {
        let mut snap = crate::origin::detect_local();
        let now = now_ms();
        let cached = self
            .public_ip
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let fresh = cached
            .as_ref()
            .is_some_and(|(at, _)| now - at < 10 * 60 * 1000);
        if let Some((_, ip)) = cached.filter(|_| fresh) {
            snap.public_ip = ip;
        } else {
            let looked = tokio::task::spawn_blocking(crate::origin::lookup_public_ip).await;
            let ip = looked.unwrap_or(None);
            *self.public_ip.lock().unwrap_or_else(|e| e.into_inner()) = Some((now, ip.clone()));
            snap.public_ip = ip;
        }
        if let Some(ip) = snap
            .public_ip
            .as_deref()
            .and_then(|s| s.parse::<IpAddr>().ok())
        {
            let enricher = Arc::clone(&self.enricher);
            let looked = tokio::time::timeout(
                Duration::from_millis(400),
                tokio::task::spawn_blocking(move || enricher.enrich(ip)),
            )
            .await;
            if let Ok(Ok(info)) = looked {
                snap.asn = info.asn;
                snap.network_name = info.as_name;
            }
        }
        let update = self.store.record_origin(&snap, now)?;
        if update.changed {
            let from = update
                .previous_label
                .clone()
                .unwrap_or_else(|| "previous network".into());
            self.remember(&PathEvent::OriginChanged {
                ts_ms: now,
                from_label: from.clone(),
                to_label: update.label.clone(),
                to_key: update.key.clone(),
                summary: format!("origin changed from {from} to {}", update.label),
            })?;
        }
        Ok(update)
    }

    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) {
        if let Err(err) = self.store.recover_stuck_probes() {
            tracing::error!(%err, "could not recover an interrupted probe");
        }
        loop {
            if *shutdown.borrow() {
                break;
            }
            if let Err(err) = self.hub.sync(&self.store) {
                tracing::debug!(%err, "could not publish stored events");
            }
            if let Err(err) = self.tick(&shutdown).await {
                tracing::error!(%err, "scheduler tick failed");
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(200)) => {}
            }
        }
    }

    async fn tick(&self, shutdown: &watch::Receiver<bool>) -> Result<()> {
        let due = self.store.due_targets(now_ms())?;
        for target in due {
            if *shutdown.borrow() {
                break;
            }
            self.store.begin_probe(target.id, now_ms())?;
            match self.probe_target(&target, shutdown).await {
                Ok(traces) => {
                    self.remember(&PathEvent::ProbeCompleted {
                        ts_ms: now_ms(),
                        target: target.host.clone(),
                        traces,
                        summary: format!("probed {} ({} traces)", target.host, traces),
                    })?;
                }
                Err(err) => {
                    let message = err.to_string();
                    let _ = self.store.end_probe(target.id, Some(&message));
                    self.remember(&PathEvent::ProbeFailed {
                        ts_ms: now_ms(),
                        target: target.host.clone(),
                        error: message.clone(),
                        summary: format!("probe failed for {}: {message}", target.host),
                    })?;
                    tracing::debug!(target = %target.host, %err, "target probe failed");
                }
            }
        }
        Ok(())
    }

    async fn probe_target(
        &self,
        target: &Target,
        shutdown: &watch::Receiver<bool>,
    ) -> Result<usize> {
        let origin = self.note_origin().await?;
        let plan = round_plan(target, &self.settings);
        self.remember(&PathEvent::ProbeStarted {
            ts_ms: now_ms(),
            target: target.host.clone(),
            dst: String::new(),
            protocol: plan
                .protocols
                .iter()
                .map(|p| p.as_str())
                .collect::<Vec<_>>()
                .join(","),
            flows: plan.flows,
            summary: format!("{} · {}", round_line(target, &plan), origin.label),
        })?;
        let outcome = self.run_round(target, &plan, shutdown, &origin).await;
        match outcome {
            Ok((n, note)) => {
                self.store.end_probe(target.id, note.as_deref())?;
                Ok(n)
            }
            Err(err) => {
                let message = err.to_string();
                let _ = self.store.end_probe(target.id, Some(&message));
                Err(err)
            }
        }
    }

    async fn run_round(
        &self,
        target: &Target,
        plan: &RoundPlan,
        shutdown: &watch::Receiver<bool>,
        origin: &crate::store::OriginUpdate,
    ) -> Result<(usize, Option<String>)> {
        let opts = IngestOpts {
            record_events: true,
            detect_spikes: true,
            spike_factor: self.settings.spike_factor,
            spike_floor_us: self.settings.spike_floor_ms.saturating_mul(1000),
            phase: IngestPhase::Complete,
            origin_key: origin.key.clone(),
            origin_id: Some(origin.id),
            origin_node_id: Some(origin.node_id),
            origin_label: origin.label.clone(),
        };
        match &self.mode {
            Mode::Mock(prober) => {
                let traces = prober.traces_for(
                    target.id,
                    &target.host,
                    now_ms(),
                    &plan.versions,
                    &plan.protocols,
                    plan.flows,
                );
                let n = traces.len();
                for trace in traces {
                    if *shutdown.borrow() {
                        break;
                    }
                    self.drip_trace(&trace, &opts).await?;
                }
                mock::apply_labels(&self.store)?;
                Ok((n, None))
            }
            Mode::Live(prober) => {
                let addrs = resolve_host(&target.host, &plan.versions).await?;
                self.store.replace_addrs(target.id, &addrs, now_ms())?;
                let mut n = 0usize;
                let mut notes: Vec<String> = Vec::new();
                for addr in addrs {
                    if *shutdown.borrow() {
                        break;
                    }
                    for proto in &plan.protocols {
                        if *shutdown.borrow() {
                            break;
                        }
                        let job = TraceJob {
                            target_host: target.host.clone(),
                            target_id: target.id,
                            dst: addr,
                            proto: *proto,
                            max_ttl: plan.max_ttl,
                            timeout: plan.timeout,
                            flows: plan.flows.max(1),
                            udp_port: plan.udp_port,
                            tcp_port: plan.tcp_port,
                        };
                        let store = Arc::clone(&self.store);
                        let hub = self.hub.clone();
                        let opts_hop = opts.clone();
                        let on_hop = move |trace: &RawTrace| {
                            ingest_phase(&store, &hub, trace, IngestPhase::Growing, &opts_hop);
                        };
                        match prober.trace_with(&job, on_hop).await {
                            Ok(traces) => {
                                for trace in traces {
                                    ingest_phase(
                                        &self.store,
                                        &self.hub,
                                        &trace,
                                        IngestPhase::Finalize,
                                        &opts,
                                    );
                                    self.enrich(&trace).await;
                                    n += 1;
                                }
                            }
                            Err(err) => {
                                let line = format!("{proto} {addr}: {err}");
                                tracing::warn!(target = %target.host, "{line}");
                                notes.push(line);
                            }
                        }
                    }
                }
                if n == 0 && !notes.is_empty() {
                    return Err(crate::error::Error::Msg(notes.join("; ")));
                }
                let note = if notes.is_empty() {
                    None
                } else {
                    Some(notes.join("; "))
                };
                Ok((n, note))
            }
        }
    }

    async fn drip_trace(&self, trace: &RawTrace, opts: &IngestOpts) -> Result<()> {
        let mut partial = trace.clone();
        partial.hops.clear();
        partial.reached = false;
        for hop in &trace.hops {
            partial.hops.push(hop.clone());
            partial.reached = hop.responded && hop.addr == Some(trace.dst);
            ingest_phase(&self.store, &self.hub, &partial, IngestPhase::Growing, opts);
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        ingest_phase(&self.store, &self.hub, trace, IngestPhase::Finalize, opts);
        Ok(())
    }

    fn remember(&self, event: &PathEvent) -> Result<()> {
        self.store.record_event(event)?;
        self.hub.sync(&self.store)?;
        Ok(())
    }

    async fn enrich(&self, trace: &RawTrace) {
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

fn round_line(target: &Target, plan: &RoundPlan) -> String {
    let protocols = plan
        .protocols
        .iter()
        .map(|p| p.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let versions = if plan.versions.is_empty() {
        "v4+v6".to_string()
    } else {
        plan.versions
            .iter()
            .map(|v| format!("v{v}"))
            .collect::<Vec<_>>()
            .join("+")
    };
    let mut flows = Vec::new();
    for proto in &plan.protocols {
        for index in 0..plan.flows {
            let (src, dst) = flow_ports(*proto, index, plan.udp_port, plan.tcp_port);
            if *proto == Protocol::Icmp {
                flows.push(format!("icmp:{src}"));
            } else {
                flows.push(format!("{proto}:{src}->{dst}"));
            }
        }
    }
    format!(
        "round started {} ({protocols}, {versions}, {}, ttl {}, timeout {}ms)",
        target.host,
        flows.join(" "),
        plan.max_ttl,
        plan.timeout.as_millis()
    )
}

fn ingest_phase(
    store: &SqliteStore,
    hub: &LiveHub,
    trace: &RawTrace,
    phase: IngestPhase,
    opts: &IngestOpts,
) {
    let opts = IngestOpts {
        phase,
        ..opts.clone()
    };
    match store.ingest(trace, &opts) {
        Ok(outcome) => {
            if let Err(err) = hub.sync(store) {
                tracing::debug!(%err, "could not publish ingest events");
            }
            if phase == IngestPhase::Growing {
                if let Some(event) = hop_event(trace, &outcome, &opts.origin_label) {
                    if let Err(err) = store.record_event(&event) {
                        tracing::debug!(%err, "could not store hop event");
                    } else if let Err(err) = hub.sync(store) {
                        tracing::debug!(%err, "could not publish hop event");
                    }
                }
            }
        }
        Err(err) => {
            tracing::warn!(%err, target = %trace.target_host, "ingest failed");
        }
    }
}

fn hop_event(trace: &RawTrace, outcome: &IngestOutcome, origin: &str) -> Option<PathEvent> {
    let hop = trace.hops.last()?;
    let name = match hop.addr {
        Some(ip) if hop.responded => ip.to_string(),
        _ => "*".to_string(),
    };
    let rtt = hop
        .rtt_us
        .map(|us| format!(" {:.1} ms", us as f64 / 1000.0))
        .unwrap_or_default();
    Some(PathEvent::HopObserved {
        ts_ms: trace.probed_at_ms,
        target: trace.target_host.clone(),
        dst: trace.dst.to_string(),
        protocol: trace.proto.as_str().to_string(),
        flow: flow_key(trace.proto, trace.flow_src_port, trace.flow_dst_port),
        ttl: hop.ttl,
        hop: name.clone(),
        rtt_us: hop.rtt_us,
        timeout: !hop.responded,
        node_id: outcome.focus_node_id,
        edge_id: outcome.focus_edge_id,
        fresh: true,
        summary: format!(
            "{} {} ttl {} {name}{rtt}{}",
            trace.target_host,
            trace.proto,
            hop.ttl,
            if origin.is_empty() {
                String::new()
            } else {
                format!(" · {origin}")
            }
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Protocol;

    fn settings() -> ProbeSettings {
        ProbeSettings {
            max_ttl: 20,
            timeout_ms: 800,
            flows: 2,
            protocols: vec![Protocol::Udp, Protocol::Icmp],
            ip_versions: vec![4, 6],
            pps: 32,
            udp_port: 33434,
            tcp_port: 443,
            ..ProbeSettings::default()
        }
    }

    fn target() -> Target {
        Target {
            id: 1,
            host: "example.com".into(),
            interval_secs: 120,
            enabled: true,
            last_probe_at_ms: None,
            created_at_ms: 0,
            status: "idle".into(),
            last_error: None,
            paused: false,
            probe_requested: false,
            archived: false,
            protocols: None,
            ip_versions: None,
            flows: None,
            max_ttl: None,
            timeout_ms: None,
            path_count: 0,
        }
    }

    #[test]
    fn unset_overrides_inherit_the_daemon_config() {
        let plan = round_plan(&target(), &settings());
        assert_eq!(plan.protocols, vec![Protocol::Udp, Protocol::Icmp]);
        assert_eq!(plan.versions, vec![4, 6]);
        assert_eq!(plan.flows, 2);
        assert_eq!(plan.max_ttl, 20);
        assert_eq!(plan.timeout, Duration::from_millis(800));
    }

    #[test]
    fn target_overrides_replace_the_daemon_config() {
        let mut target = target();
        target.protocols = Some("tcp".into());
        target.ip_versions = Some("4".into());
        target.flows = Some(4);
        target.max_ttl = Some(12);
        target.timeout_ms = Some(250);
        let plan = round_plan(&target, &settings());
        assert_eq!(plan.protocols, vec![Protocol::Tcp]);
        assert_eq!(plan.versions, vec![4]);
        assert_eq!(plan.flows, 4);
        assert_eq!(plan.max_ttl, 12);
        assert_eq!(plan.timeout, Duration::from_millis(250));
        let line = round_line(&target, &plan);
        assert!(line.contains("round started example.com"));
        assert!(line.contains("tcp"));
        assert!(line.contains("v4"));
    }
}
