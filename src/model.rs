//! Shared values that cross the prober, the store, and the dashboard.
//!
//! A `RawTrace` is one flow-constant traceroute: the prober fills it, the
//! graph planner turns silent hops into stable identities, and the store
//! merges those identities into the global web. Keeping this struct free of
//! database ids means the mock prober and the real prober produce the same
//! input and tests can build traces by hand.

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

/// Probe protocol. The flow identity (what ECMP hashes) depends on this;
/// see `probe`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
#[value(rename_all = "lower")]
pub enum Protocol {
    Icmp,
    Udp,
    Tcp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Icmp => "icmp",
            Protocol::Udp => "udp",
            Protocol::Tcp => "tcp",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "icmp" => Some(Protocol::Icmp),
            "udp" => Some(Protocol::Udp),
            "tcp" => Some(Protocol::Tcp),
            _ => None,
        }
    }
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One TTL along a single flow. `addr` is `None` when nothing answered.
///
/// `responded` is separate from `addr` on purpose. The real prober only sets
/// an address when a packet came back. The mock prober sometimes keeps the
/// address and marks `responded: false` so loss shows up in the charts
/// without inventing a new placeholder on every unlucky round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawHop {
    pub ttl: u8,
    pub addr: Option<IpAddr>,
    pub rtt_us: Option<u64>,
    pub responded: bool,
}

/// One completed traceroute for one flow id.
#[derive(Clone, Debug)]
pub struct RawTrace {
    pub target_host: String,
    pub target_id: i64,
    /// Address we addressed the probes to. Always known, even when the
    /// destination never answers — that is what terminates the path.
    pub dst: IpAddr,
    pub proto: Protocol,
    /// Flow-constant source port, or the ICMP identifier.
    pub flow_src_port: u16,
    pub flow_dst_port: u16,
    pub hops: Vec<RawHop>,
    pub reached: bool,
    pub probed_at_ms: i64,
}

/// A monitoring target as stored. Probe fields that are `None` inherit the
/// daemon's global config, so a running process picks up an edit on the next
/// round without a restart.
#[derive(Clone, Debug, Serialize)]
pub struct Target {
    pub id: i64,
    pub host: String,
    pub interval_secs: i64,
    pub enabled: bool,
    pub last_probe_at_ms: Option<i64>,
    pub created_at_ms: i64,
    /// `idle` or `probing`.
    pub status: String,
    pub last_error: Option<String>,
    pub paused: bool,
    pub probe_requested: bool,
    /// Hidden from the schedule. Paths remain until a purge.
    pub archived: bool,
    /// Comma-separated `udp,icmp,tcp`, or `None` to inherit.
    pub protocols: Option<String>,
    /// Comma-separated `4,6`, or `None` to inherit.
    pub ip_versions: Option<String>,
    pub flows: Option<i64>,
    pub max_ttl: Option<i64>,
    pub timeout_ms: Option<i64>,
    pub path_count: i64,
}

impl Target {
    pub fn protocol_list(&self) -> Option<Vec<Protocol>> {
        self.protocols.as_deref().and_then(parse_protocols)
    }

    pub fn version_list(&self) -> Option<Vec<u8>> {
        self.ip_versions.as_deref().and_then(parse_versions)
    }

    /// When the next round is due. `None` while a round is already running
    /// or one has been requested.
    pub fn next_probe_at_ms(&self, now: i64) -> Option<i64> {
        if self.archived || self.status == "probing" || self.probe_requested {
            return None;
        }
        if self.paused {
            return None;
        }
        match self.last_probe_at_ms {
            Some(last) => Some(last + self.interval_secs.saturating_mul(1000)),
            None => Some(now),
        }
    }
}

pub fn parse_protocols(s: &str) -> Option<Vec<Protocol>> {
    let mut out = Vec::new();
    for part in s.split(|c: char| c == ',' || c.is_whitespace()) {
        if part.is_empty() {
            continue;
        }
        out.push(Protocol::parse(part)?);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

pub fn parse_versions(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for part in s.split(|c: char| c == ',' || c.is_whitespace()) {
        match part {
            "4" | "v4" | "ipv4" => out.push(4),
            "6" | "v6" | "ipv6" => out.push(6),
            "" => {}
            _ => return None,
        }
    }
    out.sort_unstable();
    out.dedup();
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

pub fn format_protocols(list: &[Protocol]) -> String {
    list.iter()
        .map(|p| p.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

pub fn format_versions(list: &[u8]) -> String {
    list.iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

#[derive(Clone, Debug)]
pub struct GraphQuery {
    pub target_host: Option<String>,
    pub ip_version: Option<u8>,
    pub protocol: Option<Protocol>,
    pub since_ms: i64,
    pub until_ms: i64,
    /// An edge whose last observation is older than this, relative to
    /// `until_ms`, is still returned but flagged stale so the UI can fade it.
    pub stale_after_ms: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct GraphNode {
    pub id: i64,
    pub kind: String,
    pub ip: Option<String>,
    pub ip_version: Option<u8>,
    pub label: String,
    pub ptr: Option<String>,
    pub asn: Option<u32>,
    pub as_name: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub min_ttl: u8,
    pub targets: Vec<String>,
    pub avg_rtt_us: Option<f64>,
    pub loss_pct: Option<f64>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub stale: bool,
    pub is_target: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct GraphEdge {
    pub id: i64,
    pub source: i64,
    pub target: i64,
    pub first_seen: i64,
    pub last_seen: i64,
    pub seen_count: i64,
    pub avg_rtt_us: Option<f64>,
    pub stale: bool,
    pub targets: Vec<String>,
    pub ip_versions: Vec<u8>,
}

#[derive(Clone, Debug, Serialize)]
pub struct GraphDto {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub generated_at_ms: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct LatencyBucket {
    pub start_ms: i64,
    pub end_ms: i64,
    pub min_us: Option<u64>,
    pub max_us: Option<u64>,
    pub avg_us: Option<f64>,
    pub p90_us: Option<u64>,
    pub samples: u64,
    pub losses: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct LatencySummary {
    pub min_us: Option<u64>,
    pub max_us: Option<u64>,
    pub avg_us: Option<f64>,
    pub p90_us: Option<u64>,
    pub samples: u64,
    pub losses: u64,
    pub loss_pct: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct LatencyReport {
    pub subject: String,
    pub buckets: Vec<LatencyBucket>,
    pub summary: LatencySummary,
}

/// One node for the detail panel. Unlike [`GraphNode`], this is not limited
/// to the current dashboard filter.
#[derive(Clone, Debug, Serialize)]
pub struct NodeRecord {
    pub id: i64,
    pub kind: String,
    pub ip: Option<String>,
    pub ip_version: Option<u8>,
    pub label: String,
    pub ptr: Option<String>,
    pub asn: Option<u32>,
    pub as_name: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub targets: Vec<String>,
    pub merged_into: Option<i64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct StoredEvent {
    pub id: i64,
    pub ts_ms: i64,
    pub kind: String,
    pub summary: String,
    pub payload: serde_json::Value,
}

/// Wall clock in unix milliseconds. All stored timestamps use this unit so the
/// browser and SQLite agree without a timezone crate.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Collapse IPv4-mapped IPv6 into IPv4 so the same host is one node.
pub fn canon(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

pub fn ip_version(ip: IpAddr) -> u8 {
    if ip.is_ipv4() {
        4
    } else {
        6
    }
}

/// Stable id for "this flow". ECMP paths are compared per flow key so a
/// change of route on the same flow emits `PathChanged` instead of looking
/// like a brand new target.
pub fn flow_key(proto: Protocol, src_port: u16, dst_port: u16) -> String {
    format!("{proto}:{src_port}:{dst_port}")
}

/// Hosts are stored as the user typed them and later passed to the resolver.
/// Reject path separators so a target cannot escape the URL or the config file.
pub fn validate_host(host: &str) -> std::result::Result<&str, String> {
    let host = host.trim();
    if host.is_empty() || host.len() > 253 {
        return Err("host must be 1–253 characters".into());
    }
    if host
        .chars()
        .any(|c| c.is_whitespace() || "/\\?#".contains(c))
    {
        return Err("host cannot contain whitespace or / \\ ? #".into());
    }
    Ok(host)
}
