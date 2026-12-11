//! A deterministic multipath fabric for tests and `pathweb demo`.
//!
//! The topology is a small ISP drawn with documentation addresses
//! (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32). Every
//! target shares the CPE, an unknown aggregation hop, and the ISP edge, then
//! splits. Even and odd flow ids take different core routers, which is the
//! ECMP case the real prober is looking for. Google's peer address changes at
//! `peer_shift_ms` so a seeded history contains an edge that goes stale.
//!
//! Loss is applied without dropping the address: a real timeout would hide
//! the IP and create a placeholder, and doing that at random would fill the
//! demo graph with ghosts. The silent aggregation hop is a true placeholder
//! (no address). About one sample in forty on the other hops is stored as a
//! loss so the candles have a loss count, while the node stays put.
//!
//! Labels and ASNs are applied through the same enrichment hook a real PTR
//! or offline table uses. They are fiction, on purpose.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::enrich::HostInfo;
use crate::error::Result;
use crate::model::{Protocol, RawHop, RawTrace};
use crate::store::{IngestOpts, SqliteStore};

const CPE4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const AGG4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const CORE_A4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);
const CORE_B4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 11);
const EDGE4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 20);
const GOOG_OLD4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 29);
const GOOG_NEW4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 30);
const GOOG_DST4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 55);
const YAHOO_PEER4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 40);
const YAHOO_DST4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 80);
const CF_PEER4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 40);
const CF_DST4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 80);

const CPE6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 1, 0, 0, 0, 1);
const AGG6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 2, 0, 0, 0, 1);
const CORE_A6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 3, 0, 0, 0, 0xa);
const CORE_B6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 3, 0, 0, 0, 0xb);
const EDGE6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 4, 0, 0, 0, 1);
const GOOG_OLD6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 1, 1, 0, 0, 0, 2);
const GOOG_NEW6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 1, 1, 0, 0, 0, 1);
const GOOG_DST6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 1, 2, 0, 0, 0, 1);
const YAHOO_PEER6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 2, 1, 0, 0, 0, 1);
const YAHOO_DST6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 2, 2, 0, 0, 0, 1);
const CF_PEER6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 3, 1, 0, 0, 0, 1);
const CF_DST6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 3, 2, 0, 0, 0, 1);

#[derive(Clone, Copy, Debug)]
enum Kind {
    Google,
    Yahoo,
    Cloudflare,
    Other,
}

#[derive(Clone, Copy)]
enum Slot {
    Ip {
        addr: IpAddr,
        base_ms: f64,
        salt: u64,
    },
    Star,
}

impl Slot {
    fn v4(addr: Ipv4Addr, base_ms: f64, salt: u64) -> Self {
        Slot::Ip {
            addr: IpAddr::V4(addr),
            base_ms,
            salt,
        }
    }
    fn v6(addr: Ipv6Addr, base_ms: f64, salt: u64) -> Self {
        Slot::Ip {
            addr: IpAddr::V6(addr),
            base_ms,
            salt,
        }
    }
}

/// `peer_shift_ms` is the instant Google's peer moves from the old address
/// to the new one. Traces strictly before that instant use the old peer.
#[derive(Clone, Debug)]
pub struct MockProber {
    pub peer_shift_ms: i64,
}

impl MockProber {
    pub fn traces_for(
        &self,
        target_id: i64,
        host: &str,
        now_ms: i64,
        versions: &[u8],
        protocols: &[Protocol],
        flows: u16,
    ) -> Vec<RawTrace> {
        let mut out = Vec::new();
        let flows = flows.max(1);
        for &ver in versions {
            if ver != 4 && ver != 6 {
                continue;
            }
            for &proto in protocols {
                for flow in 0..flows {
                    let slots = if ver == 6 {
                        v6_slots(host, flow, now_ms, self.peer_shift_ms)
                    } else {
                        v4_slots(host, flow, now_ms, self.peer_shift_ms)
                    };
                    if let Some(trace) =
                        slots_to_trace(target_id, host, proto, flow, now_ms, &slots)
                    {
                        out.push(trace);
                    }
                }
            }
        }
        out
    }
}

/// Insert six hours of history, one sample every five minutes, for the three
/// built-in targets. Returns the number of traces stored.
pub fn seed_history(store: &SqliteStore, prober: &MockProber, now_ms: i64) -> Result<usize> {
    let targets = [
        ("google.com", 30i64),
        ("yahoo.com", 45),
        ("cloudflare.com", 60),
    ];
    let mut ids = Vec::new();
    for (host, interval) in targets {
        ids.push(store.upsert_target(host, interval, true)?);
    }
    let opts = IngestOpts {
        record_events: false,
        detect_spikes: false,
        ..IngestOpts::default()
    };
    let start = now_ms - 6 * 60 * 60 * 1000;
    let step = 5 * 60 * 1000;
    let mut n = 0usize;
    let mut ts = start;
    while ts <= now_ms {
        for target in &ids {
            let traces =
                prober.traces_for(target.id, &target.host, ts, &[4, 6], &[Protocol::Udp], 2);
            for trace in traces {
                store.ingest(&trace, &opts)?;
                n += 1;
            }
        }
        ts += step;
    }
    apply_labels(store)?;
    Ok(n)
}

pub fn apply_labels(store: &SqliteStore) -> Result<()> {
    for (ip, asn, name, city, country) in METADATA {
        let addr: IpAddr = match ip.parse() {
            Ok(ip) => ip,
            Err(_) => continue,
        };
        store.apply_enrichment(
            addr,
            &HostInfo {
                ptr: Some((*name).to_string()),
                asn: Some(*asn),
                as_name: Some(as_name(*asn).to_string()),
                country: Some((*country).to_string()),
                city: Some((*city).to_string()),
                latitude: None,
                longitude: None,
            },
        )?;
    }
    Ok(())
}

fn as_name(asn: u32) -> &'static str {
    match asn {
        64501 => "HOME-NET",
        64510 => "EXAMPLE-ISP",
        15169 => "GOOGLE",
        36636 => "YAHOO-EX",
        13335 => "CLOUDFLARE",
        _ => "OTHER-NET",
    }
}

fn kind_of(host: &str) -> Kind {
    let trimmed = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let name = trimmed.strip_prefix("www.").unwrap_or(&trimmed);
    match name {
        "google.com" => Kind::Google,
        "yahoo.com" => Kind::Yahoo,
        "cloudflare.com" => Kind::Cloudflare,
        _ => Kind::Other,
    }
}

fn fnv(s: &str) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for b in s.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn v4_slots(host: &str, flow: u16, now_ms: i64, shift: i64) -> Vec<Slot> {
    let mut slots = shared_v4(flow);
    match kind_of(host) {
        Kind::Google => {
            if now_ms < shift {
                slots.push(Slot::v4(GOOG_OLD4, 33.0, 29));
            } else {
                slots.push(Slot::v4(GOOG_NEW4, 31.5, 30));
            }
            slots.push(Slot::v4(GOOG_DST4, 36.0, 55));
        }
        Kind::Yahoo => {
            slots.push(Slot::v4(YAHOO_PEER4, 34.0, 40));
            slots.push(Slot::v4(YAHOO_DST4, 41.0, 80));
        }
        Kind::Cloudflare => {
            slots.push(Slot::v4(CF_PEER4, 30.0, 40));
            if flow % 2 == 1 {
                slots.push(Slot::Star);
            }
            slots.push(Slot::v4(CF_DST4, 35.0, 80));
        }
        Kind::Other => {
            let h = fnv(host);
            let peer = Ipv4Addr::new(203, 0, 113, 50 + (h % 40) as u8);
            let dest = Ipv4Addr::new(198, 51, 100, 100 + ((h / 7) % 50) as u8);
            slots.push(Slot::v4(peer, 32.0, h));
            slots.push(Slot::v4(dest, 40.0, h ^ 0xff));
        }
    }
    slots
}

fn v6_slots(host: &str, flow: u16, now_ms: i64, shift: i64) -> Vec<Slot> {
    let mut slots = vec![
        Slot::v6(CPE6, 1.6, 101),
        Slot::Star,
        Slot::v6(AGG6, 9.0, 103),
        if flow % 2 == 0 {
            Slot::v6(CORE_A6, 16.0, 110)
        } else {
            Slot::v6(CORE_B6, 18.0, 111)
        },
        Slot::v6(EDGE6, 25.0, 120),
    ];
    match kind_of(host) {
        Kind::Google => {
            if now_ms < shift {
                slots.push(Slot::v6(GOOG_OLD6, 34.0, 129));
            } else {
                slots.push(Slot::v6(GOOG_NEW6, 32.0, 130));
            }
            slots.push(Slot::v6(GOOG_DST6, 37.0, 155));
        }
        Kind::Yahoo => {
            slots.push(Slot::v6(YAHOO_PEER6, 35.0, 140));
            slots.push(Slot::v6(YAHOO_DST6, 42.0, 180));
        }
        Kind::Cloudflare => {
            slots.push(Slot::v6(CF_PEER6, 31.0, 240));
            if flow % 2 == 1 {
                slots.push(Slot::Star);
            }
            slots.push(Slot::v6(CF_DST6, 36.0, 280));
        }
        Kind::Other => {
            let h = fnv(host);
            let peer = Ipv6Addr::new(0x2001, 0x0db8, 9, 1, 0, 0, 0, (h % 200) as u16);
            let dest = Ipv6Addr::new(0x2001, 0x0db8, 9, 2, 0, 0, 0, ((h / 3) % 200) as u16);
            slots.push(Slot::v6(peer, 33.0, h));
            slots.push(Slot::v6(dest, 42.0, h ^ 1));
        }
    }
    slots
}

fn shared_v4(flow: u16) -> Vec<Slot> {
    vec![
        Slot::v4(CPE4, 1.4, 1),
        Slot::Star,
        Slot::v4(AGG4, 8.0, 3),
        if flow % 2 == 0 {
            Slot::v4(CORE_A4, 15.0, 10)
        } else {
            Slot::v4(CORE_B4, 17.5, 11)
        },
        Slot::v4(EDGE4, 24.0, 20),
    ]
}

fn slots_to_trace(
    target_id: i64,
    host: &str,
    proto: Protocol,
    flow: u16,
    now_ms: i64,
    slots: &[Slot],
) -> Option<RawTrace> {
    let dst = slots.iter().rev().find_map(|s| match s {
        Slot::Ip { addr, .. } => Some(*addr),
        Slot::Star => None,
    })?;
    let (src_port, dst_port) = super::flow_ports(proto, flow, 33434, 443);
    let last = slots.len().saturating_sub(1);
    let hops = slots
        .iter()
        .enumerate()
        .map(|(i, slot)| match slot {
            Slot::Star => RawHop {
                ttl: (i as u8).saturating_add(1),
                addr: None,
                rtt_us: None,
                responded: false,
            },
            Slot::Ip {
                addr,
                base_ms,
                salt,
            } => {
                let dropped = i != last && lossy(now_ms, *salt ^ u64::from(flow));
                let rtt = if dropped {
                    None
                } else {
                    Some(rtt_us(*base_ms, now_ms, *salt ^ u64::from(flow)))
                };
                RawHop {
                    ttl: (i as u8).saturating_add(1),
                    addr: Some(*addr),
                    rtt_us: rtt,
                    responded: rtt.is_some(),
                }
            }
        })
        .collect::<Vec<_>>();
    let reached = hops.last().map(|h| h.responded).unwrap_or(false);
    Some(RawTrace {
        target_host: host.to_string(),
        target_id,
        dst,
        proto,
        flow_src_port: src_port,
        flow_dst_port: dst_port,
        hops,
        reached,
        probed_at_ms: now_ms,
    })
}

fn lossy(now_ms: i64, salt: u64) -> bool {
    splitmix((now_ms as u64) ^ salt.rotate_left(7)) % 41 == 0
}

fn rtt_us(base_ms: f64, now_ms: i64, salt: u64) -> u64 {
    let phase = (now_ms as f64) / 600_000.0;
    let wave = (phase + (salt as f64) * 0.17).sin() * (base_ms * 0.12);
    let n = splitmix((now_ms as u64) ^ salt.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let noise = ((n % 1000) as f64 / 1000.0 - 0.5) * (base_ms * 0.08);
    let ms = (base_ms + wave + noise).max(0.2);
    (ms * 1000.0) as u64
}

fn splitmix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

const METADATA: &[(&str, u32, &str, &str, &str)] = &[
    ("192.0.2.1", 64501, "cpe.home.example", "Local", "US"),
    ("198.51.100.1", 64510, "agg.isp.example", "Regional", "US"),
    (
        "203.0.113.10",
        64510,
        "core-a.isp.example",
        "Regional",
        "US",
    ),
    (
        "203.0.113.11",
        64510,
        "core-b.isp.example",
        "Regional",
        "US",
    ),
    ("203.0.113.20", 64510, "edge.isp.example", "Metro", "US"),
    (
        "203.0.113.29",
        15169,
        "old-peer.google.example",
        "Remote",
        "US",
    ),
    ("203.0.113.30", 15169, "peer.google.example", "Remote", "US"),
    ("192.0.2.55", 15169, "google.com", "Remote", "US"),
    ("198.51.100.40", 36636, "peer.yahoo.example", "Remote", "US"),
    ("198.51.100.80", 36636, "yahoo.com", "Remote", "US"),
    (
        "203.0.113.40",
        13335,
        "peer.cloudflare.example",
        "Remote",
        "US",
    ),
    ("203.0.113.80", 13335, "cloudflare.com", "Remote", "US"),
    ("2001:db8:0:1::1", 64501, "cpe.home.example", "Local", "US"),
    (
        "2001:db8:0:2::1",
        64510,
        "agg.isp.example",
        "Regional",
        "US",
    ),
    (
        "2001:db8:0:3::a",
        64510,
        "core-a.isp.example",
        "Regional",
        "US",
    ),
    (
        "2001:db8:0:3::b",
        64510,
        "core-b.isp.example",
        "Regional",
        "US",
    ),
    ("2001:db8:0:4::1", 64510, "edge.isp.example", "Metro", "US"),
    (
        "2001:db8:1:1::2",
        15169,
        "old-peer.google.example",
        "Remote",
        "US",
    ),
    (
        "2001:db8:1:1::1",
        15169,
        "peer.google.example",
        "Remote",
        "US",
    ),
    ("2001:db8:1:2::1", 15169, "google.com", "Remote", "US"),
    (
        "2001:db8:2:1::1",
        36636,
        "peer.yahoo.example",
        "Remote",
        "US",
    ),
    ("2001:db8:2:2::1", 36636, "yahoo.com", "Remote", "US"),
    (
        "2001:db8:3:1::1",
        13335,
        "peer.cloudflare.example",
        "Remote",
        "US",
    ),
    ("2001:db8:3:2::1", 13335, "cloudflare.com", "Remote", "US"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{self, HopId};
    use crate::model::GraphQuery;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn addrs(trace: &RawTrace) -> Vec<IpAddr> {
        trace.hops.iter().filter_map(|h| h.addr).collect()
    }

    #[test]
    fn flows_share_a_prefix_then_split_and_include_a_star() {
        let prober = MockProber { peer_shift_ms: 0 };
        let now = 5_000_000i64;
        let google = prober.traces_for(1, "google.com", now, &[4], &[Protocol::Udp], 2);
        let yahoo = prober.traces_for(2, "yahoo.com", now, &[4], &[Protocol::Udp], 2);
        assert_eq!(google.len(), 2);
        assert!(google[0].hops.iter().any(|h| h.addr.is_none()));
        assert_eq!(addrs(&google[0])[0], addrs(&yahoo[0])[0]);
        let g0 = graph::fingerprint(&graph::plan_trace(
            &google[0].target_host,
            &google[0].hops,
            google[0].dst,
        ));
        let g1 = graph::fingerprint(&graph::plan_trace(
            &google[1].target_host,
            &google[1].hops,
            google[1].dst,
        ));
        assert_ne!(g0, g1, "even and odd flows take different cores");
        // The shared prefix is the same identity string up to the split.
        let planned0 = graph::plan_trace(&google[0].target_host, &google[0].hops, google[0].dst);
        let planned_y = graph::plan_trace(&yahoo[0].target_host, &yahoo[0].hops, yahoo[0].dst);
        assert_eq!(planned0.hops[0].id, planned_y.hops[0].id);
        assert!(planned0
            .hops
            .iter()
            .any(|h| matches!(h.id, HopId::Placeholder(_))));
        let both = prober.traces_for(1, "google.com", now, &[4, 6], &[Protocol::Udp], 1);
        assert!(both.iter().any(|t| t.dst.is_ipv4()));
        assert!(both.iter().any(|t| t.dst.is_ipv6()));
    }

    #[test]
    fn google_peer_changes_at_the_shift() {
        let shift = 1_000_000;
        let prober = MockProber {
            peer_shift_ms: shift,
        };
        let before = prober.traces_for(1, "google.com", shift - 1, &[4], &[Protocol::Udp], 1);
        let after = prober.traces_for(1, "google.com", shift + 1, &[4], &[Protocol::Udp], 1);
        assert_ne!(addrs(&before[0]), addrs(&after[0]));
        assert!(addrs(&before[0]).contains(&IpAddr::V4(GOOG_OLD4)));
        assert!(addrs(&after[0]).contains(&IpAddr::V4(GOOG_NEW4)));
    }

    #[test]
    fn unknown_host_still_joins_the_shared_prefix() {
        let prober = MockProber { peer_shift_ms: 0 };
        let known = prober.traces_for(1, "google.com", 9_000, &[4], &[Protocol::Udp], 1);
        let other = prober.traces_for(2, "example.org", 9_000, &[4], &[Protocol::Udp], 1);
        assert_eq!(addrs(&known[0])[0], addrs(&other[0])[0]);
        assert_ne!(known[0].dst, other[0].dst);
    }

    #[test]
    fn ingesting_two_targets_shares_the_cpe_and_the_placeholder() {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "pathweb-mock-{}-{}.db",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&path);
        let store = SqliteStore::open(&path).unwrap();
        let g = store.upsert_target("google.com", 30, true).unwrap();
        let y = store.upsert_target("yahoo.com", 30, true).unwrap();
        let prober = MockProber { peer_shift_ms: 0 };
        let opts = IngestOpts {
            record_events: false,
            detect_spikes: false,
            ..IngestOpts::default()
        };
        for trace in prober.traces_for(g.id, "google.com", 8_000, &[4], &[Protocol::Udp], 2) {
            store.ingest(&trace, &opts).unwrap();
        }
        for trace in prober.traces_for(y.id, "yahoo.com", 8_000, &[4], &[Protocol::Udp], 2) {
            store.ingest(&trace, &opts).unwrap();
        }
        let graph = store
            .graph(&GraphQuery {
                target_host: None,
                ip_version: Some(4),
                protocol: None,
                since_ms: 0,
                until_ms: 9_000,
                stale_after_ms: 100_000,
                origin_id: None,
            })
            .unwrap();
        let cpe = graph
            .nodes
            .iter()
            .find(|n| n.ip.as_deref() == Some("192.0.2.1"))
            .unwrap();
        assert_eq!(cpe.targets.len(), 2);
        let diamonds: Vec<_> = graph
            .nodes
            .iter()
            .filter(|n| n.kind == "placeholder")
            .collect();
        assert!(diamonds.len() >= 2, "each target keeps its own diamond");
        assert!(diamonds.iter().all(|n| n.targets.len() == 1));
        assert!(
            !graph.possible_same.is_empty(),
            "the same anchor and offset is a hint, not one node"
        );
        let _ = std::fs::remove_file(&path);
    }
}
