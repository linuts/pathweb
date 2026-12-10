//! Turn one traceroute into stable hop identities.
//!
//! The store merges those identities across targets and across time. This
//! module stays pure — no database, no clock — so the rules can be tested
//! without SQLite.
//!
//! # Unknown hops
//!
//! A hop that does not answer has no address. Using a fresh "star" node per
//! trace would shatter the graph: every round would add ghosts and the edges
//! between real routers would never line up. Instead a placeholder is named
//! by the nearest *known* hop before it, the nearest known hop after it, and
//! the TTL. The same silence on the same stretch of path reuses one node.
//!
//! The destination address is always known (we sent the probes there) even
//! when it never replies, so a trailing run of stars is anchored to that
//! address rather than to an open-ended "somewhere".
//!
//! When a later trace gets a reply at that TTL, the planned hop carries a
//! `resolves` key equal to the placeholder that used to sit there. The store
//! points the placeholder's edges at the real IP. Placeholders on either
//! side keep their own keys; a change in who the neighbors are is a different
//! uncertainty, and the old placeholder is left to go stale instead of being
//! guessed into the wrong router.
//!
//! # What this does not do
//!
//! Two silent routers between different neighbor pairs stay distinct even if
//! they might be the same box. Merging those would invent connectivity the
//! probes did not show.

use std::net::IpAddr;

use crate::model::{canon, RawHop};

/// A known endpoint used to name a placeholder.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Anchor {
    /// The machine running pathweb. There is no probe address for "here".
    Local,
    Ip(IpAddr),
}

impl Anchor {
    pub fn key(&self) -> String {
        match self {
            Anchor::Local => "local".to_string(),
            Anchor::Ip(ip) => ip.to_string(),
        }
    }
}

/// Identity of one silent hop. Encoded form is stored in SQLite and is part
/// of path fingerprints, so the format is load-bearing: `ph|{prev}|{next}|{ttl}`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PlaceholderKey {
    pub prev: Anchor,
    pub next: Anchor,
    pub ttl: u8,
}

impl PlaceholderKey {
    pub fn encode(&self) -> String {
        format!("ph|{}|{}|{}", self.prev.key(), self.next.key(), self.ttl)
    }
}

/// Who a planned hop *is* in the global graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HopId {
    Ip(IpAddr),
    Placeholder(PlaceholderKey),
}

impl HopId {
    /// Fingerprint component. IP nodes are prefixed so an address can never
    /// collide with a placeholder encoding.
    pub fn key(&self) -> String {
        match self {
            HopId::Ip(ip) => format!("ip|{ip}"),
            HopId::Placeholder(k) => k.encode(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedHop {
    pub ttl: u8,
    pub id: HopId,
    pub rtt_us: Option<u64>,
    pub responded: bool,
    /// Set on IP hops: the placeholder key this position would have had if
    /// the router had stayed silent. The store merges that placeholder in.
    pub resolves: Option<PlaceholderKey>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedTrace {
    pub hops: Vec<PlannedHop>,
}

/// Plan `hops` toward `dst`.
///
/// Hops are ordered by TTL. If `dst` never appears as an address, it is
/// appended so the path still ends on a real node (with no RTT).
pub fn plan_trace(hops: &[RawHop], dst: IpAddr) -> PlannedTrace {
    let dst = canon(dst);
    let hops = normalize_hops(hops, dst);
    let known: Vec<(u8, IpAddr)> = hops
        .iter()
        .filter_map(|h| h.addr.map(|a| (h.ttl, canon(a))))
        .collect();

    let planned = hops
        .iter()
        .map(|hop| match hop.addr {
            Some(addr) => {
                let ip = canon(addr);
                PlannedHop {
                    ttl: hop.ttl,
                    id: HopId::Ip(ip),
                    rtt_us: hop.rtt_us,
                    responded: hop.responded,
                    resolves: Some(placeholder_key(hop.ttl, &known, dst)),
                }
            }
            None => PlannedHop {
                ttl: hop.ttl,
                id: HopId::Placeholder(placeholder_key(hop.ttl, &known, dst)),
                rtt_us: None,
                responded: false,
                resolves: None,
            },
        })
        .collect();

    PlannedTrace { hops: planned }
}

/// Fingerprint of the path including the local host. Stored on the path row
/// so the next round can tell "same route" from "route changed".
pub fn fingerprint(planned: &PlannedTrace) -> String {
    let mut parts = Vec::with_capacity(planned.hops.len() + 1);
    parts.push("local".to_string());
    for hop in &planned.hops {
        parts.push(hop.id.key());
    }
    parts.join(">")
}

fn normalize_hops(hops: &[RawHop], dst: IpAddr) -> Vec<RawHop> {
    let mut ordered: Vec<RawHop> = hops
        .iter()
        .map(|h| RawHop {
            ttl: h.ttl,
            addr: h.addr.map(canon),
            rtt_us: h.rtt_us,
            responded: h.responded,
        })
        .collect();
    ordered.sort_by_key(|h| h.ttl);
    // One observation per TTL. Prefer a reply over a timeout if both appear.
    let mut dedup: Vec<RawHop> = Vec::new();
    for hop in ordered {
        if let Some(prev) = dedup.last_mut() {
            if prev.ttl == hop.ttl {
                if prev.addr.is_none() && hop.addr.is_some() {
                    *prev = hop;
                }
                continue;
            }
        }
        dedup.push(hop);
    }
    let seen_dst = dedup.iter().any(|h| h.addr == Some(dst));
    if !seen_dst {
        let ttl = dedup.last().map(|h| h.ttl.saturating_add(1)).unwrap_or(1);
        dedup.push(RawHop {
            ttl,
            addr: Some(dst),
            rtt_us: None,
            responded: false,
        });
    }
    dedup
}

/// Placeholder that represents TTL `ttl`, ignoring any known hop *at* that TTL
/// (the comparisons are strict) so an IP hop and the silence it replaces share
/// a key.
fn placeholder_key(ttl: u8, known: &[(u8, IpAddr)], dst: IpAddr) -> PlaceholderKey {
    let prev = known
        .iter()
        .rev()
        .find(|(t, _)| *t < ttl)
        .map(|(_, ip)| Anchor::Ip(*ip))
        .unwrap_or(Anchor::Local);
    let next = known
        .iter()
        .find(|(t, _)| *t > ttl)
        .map(|(_, ip)| Anchor::Ip(*ip))
        .unwrap_or(Anchor::Ip(dst));
    PlaceholderKey { prev, next, ttl }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn hop(ttl: u8, addr: Option<&str>, responded: bool, rtt: Option<u64>) -> RawHop {
        RawHop {
            ttl,
            addr: addr.map(ip),
            rtt_us: rtt,
            responded,
        }
    }

    #[test]
    fn placeholder_key_is_stable_and_anchored() {
        let dst = ip("192.0.2.55");
        let hops = vec![
            hop(1, Some("192.0.2.1"), true, Some(1000)),
            hop(2, None, false, None),
            hop(3, Some("198.51.100.1"), true, Some(8000)),
        ];
        let a = plan_trace(&hops, dst);
        let b = plan_trace(&hops, dst);
        assert_eq!(a, b);
        match &a.hops[1].id {
            HopId::Placeholder(k) => {
                assert_eq!(k.prev, Anchor::Ip(ip("192.0.2.1")));
                assert_eq!(k.next, Anchor::Ip(ip("198.51.100.1")));
                assert_eq!(k.ttl, 2);
                assert_eq!(k.encode(), "ph|192.0.2.1|198.51.100.1|2");
            }
            other => panic!("expected placeholder, got {other:?}"),
        }
    }

    #[test]
    fn resolved_hop_carries_the_placeholder_it_replaces() {
        let dst = ip("192.0.2.55");
        let silent = plan_trace(
            &[
                hop(1, Some("192.0.2.1"), true, Some(1)),
                hop(2, None, false, None),
                hop(3, Some("198.51.100.1"), true, Some(1)),
            ],
            dst,
        );
        let answered = plan_trace(
            &[
                hop(1, Some("192.0.2.1"), true, Some(1)),
                hop(2, Some("203.0.113.9"), true, Some(4000)),
                hop(3, Some("198.51.100.1"), true, Some(1)),
            ],
            dst,
        );
        let ph = match &silent.hops[1].id {
            HopId::Placeholder(k) => k.clone(),
            _ => panic!("silent hop"),
        };
        assert_eq!(answered.hops[1].resolves.as_ref(), Some(&ph));
        assert_eq!(
            answered.hops[1].id,
            HopId::Ip(Ipv4Addr::new(203, 0, 113, 9).into())
        );
    }

    #[test]
    fn destination_is_appended_when_it_never_replies() {
        let dst = ip("192.0.2.55");
        let plan = plan_trace(&[hop(1, Some("192.0.2.1"), true, Some(1))], dst);
        assert_eq!(plan.hops.len(), 2);
        assert_eq!(plan.hops[1].id, HopId::Ip(dst));
        assert!(!plan.hops[1].responded);
        // The gap between cpe and dest would be a different ttl; the appended
        // node itself is the destination, not a placeholder.
        assert!(plan.hops[1].resolves.is_some());
    }

    #[test]
    fn trailing_stars_share_the_destination_anchor() {
        let dst = ip("192.0.2.55");
        let plan = plan_trace(
            &[
                hop(1, Some("192.0.2.1"), true, Some(1)),
                hop(2, None, false, None),
                hop(3, None, false, None),
            ],
            dst,
        );
        // hops: cpe, star, star, appended dest
        assert_eq!(plan.hops.len(), 4);
        for (idx, ttl) in [(1usize, 2u8), (2, 3)] {
            match &plan.hops[idx].id {
                HopId::Placeholder(k) => {
                    assert_eq!(k.next, Anchor::Ip(dst));
                    assert_eq!(k.prev, Anchor::Ip(ip("192.0.2.1")));
                    assert_eq!(k.ttl, ttl);
                }
                other => panic!("expected placeholder at {idx}, got {other:?}"),
            }
        }
    }

    #[test]
    fn fingerprint_changes_when_a_hop_changes() {
        let dst = ip("192.0.2.55");
        let a = plan_trace(
            &[
                hop(1, Some("192.0.2.1"), true, Some(1)),
                hop(2, Some("203.0.113.10"), true, Some(1)),
            ],
            dst,
        );
        let b = plan_trace(
            &[
                hop(1, Some("192.0.2.1"), true, Some(1)),
                hop(2, Some("203.0.113.11"), true, Some(1)),
            ],
            dst,
        );
        assert_ne!(fingerprint(&a), fingerprint(&b));
        assert!(fingerprint(&a).starts_with("local>"));
    }

    #[test]
    fn canonicalizes_ipv4_mapped_ipv6() {
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        let plan = plan_trace(
            &[RawHop {
                ttl: 1,
                addr: Some(mapped),
                rtt_us: Some(1),
                responded: true,
            }],
            ip("192.0.2.9"),
        );
        assert_eq!(plan.hops[0].id, HopId::Ip(ip("192.0.2.1")));
    }
}
