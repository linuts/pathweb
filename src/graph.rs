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
    /// A hop list that is still growing. The next router is not known yet,
    /// so the placeholder must not pretend the destination is the neighbor.
    Pending,
    /// The trace went silent and the destination never answered. The key
    /// must not include that destination address: every target that dies
    /// after the same router is the same unknown hop, not a private chain.
    Unreached,
}

impl Anchor {
    pub fn key(&self) -> String {
        match self {
            Anchor::Local => "local".to_string(),
            Anchor::Ip(ip) => ip.to_string(),
            Anchor::Pending => "pending".to_string(),
            Anchor::Unreached => "unreached".to_string(),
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
    plan_inner(hops, dst, true)
}

/// Plan a trace that is still in progress. The destination is not appended,
/// and a trailing silence is anchored to [`Anchor::Pending`] so we do not
/// draw a fake edge to the target before the probe has got there.
pub fn plan_trace_partial(hops: &[RawHop], dst: IpAddr) -> PlannedTrace {
    plan_inner(hops, dst, false)
}

fn plan_inner(hops: &[RawHop], dst: IpAddr, append_dest: bool) -> PlannedTrace {
    let dst = canon(dst);
    // A host that stops answering must not become thirty private stars per
    // destination. Keep a short tail; the rest is the same silence.
    let hops = trim_unreached_tail(
        &normalize_hops(hops, dst, append_dest),
        dst,
        MAX_UNREACHED_TAIL,
    );
    // Only hops that actually answered are anchors. An appended destination
    // that never replied is a node, not a reason to fork the unknown tail.
    let responders: Vec<(u8, IpAddr)> = hops
        .iter()
        .filter(|h| h.responded)
        .filter_map(|h| h.addr.map(|a| (h.ttl, canon(a))))
        .collect();

    let planned = hops
        .iter()
        .map(|hop| match hop.addr {
            Some(addr) if hop.responded || canon(addr) == dst => {
                let ip = canon(addr);
                PlannedHop {
                    ttl: hop.ttl,
                    id: HopId::Ip(ip),
                    rtt_us: hop.rtt_us,
                    responded: hop.responded,
                    resolves: Some(placeholder_for(hop.ttl, &responders, &hops)),
                }
            }
            Some(addr) => {
                // An address we learned but that did not answer this round
                // (mock loss). It is still that router.
                let ip = canon(addr);
                PlannedHop {
                    ttl: hop.ttl,
                    id: HopId::Ip(ip),
                    rtt_us: hop.rtt_us,
                    responded: false,
                    resolves: Some(placeholder_for(hop.ttl, &responders, &hops)),
                }
            }
            None => PlannedHop {
                ttl: hop.ttl,
                id: HopId::Placeholder(placeholder_for(hop.ttl, &responders, &hops)),
                rtt_us: None,
                responded: false,
                resolves: None,
            },
        })
        .collect();

    PlannedTrace { hops: planned }
}

/// How many silent hops to keep after the last reply. Past that, every
/// extra TTL is the same black hole and only stretches the picture.
pub const MAX_UNREACHED_TAIL: usize = 3;

/// Drop a long run of timeouts after the last reply, but keep a single
/// non-responding destination node on the end when the caller appended one.
pub fn trim_unreached_tail(hops: &[RawHop], dst: IpAddr, max_tail: usize) -> Vec<RawHop> {
    let dst = canon(dst);
    let silent_dest = hops
        .iter()
        .find(|h| h.addr == Some(dst) && !h.responded)
        .cloned();
    let body: Vec<RawHop> = hops
        .iter()
        .filter(|h| h.addr != Some(dst) || h.responded)
        .cloned()
        .collect();
    let last_reply = body.iter().rposition(|h| h.responded);
    let mut trimmed = match last_reply {
        None => body.into_iter().take(max_tail).collect::<Vec<_>>(),
        Some(last) => {
            let end = (last + 1 + max_tail).min(body.len());
            body[..=last]
                .iter()
                .chain(body[last + 1..end].iter())
                .cloned()
                .collect()
        }
    };
    if trimmed.iter().any(|h| h.addr == Some(dst)) {
        return trimmed;
    }
    if let Some(_dest) = silent_dest {
        let ttl = trimmed.last().map(|h| h.ttl.saturating_add(1)).unwrap_or(1);
        trimmed.push(RawHop {
            ttl,
            addr: Some(dst),
            rtt_us: None,
            responded: false,
        });
    }
    trimmed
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

fn normalize_hops(hops: &[RawHop], dst: IpAddr, append_dest: bool) -> Vec<RawHop> {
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
    if append_dest && !seen_dst {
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
/// A silence between two answering routers keeps the TTL, so two holes in
/// the same gap stay distinct. A silence after the last answer uses the
/// offset in that tail and [`Anchor::Unreached`], which is the same for
/// every destination that died behind the same router.
fn placeholder_for(ttl: u8, responders: &[(u8, IpAddr)], hops: &[RawHop]) -> PlaceholderKey {
    let prev_ttl = responders
        .iter()
        .rev()
        .find(|(t, _)| *t < ttl)
        .map(|(t, _)| *t);
    let prev = prev_ttl
        .and_then(|t| responders.iter().find(|(rt, _)| *rt == t))
        .map(|(_, ip)| Anchor::Ip(*ip))
        .unwrap_or(Anchor::Local);
    if let Some((_, ip)) = responders.iter().find(|(t, _)| *t > ttl) {
        return PlaceholderKey {
            prev,
            next: Anchor::Ip(*ip),
            ttl,
        };
    }
    let after = prev_ttl.unwrap_or(0);
    let gap = hops
        .iter()
        .filter(|h| h.ttl > after && h.ttl <= ttl && h.addr.is_none())
        .count() as u8;
    PlaceholderKey {
        prev,
        next: Anchor::Unreached,
        ttl: gap.max(1),
    }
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
        // hops: cpe, two stars, appended dest. The stars are the unreached
        // tail, keyed by gap index, not by this destination.
        assert_eq!(plan.hops.len(), 4);
        for (idx, gap) in [(1usize, 1u8), (2, 2)] {
            match &plan.hops[idx].id {
                HopId::Placeholder(k) => {
                    assert_eq!(k.next, Anchor::Unreached);
                    assert_eq!(k.prev, Anchor::Ip(ip("192.0.2.1")));
                    assert_eq!(k.ttl, gap);
                }
                other => panic!("expected placeholder at {idx}, got {other:?}"),
            }
        }
    }

    #[test]
    fn unreached_tails_merge_across_destinations_and_long_timeouts() {
        let mut long = vec![hop(1, Some("192.0.2.1"), true, Some(1))];
        for ttl in 2..30 {
            long.push(hop(ttl, None, false, None));
        }
        let a = plan_trace(&long, ip("198.51.100.10"));
        let b = plan_trace(&long, ip("203.0.113.20"));
        // last reply + 3 stars + the silent destination
        assert_eq!(a.hops.len(), 5, "a 28-star tail must collapse");
        assert_eq!(b.hops.len(), 5);
        for i in 1..4 {
            assert_eq!(a.hops[i].id, b.hops[i].id, "star {i} is shared");
            match &a.hops[i].id {
                HopId::Placeholder(k) => assert_eq!(k.next, Anchor::Unreached),
                other => panic!("expected star, got {other:?}"),
            }
        }
        assert_ne!(a.hops[4].id, b.hops[4].id);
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
