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
//! between real routers would never line up. A placeholder is named only by
//! the last router that did answer, how many hops past it this silence sits,
//! and which target host the probe was for:
//! `ph|{target host}|{last responder}|{offset}`. The next router is not part
//! of the key, and neither is the resolved address of the name. A run of
//! three stars after A toward one host is always A+1, A+2, A+3. Another
//! trace to that same host with two stars after A and then B reuses A+1 and
//! A+2 and branches from A+2 to B. The same silence toward a different host
//! is a different diamond: a timeout does not prove it is the same router.
//! The dashboard may draw a faint hint between those diamonds.
//!
//! The destination address is always known (we sent the probes there) even
//! when it never replies, so the path still ends on that node. It is not an
//! anchor. A long trailing silence keeps at most [`MAX_UNREACHED_TAIL`]
//! diamonds, using the same offset keys, so a tail and a hole that start at
//! the same router share a prefix.
//!
//! When a later trace gets a reply at that offset, the planned hop carries a
//! `resolves` key for the diamond. The store records the address as its own
//! node and leaves the diamond in place, because another trace may still be
//! timing out there. Rewriting every path that used the diamond would invent
//! a router those probes did not see.
//!
//! # What this does not do
//!
//! Two stars at different offsets stay distinct even if they might be the
//! same box. Merging those would invent connectivity the probes did not show.

use std::net::IpAddr;

use crate::model::{canon, RawHop};

/// A known endpoint used to name a placeholder.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Anchor {
    /// The machine running pathweb. There is no probe address for "here".
    Local,
    /// The attachment this path was probed from. The string is an origin key
    /// (`iface~source~gateway`), which contains no `|`.
    Origin(String),
    Ip(IpAddr),
}

impl Anchor {
    pub fn key(&self) -> String {
        match self {
            Anchor::Local => "local".to_string(),
            Anchor::Origin(key) => key.clone(),
            Anchor::Ip(ip) => ip.to_string(),
        }
    }
}

/// Identity of one silent hop. Encoded form is stored in SQLite and is part
/// of path fingerprints, so the format is load-bearing:
/// `ph|{target host}|{last}|{offset}`. `offset` is 1 for the hop immediately
/// after `prev`. The target is the hostname the user is monitoring, not one
/// resolved address: a name with many addresses is still one destination.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PlaceholderKey {
    pub target: String,
    pub prev: Anchor,
    pub offset: u8,
}

impl PlaceholderKey {
    pub fn encode(&self) -> String {
        format!("ph|{}|{}|{}", self.target, self.prev.key(), self.offset)
    }

    /// Anchor and offset, without the target. Two keys with the same slot
    /// might be the same silence; they are not treated as the same router.
    pub fn slot(&self) -> String {
        format!("{}|{}", self.prev.key(), self.offset)
    }
}

/// Split a stored key. Returns None for older encodings.
pub fn parse_placeholder_key(key: &str) -> Option<(String, String, u8)> {
    let mut parts = key.split('|');
    if parts.next()? != "ph" {
        return None;
    }
    let target = parts.next()?.to_string();
    let anchor = parts.next()?.to_string();
    let offset: u8 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || target.is_empty() || offset == 0 {
        return None;
    }
    let anchor_ok =
        anchor == "local" || anchor.contains('~') || anchor.parse::<IpAddr>().is_ok();
    if !anchor_ok {
        return None;
    }
    Some((target, anchor, offset))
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
    /// `"local"` or an origin key. Included in the fingerprint so the same
    /// flow from two attachments is two paths.
    pub origin: String,
}

/// Plan `hops` toward `dst`.
///
/// Hops are ordered by TTL. If `dst` never appears as an address, it is
/// appended so the path still ends on a real node (with no RTT).
pub fn plan_trace(target: &str, hops: &[RawHop], dst: IpAddr) -> PlannedTrace {
    plan_trace_from(target, "local", hops, dst, true)
}

/// Like [`plan_trace`], but silences before the first reply are anchored to
/// `origin` instead of a single global local node. Pass `"local"` for the
/// historical root.
pub fn plan_trace_from(
    target: &str,
    origin: &str,
    hops: &[RawHop],
    dst: IpAddr,
    append_dest: bool,
) -> PlannedTrace {
    plan_inner(target, origin, hops, dst, append_dest)
}

/// Plan a trace that is still in progress. The destination is not appended.
/// Trailing stars already use the last responder and the offset, so finishing
/// the round does not rename them.
pub fn plan_trace_partial(target: &str, hops: &[RawHop], dst: IpAddr) -> PlannedTrace {
    plan_trace_partial_from(target, "local", hops, dst)
}

pub fn plan_trace_partial_from(
    target: &str,
    origin: &str,
    hops: &[RawHop],
    dst: IpAddr,
) -> PlannedTrace {
    plan_inner(target, origin, hops, dst, false)
}

fn plan_inner(
    target: &str,
    origin: &str,
    hops: &[RawHop],
    dst: IpAddr,
    append_dest: bool,
) -> PlannedTrace {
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
                    resolves: if hop.responded {
                        Some(placeholder_for(target, origin, hop.ttl, &responders))
                    } else {
                        None
                    },
                }
            }
            Some(addr) => {
                // An address we learned but that did not answer this round
                // (mock loss). It is still that router. It does not claim the
                // diamond, because this round did not actually hear it.
                let ip = canon(addr);
                PlannedHop {
                    ttl: hop.ttl,
                    id: HopId::Ip(ip),
                    rtt_us: hop.rtt_us,
                    responded: false,
                    resolves: None,
                }
            }
            None => PlannedHop {
                ttl: hop.ttl,
                id: HopId::Placeholder(placeholder_for(target, origin, hop.ttl, &responders)),
                rtt_us: None,
                responded: false,
                resolves: None,
            },
        })
        .collect();

    PlannedTrace {
        hops: planned,
        origin: if origin.is_empty() || origin == "local" {
            "local".to_string()
        } else {
            origin.to_string()
        },
    }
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
    let root = if planned.origin == "local" {
        "local".to_string()
    } else {
        format!("origin|{}", planned.origin)
    };
    parts.push(root);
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

/// Diamond for a silence at `ttl`. The last responder strictly before `ttl`
/// is the anchor, and the offset is how many TTLs past that responder this
/// hop sits. An answering hop and the silence it replaces share that key.
fn placeholder_for(
    target: &str,
    origin: &str,
    ttl: u8,
    responders: &[(u8, IpAddr)],
) -> PlaceholderKey {
    let target = target.replace('|', "");
    let target = if target.is_empty() {
        "target".to_string()
    } else {
        target
    };
    match responders.iter().rev().find(|(t, _)| *t < ttl) {
        Some((prev_ttl, ip)) => PlaceholderKey {
            target,
            prev: Anchor::Ip(*ip),
            offset: ttl.saturating_sub(*prev_ttl).max(1),
        },
        None => PlaceholderKey {
            target,
            prev: if origin.is_empty() || origin == "local" {
                Anchor::Local
            } else {
                Anchor::Origin(origin.to_string())
            },
            offset: ttl.max(1),
        },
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
        let a = plan_trace("example.com", &hops, dst);
        let b = plan_trace("example.com", &hops, dst);
        assert_eq!(a, b);
        match &a.hops[1].id {
            HopId::Placeholder(k) => {
                assert_eq!(k.prev, Anchor::Ip(ip("192.0.2.1")));
                assert_eq!(k.offset, 1);
                assert_eq!(k.encode(), "ph|example.com|192.0.2.1|1");
            }
            other => panic!("expected placeholder, got {other:?}"),
        }
        // The hop after the hole is a different router, and it is not in the key.
        assert!(matches!(a.hops[2].id, HopId::Ip(_)));
    }

    #[test]
    fn three_unknowns_and_two_unknowns_share_a_prefix_then_fork() {
        let three = plan_trace(
            "example.com",
            &[
                hop(1, Some("192.0.2.1"), true, Some(1)),
                hop(2, None, false, None),
                hop(3, None, false, None),
                hop(4, None, false, None),
                hop(5, Some("192.0.2.50"), true, Some(10)),
            ],
            ip("192.0.2.50"),
        );
        let two = plan_trace(
            "example.com",
            &[
                hop(1, Some("192.0.2.1"), true, Some(1)),
                hop(2, None, false, None),
                hop(3, None, false, None),
                hop(4, Some("198.51.100.8"), true, Some(9)),
            ],
            ip("198.51.100.8"),
        );
        assert_eq!(three.hops[1].id, two.hops[1].id, "A+1");
        assert_eq!(three.hops[2].id, two.hops[2].id, "A+2");
        assert_ne!(three.hops[3].id, two.hops[3].id, "A+3 versus B");
        match &three.hops[1].id {
            HopId::Placeholder(k) => assert_eq!(k.encode(), "ph|example.com|192.0.2.1|1"),
            other => panic!("A+1: {other:?}"),
        }
        match &three.hops[2].id {
            HopId::Placeholder(k) => assert_eq!(k.encode(), "ph|example.com|192.0.2.1|2"),
            other => panic!("A+2: {other:?}"),
        }
        match &three.hops[3].id {
            HopId::Placeholder(k) => assert_eq!(k.encode(), "ph|example.com|192.0.2.1|3"),
            other => panic!("A+3: {other:?}"),
        }
        assert_eq!(two.hops[3].id, HopId::Ip(ip("198.51.100.8")));
        assert_eq!(three.hops[4].id, HopId::Ip(ip("192.0.2.50")));
    }

    #[test]
    fn silence_before_any_reply_is_anchored_to_the_origin() {
        let plan = plan_trace_from(
            "example.com",
            "wlan0~10.0.0.8~10.0.0.1",
            &[hop(1, None, false, None), hop(2, None, false, None)],
            ip("192.0.2.55"),
            true,
        );
        match &plan.hops[0].id {
            HopId::Placeholder(k) => {
                assert_eq!(k.encode(), "ph|example.com|wlan0~10.0.0.8~10.0.0.1|1");
                assert!(matches!(k.prev, Anchor::Origin(_)));
            }
            other => panic!("expected an origin-anchored diamond, got {other:?}"),
        }
        assert!(fingerprint(&plan).starts_with("origin|wlan0~10.0.0.8~10.0.0.1>"));
    }

    #[test]
    fn the_same_silence_toward_another_host_is_a_different_diamond() {
        let hops = [
            hop(1, Some("192.0.2.1"), true, Some(1)),
            hop(2, None, false, None),
            hop(3, None, false, None),
        ];
        let google = plan_trace("google.com", &hops, ip("192.0.2.55"));
        let yahoo = plan_trace("yahoo.com", &hops, ip("198.51.100.80"));
        assert_ne!(google.hops[1].id, yahoo.hops[1].id);
        assert_ne!(google.hops[2].id, yahoo.hops[2].id);
        match (&google.hops[1].id, &yahoo.hops[1].id) {
            (HopId::Placeholder(a), HopId::Placeholder(b)) => {
                assert_eq!(a.slot(), b.slot());
                assert_eq!(a.offset, 1);
                assert_eq!(a.encode(), "ph|google.com|192.0.2.1|1");
                assert_eq!(b.encode(), "ph|yahoo.com|192.0.2.1|1");
            }
            other => panic!("expected two diamonds, got {other:?}"),
        }
        // The router that answered is still one identity.
        assert_eq!(google.hops[0].id, yahoo.hops[0].id);
    }

    #[test]
    fn resolved_hop_carries_the_placeholder_it_replaces() {
        let dst = ip("192.0.2.55");
        let silent = plan_trace(
            "example.com",
            &[
                hop(1, Some("192.0.2.1"), true, Some(1)),
                hop(2, None, false, None),
                hop(3, Some("198.51.100.1"), true, Some(1)),
            ],
            dst,
        );
        let answered = plan_trace(
            "example.com",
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
        let plan = plan_trace(
            "example.com",
            &[hop(1, Some("192.0.2.1"), true, Some(1))],
            dst,
        );
        assert_eq!(plan.hops.len(), 2);
        assert_eq!(plan.hops[1].id, HopId::Ip(dst));
        assert!(!plan.hops[1].responded);
        // The appended destination did not answer, so it must not claim the
        // diamond that a star in that slot would use.
        assert!(plan.hops[1].resolves.is_none());
    }

    #[test]
    fn trailing_stars_share_the_destination_anchor() {
        let dst = ip("192.0.2.55");
        let plan = plan_trace(
            "example.com",
            &[
                hop(1, Some("192.0.2.1"), true, Some(1)),
                hop(2, None, false, None),
                hop(3, None, false, None),
            ],
            dst,
        );
        // hops: cpe, two stars, appended dest. The stars are offsets from the
        // last reply, not from this destination.
        assert_eq!(plan.hops.len(), 4);
        for (idx, offset) in [(1usize, 1u8), (2, 2)] {
            match &plan.hops[idx].id {
                HopId::Placeholder(k) => {
                    assert_eq!(k.prev, Anchor::Ip(ip("192.0.2.1")));
                    assert_eq!(k.offset, offset);
                    assert_eq!(k.encode(), format!("ph|example.com|192.0.2.1|{offset}"));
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
        let a = plan_trace("example.com", &long, ip("198.51.100.10"));
        let b = plan_trace("example.com", &long, ip("203.0.113.20"));
        // last reply + 3 stars + the silent destination
        assert_eq!(a.hops.len(), 5, "a 28-star tail must collapse");
        assert_eq!(b.hops.len(), 5);
        for i in 1..4 {
            assert_eq!(a.hops[i].id, b.hops[i].id, "star {i} is shared");
            match &a.hops[i].id {
                HopId::Placeholder(k) => {
                    assert_eq!(k.prev, Anchor::Ip(ip("192.0.2.1")));
                    assert_eq!(k.offset, i as u8);
                }
                other => panic!("expected star, got {other:?}"),
            }
        }
        assert_ne!(a.hops[4].id, b.hops[4].id);
    }

    #[test]
    fn fingerprint_changes_when_a_hop_changes() {
        let dst = ip("192.0.2.55");
        let a = plan_trace(
            "example.com",
            &[
                hop(1, Some("192.0.2.1"), true, Some(1)),
                hop(2, Some("203.0.113.10"), true, Some(1)),
            ],
            dst,
        );
        let b = plan_trace(
            "example.com",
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
            "example.com",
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
