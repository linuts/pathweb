//! Flow-constant traceroute.
//!
//! Classic traceroute changes the destination port (or the ICMP sequence) as
//! the TTL increases, so each hop is a different ECMP flow and the printed
//! path can be a stitch of several real paths. Paris and Dublin traceroute
//! keep the fields a load balancer hashes constant for one probe series, then
//! change them on purpose to discover the other paths.
//!
//! What pathweb treats as the flow id:
//!
//! * **UDP** — source and destination ports. The IPv4 identification field
//!   stays constant too, because a few load balancers hash it. The UDP
//!   checksum (changed by a per-probe payload) is the nonce that lets us
//!   tell replies apart; it sits in the eight bytes every ICMP error quotes.
//! * **TCP** — ports, same as UDP. The sequence number is the nonce (it is
//!   inside those eight bytes). The IPv4 id stays constant.
//! * **ICMP** — the identifier. The sequence number is the nonce. A load
//!   balancer that also hashes the sequence can split ICMP probes; prefer UDP
//!   when you care about ECMP fidelity.
//!
//! IPv6 flow labels are left at zero so they do not vary per TTL. The kernel
//! writes the IPv6 header; we only supply the transport segment and set the
//! hop limit per send.
//!
//! The real engine needs `CAP_NET_RAW` (see the README). Tests and the
//! dashboard use [`mock::MockProber`], which never opens a socket.

pub mod mock;
pub mod packet;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(not(target_os = "linux"))]
pub mod unsupported;

#[cfg(target_os = "linux")]
pub use linux::{spawn, ProberGuard, RealProber};
#[cfg(not(target_os = "linux"))]
pub use unsupported::{spawn, ProberGuard, RealProber};

use std::net::IpAddr;
use std::time::Duration;

use crate::model::{canon, Protocol};

#[derive(Debug, thiserror::Error)]
pub enum ProbeError {
    /// Raw sockets were refused. `setcap` is enough; full root is not required.
    #[error(
        "raw sockets need CAP_NET_RAW ({detail}). Grant it without full root: sudo setcap cap_net_raw+ep <pathweb-binary>"
    )]
    NeedCapNetRaw { detail: String },
    #[error("no usable addresses for {host}")]
    NoAddresses { host: String },
    #[error("prober stopped")]
    Stopped,
    #[error("{0}")]
    Msg(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// One address to trace, already resolved.
#[derive(Clone, Debug)]
pub struct TraceJob {
    pub target_host: String,
    pub target_id: i64,
    pub dst: IpAddr,
    pub proto: Protocol,
    pub max_ttl: u8,
    pub timeout: Duration,
    pub flows: u16,
    pub udp_port: u16,
    pub tcp_port: u16,
}

/// Resolve `host` with the system resolver and keep the requested families.
/// A literal IP is accepted and does not touch DNS.
pub async fn resolve_host(host: &str, versions: &[u8]) -> Result<Vec<IpAddr>, ProbeError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        let ip = canon(ip);
        let v = if ip.is_ipv4() { 4 } else { 6 };
        if versions.is_empty() || versions.contains(&v) {
            return Ok(vec![ip]);
        }
        return Err(ProbeError::NoAddresses {
            host: host.to_string(),
        });
    }
    let mut out = Vec::new();
    let looked = tokio::net::lookup_host((host, 443u16))
        .await
        .map_err(ProbeError::from)?;
    for addr in looked {
        let ip = canon(addr.ip());
        let v = if ip.is_ipv4() { 4 } else { 6 };
        if (versions.is_empty() || versions.contains(&v)) && !out.contains(&ip) {
            out.push(ip);
        }
    }
    if out.is_empty() {
        Err(ProbeError::NoAddresses {
            host: host.to_string(),
        })
    } else {
        Ok(out)
    }
}

pub fn flow_ports(proto: Protocol, flow_index: u16, udp_port: u16, tcp_port: u16) -> (u16, u16) {
    // 50000+ is above the classic traceroute port and inside the ephemeral
    // range, so we are unlikely to collide with a well-known service we bound.
    let src = 50_000u16.saturating_add(flow_index);
    let dst = match proto {
        Protocol::Udp => udp_port,
        Protocol::Tcp => tcp_port,
        Protocol::Icmp => 0,
    };
    (src, dst)
}
