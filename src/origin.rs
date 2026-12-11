//! Which network this machine is probing from.
//!
//! A laptop on the move does not have one root. The identity that decides the
//! first hops is the attachment: the interface the default route uses, the
//! source address on that interface, and the gateway. Public IP and ASN are
//! recorded when a lookup is cheap and are not part of the key. A carrier-grade
//! NAT can change the public address while the path from this host stays the
//! same, and the lookup can fail without the probe being wrong.
//!
//! The key uses `~` so it can sit inside a placeholder encoding, which is
//! split on `|`.

use std::net::{Ipv4Addr, TcpStream};
use std::time::Duration;

/// One reading of "where am I attached".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginSnapshot {
    pub iface: String,
    pub source: String,
    pub gateway: String,
    pub public_ip: Option<String>,
    pub asn: Option<u32>,
    pub network_name: Option<String>,
}

impl OriginSnapshot {
    pub fn key(&self) -> String {
        format!(
            "{}~{}~{}",
            scrub(&self.iface),
            scrub(&self.source),
            scrub(&self.gateway)
        )
    }

    pub fn label(&self) -> String {
        match &self.public_ip {
            Some(ip) => format!("{} {} ({ip})", self.iface, self.source),
            None => format!("{} {}", self.iface, self.source),
        }
    }
}

fn scrub(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .filter(|c| *c != '|' && *c != '~' && !c.is_whitespace())
        .collect();
    if cleaned.is_empty() {
        "none".to_string()
    } else {
        cleaned
    }
}

/// Default IPv4 route from `/proc/net/route`. Destination `00000000` is the
/// default. The gateway is little-endian hex. `00000000` means on-link.
pub fn parse_ipv4_default_route(text: &str) -> Option<(String, String)> {
    let mut best: Option<(u32, String, String)> = None;
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 || cols[1] != "00000000" {
            continue;
        }
        let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
        let gateway = if cols[2] == "00000000" {
            "link".to_string()
        } else {
            decode_le_hex_ip(cols[2])?.to_string()
        };
        if best.as_ref().map(|(m, _, _)| metric < *m).unwrap_or(true) {
            best = Some((metric, cols[0].to_string(), gateway));
        }
    }
    best.map(|(_, iface, gateway)| (iface, gateway))
}

fn decode_le_hex_ip(hex: &str) -> Option<Ipv4Addr> {
    if hex.len() != 8 {
        return None;
    }
    let raw = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(raw.to_le_bytes()))
}

/// Read the current attachment from the kernel. Public IP and ASN are left
/// empty; the caller fills those when a lookup succeeds.
pub fn detect_local() -> OriginSnapshot {
    let route = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    let (iface, gateway) =
        parse_ipv4_default_route(&route).unwrap_or_else(|| ("lo".into(), "link".into()));
    let source = addr_on_iface(&iface).unwrap_or_else(|| "127.0.0.1".into());
    OriginSnapshot {
        iface,
        source,
        gateway,
        public_ip: None,
        asn: None,
        network_name: None,
    }
}

fn addr_on_iface(iface: &str) -> Option<String> {
    let mut out = std::ptr::null_mut();
    // SAFETY: getifaddrs allocates a list and freeifaddrs releases it. We do
    // not keep any pointer after freeifaddrs.
    let rc = unsafe { libc::getifaddrs(&mut out) };
    if rc != 0 || out.is_null() {
        return None;
    }
    let mut found = None;
    let mut cursor = out;
    while !cursor.is_null() {
        // SAFETY: cursor is a live ifaddrs node from getifaddrs.
        let node = unsafe { &*cursor };
        let name = unsafe { std::ffi::CStr::from_ptr(node.ifa_name) }
            .to_string_lossy()
            .into_owned();
        if name == iface {
            if let Some(addr) = sockaddr_v4(node.ifa_addr) {
                if !addr.is_loopback() {
                    found = Some(addr.to_string());
                    break;
                }
            }
        }
        cursor = node.ifa_next;
    }
    unsafe { libc::freeifaddrs(out) };
    found
}

fn sockaddr_v4(ptr: *mut libc::sockaddr) -> Option<Ipv4Addr> {
    if ptr.is_null() {
        return None;
    }
    let sa = unsafe { &*ptr };
    if sa.sa_family as i32 != libc::AF_INET {
        return None;
    }
    let sin = unsafe { &*(ptr as *const libc::sockaddr_in) };
    Some(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)))
}

/// Ask Cloudflare's trace endpoint for the address it sees. Failure is
/// `None`; a probe does not depend on this.
pub fn lookup_public_ip() -> Option<String> {
    let addr = "1.1.1.1:80".parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(700)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_millis(700)))
        .ok()?;
    stream
        .set_write_timeout(Some(Duration::from_millis(700)))
        .ok()?;
    use std::io::{Read, Write};
    stream
        .write_all(b"GET /cdn-cgi/trace HTTP/1.0\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n")
        .ok()?;
    let mut body = String::new();
    stream.read_to_string(&mut body).ok()?;
    for line in body.lines() {
        if let Some(ip) = line.strip_prefix("ip=") {
            let ip = ip.trim();
            if ip.parse::<std::net::IpAddr>().is_ok() {
                return Some(ip.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lowest_metric_default_route_wins() {
        let text = "\
Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
eth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0
wlan0 00000000 0100000A 0003 0 0 600 00000000 0 0 0
eth0 0000A8C0 00000000 0001 0 0 100 00FFFFFF 0 0 0
";
        let (iface, gateway) = parse_ipv4_default_route(text).unwrap();
        assert_eq!(iface, "eth0");
        assert_eq!(gateway, "192.168.1.1");
    }

    #[test]
    fn an_on_link_default_is_not_a_gateway_address() {
        let text = "\
Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
eth0 00000000 00000000 0001 0 0 0 00000000 0 0 0
";
        let (iface, gateway) = parse_ipv4_default_route(text).unwrap();
        assert_eq!(iface, "eth0");
        assert_eq!(gateway, "link");
    }

    #[test]
    fn the_key_is_iface_source_and_gateway() {
        let snap = OriginSnapshot {
            iface: "wlan0".into(),
            source: "10.0.0.8".into(),
            gateway: "10.0.0.1".into(),
            public_ip: Some("203.0.113.4".into()),
            asn: Some(13335),
            network_name: Some("Example".into()),
        };
        assert_eq!(snap.key(), "wlan0~10.0.0.8~10.0.0.1");
        assert!(snap.label().contains("203.0.113.4"));
        assert!(!snap.key().contains('|'));
    }
}
