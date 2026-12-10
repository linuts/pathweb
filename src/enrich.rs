//! Pluggable hop enrichment.
//!
//! Reverse DNS and offline ASN/geo are useful, but neither is required for
//! the graph to be true: an IP node is identified by its address even when
//! every enricher returns nothing. Enrichers therefore fill optional fields
//! and never create or merge nodes.
//!
//! Add a source by implementing [`Enricher`] and placing it in a [`Chain`].
//! The chain keeps the first non-empty value for each field, so a fast local
//! table can answer ASN while PTR still comes from DNS.
//!
//! The offline table is a TSV file (see `examples/asn.tsv`), not a bundled
//! MaxMind database — those are large and licensed. Longest-prefix match is
//! a hash per prefix length, which stays cheap even for a full table dump
//! if you generate one later. A MaxMind-backed enricher can implement the
//! same trait without touching the store.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::path::Path;

/// What we managed to learn about an address. All fields are optional;
/// `None` means "this enricher does not know", not "the field is empty".
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HostInfo {
    pub ptr: Option<String>,
    pub asn: Option<u32>,
    pub as_name: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

impl HostInfo {
    pub fn is_empty(&self) -> bool {
        self.ptr.is_none()
            && self.asn.is_none()
            && self.as_name.is_none()
            && self.country.is_none()
            && self.city.is_none()
            && self.latitude.is_none()
            && self.longitude.is_none()
    }

    /// Fill gaps from `other`. Values already set on `self` win, which is
    /// how a chain expresses priority: earlier enrichers are asked first.
    pub fn merge_from(&mut self, other: &HostInfo) {
        fn fill<T: Clone>(slot: &mut Option<T>, value: &Option<T>) {
            if slot.is_none() {
                *slot = value.clone();
            }
        }
        fill(&mut self.ptr, &other.ptr);
        fill(&mut self.asn, &other.asn);
        fill(&mut self.as_name, &other.as_name);
        fill(&mut self.country, &other.country);
        fill(&mut self.city, &other.city);
        fill(&mut self.latitude, &other.latitude);
        fill(&mut self.longitude, &other.longitude);
    }
}

/// One enrichment source. Implementations may block (DNS). Callers that are
/// on the async runtime should use `spawn_blocking`.
pub trait Enricher: Send + Sync {
    fn enrich(&self, ip: IpAddr) -> HostInfo;
}

/// Used when enrichment is disabled. Keeps the scheduler code path uniform.
pub struct NullEnricher;

impl Enricher for NullEnricher {
    fn enrich(&self, _ip: IpAddr) -> HostInfo {
        HostInfo::default()
    }
}

/// System resolver PTR lookup via `getnameinfo`. Failures become an empty
/// record; a missing PTR is normal for traceroute hops.
pub struct PtrEnricher;

impl Enricher for PtrEnricher {
    fn enrich(&self, ip: IpAddr) -> HostInfo {
        match dns_lookup::lookup_addr(&ip) {
            Ok(name) => {
                let trimmed = name.trim_end_matches('.').to_string();
                if trimmed.is_empty() || trimmed == ip.to_string() {
                    HostInfo::default()
                } else {
                    HostInfo {
                        ptr: Some(trimmed),
                        ..HostInfo::default()
                    }
                }
            }
            Err(_) => HostInfo::default(),
        }
    }
}

/// Runs each inner enricher in order and merges the records.
pub struct Chain {
    parts: Vec<Box<dyn Enricher>>,
}

impl Chain {
    pub fn new(parts: Vec<Box<dyn Enricher>>) -> Self {
        Self { parts }
    }
}

impl Enricher for Chain {
    fn enrich(&self, ip: IpAddr) -> HostInfo {
        let mut acc = HostInfo::default();
        for part in &self.parts {
            acc.merge_from(&part.enrich(ip));
        }
        acc
    }
}

/// Longest-prefix match over an offline TSV.
///
/// Columns, tab-separated, `#` comments allowed:
///
/// ```text
/// prefix asn as_name [country [city [lat lon]]]
/// 192.0.2.0/24 64501 EXAMPLE-NET US Nowhere 0 0
/// ```
///
/// Unknown columns are ignored. A missing file yields an empty table and a
/// warning from the loader; probes still run.
pub struct PrefixTable {
    v4: [HashMap<u32, HostInfo>; 33],
    v6: [HashMap<u128, HostInfo>; 129],
}

impl Default for PrefixTable {
    fn default() -> Self {
        Self {
            v4: std::array::from_fn(|_| HashMap::new()),
            v6: std::array::from_fn(|_| HashMap::new()),
        }
    }
}

impl PrefixTable {
    pub fn load(path: &Path) -> std::io::Result<Self> {
        let file = File::open(path)?;
        let reader = BufReader::new(file);
        let mut table = PrefixTable::default();
        for (lineno, line) in reader.lines().enumerate() {
            let line = line?;
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((prefix_len, info, key)) = parse_tsv_line(line) {
                match key {
                    PrefixKey::V4(addr) => {
                        table.v4[prefix_len as usize].insert(addr, info);
                    }
                    PrefixKey::V6(addr) => {
                        table.v6[prefix_len as usize].insert(addr, info);
                    }
                }
            } else {
                tracing::warn!(%lineno, %line, "skipping asn tsv row");
            }
        }
        Ok(table)
    }

    pub fn lookup(&self, ip: IpAddr) -> HostInfo {
        match ip {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                for len in (0..=32).rev() {
                    let masked = mask_v4(bits, len as u8);
                    if let Some(info) = self.v4[len].get(&masked) {
                        return info.clone();
                    }
                }
                HostInfo::default()
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                for len in (0..=128).rev() {
                    let masked = mask_v6(bits, len as u8);
                    if let Some(info) = self.v6[len].get(&masked) {
                        return info.clone();
                    }
                }
                HostInfo::default()
            }
        }
    }
}

impl Enricher for PrefixTable {
    fn enrich(&self, ip: IpAddr) -> HostInfo {
        self.lookup(ip)
    }
}

enum PrefixKey {
    V4(u32),
    V6(u128),
}

fn parse_tsv_line(line: &str) -> Option<(u8, HostInfo, PrefixKey)> {
    let cols: Vec<&str> = line.split('\t').collect();
    if cols.len() < 2 {
        return None;
    }
    let (addr_s, len_s) = cols[0].split_once('/')?;
    let len: u8 = len_s.parse().ok()?;
    let ip: IpAddr = addr_s.parse().ok()?;
    let asn: u32 = cols[1].parse().ok()?;
    let mut info = HostInfo {
        asn: Some(asn),
        as_name: cols
            .get(2)
            .filter(|s| !s.is_empty())
            .map(|s| (*s).to_string()),
        country: cols
            .get(3)
            .filter(|s| !s.is_empty())
            .map(|s| (*s).to_string()),
        city: cols
            .get(4)
            .filter(|s| !s.is_empty())
            .map(|s| (*s).to_string()),
        latitude: cols.get(5).and_then(|s| s.parse().ok()),
        longitude: cols.get(6).and_then(|s| s.parse().ok()),
        ptr: None,
    };
    // An explicit empty ASN name should not block a later enricher via Some("").
    if info.as_name.as_deref() == Some("") {
        info.as_name = None;
    }
    let key = match ip {
        IpAddr::V4(v) if len <= 32 => PrefixKey::V4(mask_v4(u32::from(v), len)),
        IpAddr::V6(v) if len <= 128 => PrefixKey::V6(mask_v6(u128::from(v), len)),
        _ => return None,
    };
    Some((len, info, key))
}

fn mask_v4(bits: u32, len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        bits & (!0u32 << (32 - len))
    }
}

fn mask_v6(bits: u128, len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        bits & (!0u128 << (128 - len))
    }
}

/// Build the enricher the daemon should use from config flags.
pub fn from_config(reverse_dns: bool, asn_tsv: Option<&Path>) -> Box<dyn Enricher> {
    let mut parts: Vec<Box<dyn Enricher>> = Vec::new();
    if let Some(path) = asn_tsv {
        match PrefixTable::load(path) {
            Ok(table) => parts.push(Box::new(table)),
            Err(err) => tracing::warn!(path = %path.display(), %err, "ASN table not loaded"),
        }
    }
    if reverse_dns {
        parts.push(Box::new(PtrEnricher));
    }
    if parts.is_empty() {
        Box::new(NullEnricher)
    } else {
        Box::new(Chain::new(parts))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::Ipv4Addr;

    #[test]
    fn longest_prefix_wins() {
        let dir =
            std::env::temp_dir().join(format!("pathweb-asn-{}-{}", std::process::id(), line!()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("asn.tsv");
        {
            let mut f = File::create(&path).unwrap();
            writeln!(f, "# comment").unwrap();
            writeln!(f, "192.0.2.0/24\t64500\tPARENT\tUS\tWide").unwrap();
            writeln!(f, "192.0.2.128/25\t64501\tCHILD\tUS\tNarrow\t37.5\t-122.1").unwrap();
            writeln!(f, "2001:db8::/32\t64510\tV6NET").unwrap();
        }
        let table = PrefixTable::load(&path).unwrap();
        let broad = table.lookup(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
        assert_eq!(broad.asn, Some(64500));
        assert_eq!(broad.as_name.as_deref(), Some("PARENT"));
        let narrow = table.lookup(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200)));
        assert_eq!(narrow.asn, Some(64501));
        assert_eq!(narrow.city.as_deref(), Some("Narrow"));
        assert_eq!(narrow.latitude, Some(37.5));
        let v6 = table.lookup("2001:db8::55".parse().unwrap());
        assert_eq!(v6.asn, Some(64510));
        let miss = table.lookup(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));
        assert!(miss.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chain_prefers_earlier_asn_but_keeps_ptr() {
        struct Asn;
        impl Enricher for Asn {
            fn enrich(&self, _ip: IpAddr) -> HostInfo {
                HostInfo {
                    asn: Some(1),
                    as_name: Some("A".into()),
                    ..HostInfo::default()
                }
            }
        }
        struct Ptr;
        impl Enricher for Ptr {
            fn enrich(&self, _ip: IpAddr) -> HostInfo {
                HostInfo {
                    ptr: Some("hop.example".into()),
                    asn: Some(2),
                    ..HostInfo::default()
                }
            }
        }
        let chain = Chain::new(vec![Box::new(Asn), Box::new(Ptr)]);
        let info = chain.enrich(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(info.asn, Some(1));
        assert_eq!(info.ptr.as_deref(), Some("hop.example"));
    }
}
