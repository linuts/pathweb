//! Runtime configuration.
//!
//! The database is the source of truth for targets once the process is up:
//! `pathweb target add` writes a row that survives restarts. On startup, any
//! `[[targets]]` in the TOML file are upserted so editing the file and
//! restarting still works. Targets that exist only in the database are left
//! alone — removing a line from the file does not delete history.
//!
//! Missing file means defaults. That is what `pathweb demo` relies on.

use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::model::Protocol;

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub probe: ProbeSettings,
    #[serde(default)]
    pub targets: Vec<TargetConfig>,
    #[serde(default)]
    pub enrich: EnrichConfig,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_database")]
    pub database: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            database: default_database(),
        }
    }
}

fn default_listen() -> String {
    "127.0.0.1:8080".to_string()
}

fn default_database() -> String {
    "pathweb.db".to_string()
}

/// Knobs for one probing round. These are the defaults a target inherits.
/// The dashboard and `target edit` can override them per host; the running
/// daemon reads the override on the next round. `pps` is still process-wide.
#[derive(Clone, Debug, Deserialize)]
pub struct ProbeSettings {
    #[serde(default = "default_max_ttl")]
    pub max_ttl: u8,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// How many distinct flow ids to send per destination and protocol.
    /// Each id is held constant while TTL increases (Paris/Dublin style) and
    /// varied across ids so ECMP branches are enumerated on purpose.
    #[serde(default = "default_flows")]
    pub flows: u16,
    #[serde(default = "default_protocols")]
    pub protocols: Vec<Protocol>,
    #[serde(default = "default_versions")]
    pub ip_versions: Vec<u8>,
    /// Global send rate. Raw probes are easy to turn into a flood; this cap
    /// is shared by every in-flight flow.
    #[serde(default = "default_pps")]
    pub pps: u32,
    #[serde(default = "default_udp_port")]
    pub udp_port: u16,
    #[serde(default = "default_tcp_port")]
    pub tcp_port: u16,
    /// Edges not seen within this many seconds are marked stale in the API
    /// (faded in the UI) but stay in the time window.
    #[serde(default = "default_stale_secs")]
    pub stale_after_secs: u64,
    #[serde(default = "default_bucket_secs")]
    pub bucket_secs: u64,
    #[serde(default = "default_spike_factor")]
    pub spike_factor: f64,
    #[serde(default = "default_spike_floor_ms")]
    pub spike_floor_ms: u64,
}

impl Default for ProbeSettings {
    fn default() -> Self {
        Self {
            max_ttl: default_max_ttl(),
            timeout_ms: default_timeout_ms(),
            flows: default_flows(),
            protocols: default_protocols(),
            ip_versions: default_versions(),
            pps: default_pps(),
            udp_port: default_udp_port(),
            tcp_port: default_tcp_port(),
            stale_after_secs: default_stale_secs(),
            bucket_secs: default_bucket_secs(),
            spike_factor: default_spike_factor(),
            spike_floor_ms: default_spike_floor_ms(),
        }
    }
}

fn default_max_ttl() -> u8 {
    32
}
fn default_timeout_ms() -> u64 {
    800
}
fn default_flows() -> u16 {
    8
}
fn default_protocols() -> Vec<Protocol> {
    vec![Protocol::Udp, Protocol::Icmp]
}
fn default_versions() -> Vec<u8> {
    vec![4, 6]
}
fn default_pps() -> u32 {
    32
}
fn default_udp_port() -> u16 {
    33434
}
fn default_tcp_port() -> u16 {
    443
}
fn default_stale_secs() -> u64 {
    45 * 60
}
fn default_bucket_secs() -> u64 {
    300
}
fn default_spike_factor() -> f64 {
    2.0
}
fn default_spike_floor_ms() -> u64 {
    20
}

#[derive(Clone, Debug, Deserialize)]
pub struct TargetConfig {
    pub host: String,
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_interval() -> u64 {
    120
}
fn default_enabled() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize)]
pub struct EnrichConfig {
    #[serde(default = "default_enabled")]
    pub reverse_dns: bool,
    /// Optional offline prefix table. See `examples/asn.tsv`.
    #[serde(default)]
    pub asn_tsv: Option<String>,
}

impl Default for EnrichConfig {
    fn default() -> Self {
        Self {
            reverse_dns: true,
            asn_tsv: None,
        }
    }
}

impl Config {
    /// Load `path`. When `path` is `None`, read `./pathweb.toml` if it
    /// exists, otherwise return defaults.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let resolved: Option<PathBuf> = match path {
            Some(p) => Some(p.to_path_buf()),
            None => {
                let local = PathBuf::from("pathweb.toml");
                if local.exists() {
                    Some(local)
                } else {
                    None
                }
            }
        };
        let Some(path) = resolved else {
            return Ok(Config::default());
        };
        let text = fs::read_to_string(&path)
            .map_err(|e| Error::Config(format!("reading {}: {e}", path.display())))?;
        toml::from_str(&text).map_err(|e| Error::Config(format!("{}: {e}", path.display())))
    }
}
