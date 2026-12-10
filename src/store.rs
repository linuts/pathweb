//! SQLite graph store.
//!
//! SQLite is the default backend because pathweb is a single writer on one
//! host: an embedded file needs no server, copies with the laptop, and still
//! gives transactions so a trace is either fully merged or not at all. The
//! graph is small (routers, not a social network) and the heavy question is
//! "what did we see in this time window", which is an indexed table scan
//! rather than a traversal engine. [`SqliteStore`] is the concrete type the
//! rest of the program uses. The operations are ordinary methods — ingest,
//! query, targets — so a later graph database can mirror them without
//! leaking SQL into the scheduler or the HTTP layer.
//!
//! # Merge rules
//!
//! * An IP address is one node, no matter which target or flow saw it.
//! * A silent hop is one node per [`crate::graph::PlaceholderKey`].
//! * Seeing an address at a TTL merges the placeholder that key names: edges,
//!   path hops, and loss samples move onto the IP, and the placeholder row
//!   stays only as `merged_into` so we don't forget it happened.
//! * A flow whose hop list changed inserts a new path row. The previous path
//!   stops being refreshed, so edges that only it used go stale and the
//!   dashboard can show the divergence.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use rusqlite::{params, Connection, OptionalExtension, Transaction};

use crate::enrich::HostInfo;
use crate::error::{Error, Result};
use crate::events::PathEvent;
use crate::graph::{self, HopId, PlannedHop};
use crate::model::{
    canon, flow_key, ip_version, now_ms, GraphDto, GraphEdge, GraphNode, GraphQuery, LatencyReport,
    NodeRecord, RawTrace, StoredEvent, Target,
};
use crate::stats::{self, Sample};

/// What to do while folding a trace in. Seeding historical demo data turns
/// events and spike detection off so the event log stays about live changes.
/// How far along a flow this write is. A live round uses [`Growing`] once per
/// hop so the dashboard can draw the path before the last TTL returns, then
/// [`Finalize`] to close the path without recording those samples twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngestPhase {
    Complete,
    Growing,
    Finalize,
}

#[derive(Clone, Debug)]
pub struct IngestOpts {
    pub record_events: bool,
    pub detect_spikes: bool,
    pub spike_factor: f64,
    pub spike_floor_us: u64,
    pub phase: IngestPhase,
    /// `local` keeps the single historical root. A real attachment key anchors
    /// the trace, and the placeholders before the first reply, to that origin.
    pub origin_key: String,
    pub origin_id: Option<i64>,
    pub origin_node_id: Option<i64>,
    pub origin_label: String,
}

impl TargetUpdate {
    /// Check ranges and rewrite protocol / version strings into canonical form.
    /// An empty protocol or version string clears the override.
    pub fn normalized(self) -> std::result::Result<Self, String> {
        use crate::model::{check_range, normalize_protocols, normalize_versions};
        if let Some(interval) = self.interval_secs {
            check_range("interval_secs", interval, 5, 86_400)?;
        }
        if let Some(Some(flows)) = self.flows {
            check_range("flows", flows, 1, 32)?;
        }
        if let Some(Some(max_ttl)) = self.max_ttl {
            check_range("max_ttl", max_ttl, 1, 64)?;
        }
        if let Some(Some(timeout)) = self.timeout_ms {
            check_range("timeout_ms", timeout, 50, 30_000)?;
        }
        let protocols = match self.protocols {
            Some(raw) => Some(normalize_protocols(&raw)?),
            None => None,
        };
        let ip_versions = match self.ip_versions {
            Some(raw) => Some(normalize_versions(&raw)?),
            None => None,
        };
        Ok(Self {
            interval_secs: self.interval_secs,
            protocols,
            ip_versions,
            flows: self.flows,
            max_ttl: self.max_ttl,
            timeout_ms: self.timeout_ms,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.interval_secs.is_none()
            && self.protocols.is_none()
            && self.ip_versions.is_none()
            && self.flows.is_none()
            && self.max_ttl.is_none()
            && self.timeout_ms.is_none()
    }
}

impl Default for IngestOpts {
    fn default() -> Self {
        Self {
            record_events: true,
            detect_spikes: true,
            spike_factor: 2.0,
            spike_floor_us: 20_000,
            phase: IngestPhase::Complete,
            origin_key: "local".into(),
            origin_id: None,
            origin_node_id: None,
            origin_label: String::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct IngestOutcome {
    pub path_id: i64,
    pub fingerprint: String,
    pub new_path: bool,
    pub path_changed: bool,
    pub resolved_placeholders: Vec<(String, IpAddr)>,
    pub events: Vec<PathEvent>,
    /// Last hop written, so the live feed can highlight it.
    pub focus_node_id: Option<i64>,
    pub focus_edge_id: Option<i64>,
    pub focus_node_is_new: bool,
}

/// Fields a caller may change on a target. `None` leaves the column alone.
/// An empty `protocols` or `ip_versions` string clears the override so the
/// target inherits the daemon config again.
#[derive(Clone, Debug, Default)]
pub struct TargetUpdate {
    pub interval_secs: Option<i64>,
    pub protocols: Option<String>,
    pub ip_versions: Option<String>,
    /// `None` leaves the column. `Some(None)` clears it so the target inherits
    /// the daemon config. `Some(Some(n))` sets it. JSON `null` is the clear.
    pub flows: Option<Option<i64>>,
    pub max_ttl: Option<Option<i64>>,
    pub timeout_ms: Option<Option<i64>>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct OriginRecord {
    pub id: i64,
    pub key: String,
    pub label: String,
    pub iface: String,
    pub source_addr: String,
    pub gateway: String,
    pub public_ip: Option<String>,
    pub asn: Option<u32>,
    pub network_name: Option<String>,
    pub node_id: i64,
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Clone, Debug)]
pub struct OriginUpdate {
    pub id: i64,
    pub node_id: i64,
    pub key: String,
    pub label: String,
    pub changed: bool,
    pub previous_label: Option<String>,
}

pub enum LatencySubject {
    Node(i64),
    Edge(i64),
}

pub struct SqliteStore {
    conn: Mutex<Connection>,
    local_label: String,
}

impl SqliteStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        migrate(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            local_label: hostname(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|err| err.into_inner())
    }

    pub fn upsert_target(&self, host: &str, interval_secs: i64, enabled: bool) -> Result<Target> {
        self.upsert_target_inner(host, interval_secs, enabled, false)
    }

    /// Add or revive a host and ask the running daemon for a round now.
    /// Pause is cleared. An import from the config file uses [`upsert_target`]
    /// instead, so a pause the user set is not undone on every restart.
    pub fn add_target(&self, host: &str, interval_secs: i64) -> Result<Target> {
        self.upsert_target_inner(host, interval_secs, true, true)
    }

    fn upsert_target_inner(
        &self,
        host: &str,
        interval_secs: i64,
        enabled: bool,
        probe_now: bool,
    ) -> Result<Target> {
        let now = now_ms();
        let conn = self.lock();
        // `archived` and `paused` on the right-hand side are the row before
        // this update. Bringing an archived host back from the config file
        // unpauses it; an explicit add always does.
        conn.execute(
            "INSERT INTO targets (host, interval_secs, enabled, created_at, updated_at, probe_requested, archived, paused)
             VALUES (?1, ?2, ?3, ?4, ?4, ?5, 0, 0)
             ON CONFLICT(host) DO UPDATE SET
                interval_secs = excluded.interval_secs,
                enabled = excluded.enabled,
                updated_at = excluded.updated_at,
                probe_requested = CASE WHEN ?5 = 1 OR targets.archived = 1 THEN 1 ELSE targets.probe_requested END,
                paused = CASE WHEN ?5 = 1 OR targets.archived = 1 THEN 0 ELSE targets.paused END,
                archived = 0",
            params![host, interval_secs, enabled as i64, now, probe_now as i64],
        )?;
        load_target_by_host(&conn, host)?
            .ok_or_else(|| Error::Msg(format!("target {host} missing after upsert")))
    }

    /// A crash mid-round leaves `status = probing`, which would hide the
    /// target from the scheduler forever. Startup puts those rows back to idle.
    /// Upsert the attachment and extend its open session, or open a new
    /// session when the key changed. The returned `changed` flag is how the
    /// scheduler decides to emit `OriginChanged`.
    pub fn record_origin(
        &self,
        snap: &crate::origin::OriginSnapshot,
        now: i64,
    ) -> Result<OriginUpdate> {
        let key = snap.key();
        let label = snap.label();
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let existing: Option<(i64, i64)> = tx
            .query_row(
                "SELECT id, node_id FROM origins WHERE origin_key = ?1",
                [&key],
                |r| Ok((r.get(0)?, r.get::<_, Option<i64>>(1)?.unwrap_or(0))),
            )
            .optional()?;
        let (origin_id, node_id) = if let Some((id, node_id)) = existing.filter(|(_, n)| *n != 0) {
            tx.execute(
                "UPDATE origins SET label = ?1, iface = ?2, source_addr = ?3, gateway = ?4,
                    public_ip = ?5, asn = ?6, network_name = ?7, last_seen = ?8
                 WHERE id = ?9",
                params![
                    label,
                    snap.iface,
                    snap.source,
                    snap.gateway,
                    snap.public_ip,
                    snap.asn.map(|a| a as i64),
                    snap.network_name,
                    now,
                    id
                ],
            )?;
            tx.execute(
                "UPDATE nodes SET label = ?1, ip = ?2, last_seen = MAX(last_seen, ?3) WHERE id = ?4",
                params![label, snap.source, now, node_id],
            )?;
            (id, node_id)
        } else {
            tx.execute(
                "INSERT INTO nodes (kind, placeholder_key, ip, label, first_seen, last_seen)
                 VALUES ('origin', ?1, ?2, ?3, ?4, ?4)",
                params![key, snap.source, label, now],
            )?;
            let node_id = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO origins
                    (origin_key, label, iface, source_addr, gateway, public_ip, asn, network_name, node_id, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
                params![
                    key,
                    label,
                    snap.iface,
                    snap.source,
                    snap.gateway,
                    snap.public_ip,
                    snap.asn.map(|a| a as i64),
                    snap.network_name,
                    node_id,
                    now
                ],
            )?;
            (tx.last_insert_rowid(), node_id)
        };
        let previous: Option<(i64, String)> = tx
            .query_row(
                "SELECT s.origin_id, o.label
                 FROM origin_sessions s JOIN origins o ON o.id = s.origin_id
                 ORDER BY s.id DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let changed = match previous {
            Some((prev_id, _)) if prev_id == origin_id => {
                tx.execute(
                    "UPDATE origin_sessions SET last_seen = ?1, public_ip = ?2, asn = ?3, network_name = ?4
                     WHERE id = (SELECT id FROM origin_sessions ORDER BY id DESC LIMIT 1)",
                    params![
                        now,
                        snap.public_ip,
                        snap.asn.map(|a| a as i64),
                        snap.network_name
                    ],
                )?;
                false
            }
            Some(_) => {
                tx.execute(
                    "INSERT INTO origin_sessions (origin_id, first_seen, last_seen, public_ip, asn, network_name)
                     VALUES (?1, ?2, ?2, ?3, ?4, ?5)",
                    params![
                        origin_id,
                        now,
                        snap.public_ip,
                        snap.asn.map(|a| a as i64),
                        snap.network_name
                    ],
                )?;
                true
            }
            None => {
                tx.execute(
                    "INSERT INTO origin_sessions (origin_id, first_seen, last_seen, public_ip, asn, network_name)
                     VALUES (?1, ?2, ?2, ?3, ?4, ?5)",
                    params![
                        origin_id,
                        now,
                        snap.public_ip,
                        snap.asn.map(|a| a as i64),
                        snap.network_name
                    ],
                )?;
                false
            }
        };
        let previous_label =
            previous.and_then(|(id, label)| if id == origin_id { None } else { Some(label) });
        tx.commit()?;
        Ok(OriginUpdate {
            id: origin_id,
            node_id,
            key,
            label,
            changed,
            previous_label,
        })
    }

    pub fn list_origins(&self) -> Result<Vec<OriginRecord>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, origin_key, label, iface, source_addr, gateway, public_ip, asn, network_name,
                    node_id, first_seen, last_seen
             FROM origins ORDER BY last_seen DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            let asn: Option<i64> = r.get(7)?;
            Ok(OriginRecord {
                id: r.get(0)?,
                key: r.get(1)?,
                label: r.get(2)?,
                iface: r.get(3)?,
                source_addr: r.get(4)?,
                gateway: r.get(5)?,
                public_ip: r.get(6)?,
                asn: asn.map(|a| a as u32),
                network_name: r.get(8)?,
                node_id: r.get(9)?,
                first_seen: r.get(10)?,
                last_seen: r.get(11)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn recover_stuck_probes(&self) -> Result<()> {
        self.lock().execute(
            "UPDATE targets SET status = 'idle', updated_at = ?1 WHERE status = 'probing'",
            [now_ms()],
        )?;
        Ok(())
    }

    pub fn list_targets(&self) -> Result<Vec<Target>> {
        let conn = self.lock();
        let sql = format!("{TARGET_SELECT} ORDER BY t.archived, t.host");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], row_target)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn set_enabled(&self, host: &str, enabled: bool) -> Result<bool> {
        let n = self.lock().execute(
            "UPDATE targets SET enabled = ?1, updated_at = ?2 WHERE host = ?3",
            params![enabled as i64, now_ms(), host],
        )?;
        Ok(n > 0)
    }

    /// Targets the scheduler should start. A requested scan runs even when
    /// the target is paused; otherwise pause and an in-flight round hold it.
    /// New rows (`last_probe_at` null) are due immediately.
    pub fn due_targets(&self, now: i64) -> Result<Vec<Target>> {
        let conn = self.lock();
        let sql = format!(
            "{TARGET_SELECT} \
             WHERE t.archived = 0 AND t.enabled = 1 AND t.status != 'probing' \
               AND (t.probe_requested = 1 \
                    OR (t.paused = 0 AND (t.last_probe_at IS NULL \
                        OR t.last_probe_at + t.interval_secs * 1000 <= ?1))) \
             ORDER BY t.probe_requested DESC, COALESCE(t.last_probe_at, 0)"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([now], row_target)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn mark_probed(&self, id: i64, now: i64) -> Result<()> {
        self.lock().execute(
            "UPDATE targets SET last_probe_at = ?1, updated_at = ?1 WHERE id = ?2",
            params![now, id],
        )?;
        Ok(())
    }

    pub fn begin_probe(&self, id: i64, now: i64) -> Result<()> {
        self.lock().execute(
            "UPDATE targets SET status = 'probing', probe_requested = 0, last_error = NULL, \
             last_probe_at = ?1, updated_at = ?1 WHERE id = ?2",
            params![now, id],
        )?;
        Ok(())
    }

    pub fn end_probe(&self, id: i64, error: Option<&str>) -> Result<()> {
        self.lock().execute(
            "UPDATE targets SET status = 'idle', last_error = ?1, updated_at = ?2 WHERE id = ?3",
            params![error, now_ms(), id],
        )?;
        Ok(())
    }

    pub fn set_paused(&self, host: &str, paused: bool) -> Result<bool> {
        let n = self.lock().execute(
            "UPDATE targets SET paused = ?1, updated_at = ?2 WHERE host = ?3 AND archived = 0",
            params![paused as i64, now_ms(), host],
        )?;
        Ok(n > 0)
    }

    pub fn request_probe(&self, host: &str) -> Result<bool> {
        let n = self.lock().execute(
            "UPDATE targets SET probe_requested = 1, updated_at = ?1 \
             WHERE host = ?2 AND archived = 0",
            params![now_ms(), host],
        )?;
        Ok(n > 0)
    }

    pub fn update_target(&self, host: &str, update: &TargetUpdate) -> Result<Option<Target>> {
        let conn = self.lock();
        let exists: Option<i64> = conn
            .query_row(
                "SELECT id FROM targets WHERE host = ?1 AND archived = 0",
                [host],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Ok(None);
        }
        if let Some(interval) = update.interval_secs {
            conn.execute(
                "UPDATE targets SET interval_secs = ?1, updated_at = ?2 WHERE host = ?3",
                params![interval, now_ms(), host],
            )?;
        }
        if let Some(protocols) = &update.protocols {
            let value = if protocols.is_empty() {
                None
            } else {
                Some(protocols.as_str())
            };
            conn.execute(
                "UPDATE targets SET protocols = ?1, updated_at = ?2 WHERE host = ?3",
                params![value, now_ms(), host],
            )?;
        }
        if let Some(versions) = &update.ip_versions {
            let value = if versions.is_empty() {
                None
            } else {
                Some(versions.as_str())
            };
            conn.execute(
                "UPDATE targets SET ip_versions = ?1, updated_at = ?2 WHERE host = ?3",
                params![value, now_ms(), host],
            )?;
        }
        if let Some(flows) = update.flows {
            conn.execute(
                "UPDATE targets SET flows = ?1, updated_at = ?2 WHERE host = ?3",
                params![flows, now_ms(), host],
            )?;
        }
        if let Some(max_ttl) = update.max_ttl {
            conn.execute(
                "UPDATE targets SET max_ttl = ?1, updated_at = ?2 WHERE host = ?3",
                params![max_ttl, now_ms(), host],
            )?;
        }
        if let Some(timeout_ms) = update.timeout_ms {
            conn.execute(
                "UPDATE targets SET timeout_ms = ?1, updated_at = ?2 WHERE host = ?3",
                params![timeout_ms, now_ms(), host],
            )?;
        }
        load_target_by_host(&conn, host)
    }

    /// Stop probing but leave paths in the graph.
    pub fn archive_target(&self, host: &str) -> Result<bool> {
        let n = self.lock().execute(
            "UPDATE targets SET archived = 1, enabled = 0, paused = 1, probe_requested = 0, \
             status = 'idle', updated_at = ?1 WHERE host = ?2 AND archived = 0",
            params![now_ms(), host],
        )?;
        Ok(n > 0)
    }

    /// Remove the target and every path that existed only for it. Shared hops
    /// that other targets still use stay.
    pub fn purge_target(&self, host: &str) -> Result<bool> {
        let mut conn = self.lock();
        let id: Option<i64> = conn
            .query_row("SELECT id FROM targets WHERE host = ?1", [host], |r| {
                r.get(0)
            })
            .optional()?;
        let Some(id) = id else {
            return Ok(false);
        };
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM observations WHERE target_id = ?1 OR path_id IN \
             (SELECT id FROM paths WHERE target_id = ?1)",
            [id],
        )?;
        tx.execute("DELETE FROM targets WHERE id = ?1", [id])?;
        tx.execute(
            "DELETE FROM edges WHERE id NOT IN ( \
                SELECT e.id FROM edges e \
                JOIN path_hops a ON a.node_id = e.src_id \
                JOIN path_hops b ON b.path_id = a.path_id AND b.pos = a.pos + 1 AND b.node_id = e.dst_id \
             )",
            [],
        )?;
        tx.execute(
            "UPDATE nodes SET merged_into = NULL \
             WHERE merged_into IS NOT NULL AND merged_into NOT IN (SELECT node_id FROM path_hops)",
            [],
        )?;
        tx.execute(
            "DELETE FROM nodes WHERE kind != 'local' AND id NOT IN (SELECT node_id FROM path_hops)",
            [],
        )?;
        tx.commit()?;
        Ok(true)
    }

    pub fn replace_addrs(&self, target_id: i64, addrs: &[IpAddr], now: i64) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM target_addrs WHERE target_id = ?1", [target_id])?;
        for addr in addrs {
            let ip = canon(*addr);
            tx.execute(
                "INSERT INTO target_addrs (target_id, addr, ip_version, last_resolved)
                 VALUES (?1, ?2, ?3, ?4)",
                params![target_id, ip.to_string(), ip_version(ip) as i64, now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn path_count(&self) -> Result<i64> {
        let n: i64 = self
            .lock()
            .query_row("SELECT COUNT(*) FROM paths", [], |r| r.get(0))?;
        Ok(n)
    }

    /// Wipe targets and the graph. Used by `pathweb demo --reseed`.
    pub fn clear_all(&self) -> Result<()> {
        self.lock().execute_batch(
            "UPDATE nodes SET merged_into = NULL;
             DELETE FROM observations;
             DELETE FROM path_hops;
             DELETE FROM paths;
             DELETE FROM edges;
             DELETE FROM domain_members;
             DELETE FROM origin_sessions;
             DELETE FROM origins;
             DELETE FROM nodes;
             DELETE FROM target_addrs;
             DELETE FROM targets;
             DELETE FROM events;",
        )?;
        Ok(())
    }

    pub fn apply_enrichment(&self, ip: IpAddr, info: &HostInfo) -> Result<()> {
        if info.is_empty() {
            return Ok(());
        }
        let ip_s = canon(ip).to_string();
        let conn = self.lock();
        let current: Option<(i64, Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT id, label, ptr FROM nodes WHERE ip = ?1",
                [&ip_s],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((id, label, ptr)) = current else {
            return Ok(());
        };
        let new_ptr = info.ptr.clone().or(ptr);
        let new_label = if let Some(p) = &info.ptr {
            p.clone()
        } else {
            label.unwrap_or(ip_s)
        };
        conn.execute(
            "UPDATE nodes SET
                label = ?2,
                ptr = COALESCE(?3, ptr),
                asn = COALESCE(?4, asn),
                as_name = COALESCE(?5, as_name),
                country = COALESCE(?6, country),
                city = COALESCE(?7, city),
                lat = COALESCE(?8, lat),
                lon = COALESCE(?9, lon)
             WHERE id = ?1",
            params![
                id,
                new_label,
                new_ptr,
                info.asn.map(|a| a as i64),
                info.as_name,
                info.country,
                info.city,
                info.latitude,
                info.longitude,
            ],
        )?;
        Ok(())
    }

    pub fn record_event(&self, event: &PathEvent) -> Result<i64> {
        let conn = self.lock();
        insert_event(&conn, event)?;
        Ok(conn.last_insert_rowid())
    }

    pub fn max_event_id(&self) -> Result<i64> {
        let id: i64 =
            self.lock()
                .query_row("SELECT COALESCE(MAX(id), 0) FROM events", [], |r| r.get(0))?;
        Ok(id)
    }

    pub fn events_after(&self, id: i64) -> Result<Vec<(i64, PathEvent)>> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT id, payload FROM events WHERE id > ?1 ORDER BY id ASC LIMIT 200")?;
        let rows = stmt.query_map([id], |r| {
            let id: i64 = r.get(0)?;
            let payload: String = r.get(1)?;
            Ok((id, payload))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, payload) = row?;
            if let Ok(event) = serde_json::from_str::<PathEvent>(&payload) {
                out.push((id, event));
            }
        }
        Ok(out)
    }

    pub fn recent_events(&self, limit: i64) -> Result<Vec<StoredEvent>> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT id, ts, kind, payload FROM events ORDER BY id DESC LIMIT ?1")?;
        let rows = stmt.query_map([limit], |r| {
            let payload_s: String = r.get(3)?;
            let payload: serde_json::Value =
                serde_json::from_str(&payload_s).unwrap_or(serde_json::Value::Null);
            let summary = payload
                .get("summary")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            Ok(StoredEvent {
                id: r.get(0)?,
                ts_ms: r.get(1)?,
                kind: r.get(2)?,
                summary,
                payload,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Fold one flow's traceroute into the shared graph.
    pub fn ingest(&self, trace: &RawTrace, opts: &IngestOpts) -> Result<IngestOutcome> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let outcome = ingest_tx(&tx, trace, opts, &self.local_label)?;
        tx.commit()?;
        Ok(outcome)
    }

    pub fn graph(&self, q: &GraphQuery) -> Result<GraphDto> {
        let conn = self.lock();
        graph_query(&conn, q)
    }

    pub fn node(&self, id: i64) -> Result<Option<NodeRecord>> {
        let conn = self.lock();
        load_node(&conn, id)
    }

    pub fn latency(
        &self,
        subject: LatencySubject,
        since_ms: i64,
        until_ms: i64,
        bucket_ms: i64,
    ) -> Result<LatencyReport> {
        let conn = self.lock();
        let (where_sql, id, subject_name) = match subject {
            LatencySubject::Node(id) => ("node_id = ?1", id, format!("node:{id}")),
            LatencySubject::Edge(id) => ("edge_id = ?1", id, format!("edge:{id}")),
        };
        let sql = format!(
            "SELECT ts, rtt_us, responded FROM observations
             WHERE {where_sql} AND ts >= ?2 AND ts <= ?3
             ORDER BY ts ASC
             LIMIT 200000"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![id, since_ms, until_ms], |r| {
            let ts: i64 = r.get(0)?;
            let rtt: Option<i64> = r.get(1)?;
            let responded: i64 = r.get(2)?;
            let rtt_us = if responded != 0 {
                rtt.map(|v| v as u64)
            } else {
                None
            };
            Ok(Sample { ts_ms: ts, rtt_us })
        })?;
        let samples = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(LatencyReport {
            subject: subject_name,
            buckets: stats::aggregate_buckets(&samples, bucket_ms),
            summary: stats::summarize(&samples),
        })
    }
}

const TARGET_SELECT: &str = "\
SELECT t.id, t.host, t.interval_secs, t.enabled, t.last_probe_at, t.created_at, \
       t.status, t.last_error, t.paused, t.probe_requested, t.archived, \
       t.protocols, t.ip_versions, t.flows, t.max_ttl, t.timeout_ms, \
       (SELECT COUNT(*) FROM paths p WHERE p.target_id = t.id) \
FROM targets t";

fn migrate(conn: &Connection) -> Result<()> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version < 1 {
        conn.execute_batch(include_str!("../sql/001_init.sql"))?;
        conn.execute_batch("PRAGMA user_version = 1;")?;
    }
    if version < 2 {
        conn.execute_batch(include_str!("../sql/002_targets.sql"))?;
        conn.execute_batch("PRAGMA user_version = 2;")?;
    }
    if version < 3 {
        conn.execute_batch(include_str!("../sql/003_placeholders.sql"))?;
        rewrite_placeholder_keys(conn)?;
        conn.execute_batch("PRAGMA user_version = 3;")?;
    }
    if version < 4 {
        conn.execute_batch(include_str!("../sql/004_origins.sql"))?;
        conn.execute_batch("PRAGMA user_version = 4;")?;
    }
    if version < 5 {
        conn.execute_batch(include_str!("../sql/005_domains.sql"))?;
        backfill_domains(conn)?;
        conn.execute_batch("PRAGMA user_version = 5;")?;
    }
    Ok(())
}

/// Paths that already named a destination become members of that domain.
/// New ingests do the same thing; this only covers databases created before
/// the domain node existed.
fn backfill_domains(conn: &Connection) -> Result<()> {
    let rows: Vec<(String, i64, i64)> = {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT t.host, n.id, p.last_seen
             FROM paths p
             JOIN targets t ON t.id = p.target_id
             JOIN nodes n ON n.ip = p.dst_addr
             WHERE n.kind = 'ip'",
        )?;
        let out = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        out.collect::<rusqlite::Result<Vec<_>>>()?
    };
    let tx = conn.unchecked_transaction()?;
    for (host, leaf_id, ts) in rows {
        let (domain_id, _) = ensure_domain(&tx, &host, ts)?;
        link_domain(&tx, domain_id, leaf_id)?;
        tx.execute(
            "UPDATE nodes SET label = ip WHERE id = ?1 AND label = ?2",
            params![leaf_id, host],
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn domain_key(host: &str) -> String {
    format!("dom|{host}")
}

fn ensure_domain(tx: &Transaction<'_>, host: &str, ts: i64) -> Result<(i64, bool)> {
    let key = domain_key(host);
    let existing: Option<i64> = tx
        .query_row("SELECT id FROM nodes WHERE domain_key = ?1", [&key], |r| {
            r.get(0)
        })
        .optional()?;
    if let Some(id) = existing {
        tx.execute(
            "UPDATE nodes SET last_seen = MAX(last_seen, ?1), label = ?2 WHERE id = ?3",
            params![ts, host, id],
        )?;
        return Ok((id, false));
    }
    tx.execute(
        "INSERT INTO nodes (kind, domain_key, label, first_seen, last_seen)
         VALUES ('domain', ?1, ?2, ?3, ?3)",
        params![key, host, ts],
    )?;
    Ok((tx.last_insert_rowid(), true))
}

fn link_domain(tx: &Transaction<'_>, domain_id: i64, leaf_id: i64) -> Result<()> {
    if domain_id == leaf_id {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO domain_members (domain_id, leaf_id) VALUES (?1, ?2)
         ON CONFLICT (domain_id, leaf_id) DO NOTHING",
        params![domain_id, leaf_id],
    )?;
    Ok(())
}

/// Old diamonds were `ph|{prev}|{next}|{ttl}` or `ph|{prev}|unreached|{n}`,
/// and one row could sit on paths to several hosts. The current key is
/// `ph|{target host}|{last responder}|{offset}`. A row that several hosts
/// shared is split, one diamond per host. A timeout is not a confirmed router.
fn rewrite_placeholder_keys(conn: &Connection) -> Result<()> {
    let tx = conn.unchecked_transaction()?;
    let ids: Vec<i64> = {
        let mut stmt = tx.prepare(
            "SELECT id FROM nodes
             WHERE kind = 'placeholder' AND merged_into IS NULL AND placeholder_key IS NOT NULL",
        )?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for id in ids {
        split_placeholder_by_target(&tx, id)?;
    }
    ensure_path_edges(&tx)?;
    tx.commit()?;
    Ok(())
}

fn split_placeholder_by_target(tx: &Transaction<'_>, node_id: i64) -> Result<()> {
    let uses: Vec<(i64, String, i64, String)> = {
        let mut stmt = tx.prepare(
            "SELECT ph.path_id, t.host, ph.pos - anchor.pos, an.kind, an.ip
             FROM path_hops ph
             JOIN paths p ON p.id = ph.path_id
             JOIN targets t ON t.id = p.target_id
             JOIN path_hops anchor ON anchor.path_id = ph.path_id
             JOIN nodes an ON an.id = anchor.node_id
             WHERE ph.node_id = ?1
               AND anchor.pos < ph.pos
               AND an.kind != 'placeholder'
               AND anchor.pos = (
                   SELECT MAX(a2.pos) FROM path_hops a2
                   JOIN nodes n2 ON n2.id = a2.node_id
                   WHERE a2.path_id = ph.path_id
                     AND a2.pos < ph.pos
                     AND n2.kind != 'placeholder'
               )",
        )?;
        let rows = stmt.query_map([node_id], |r| {
            let path_id: i64 = r.get(0)?;
            let host: String = r.get(1)?;
            let delta: i64 = r.get(2)?;
            let kind: String = r.get(3)?;
            let ip: Option<String> = r.get(4)?;
            let prev = if kind == "local" {
                "local".to_string()
            } else {
                ip.unwrap_or_else(|| "local".into())
            };
            Ok((path_id, host, delta, prev))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    if uses.is_empty() {
        return Ok(());
    }
    let mut groups: BTreeMap<(String, String, u8), Vec<i64>> = BTreeMap::new();
    for (path_id, host, delta, prev) in uses {
        let offset = u8::try_from(delta.clamp(1, 255)).unwrap_or(1);
        groups
            .entry((host, prev, offset))
            .or_default()
            .push(path_id);
    }
    let mut first = true;
    for ((host, prev, offset), path_ids) in groups {
        let key = format!("ph|{host}|{prev}|{offset}");
        let dest = if first {
            first = false;
            assign_placeholder_key(tx, node_id, &key)?
        } else {
            placeholder_with_key(tx, node_id, &key)?
        };
        for path_id in path_ids {
            if dest != node_id {
                tx.execute(
                    "UPDATE path_hops SET node_id = ?1 WHERE path_id = ?2 AND node_id = ?3",
                    params![dest, path_id, node_id],
                )?;
                tx.execute(
                    "UPDATE observations SET node_id = ?1 WHERE path_id = ?2 AND node_id = ?3",
                    params![dest, path_id, node_id],
                )?;
            }
            recompute_fingerprint(tx, path_id)?;
        }
    }
    let left: i64 = tx.query_row(
        "SELECT COUNT(*) FROM path_hops WHERE node_id = ?1",
        [node_id],
        |r| r.get(0),
    )?;
    if left == 0 {
        tx.execute(
            "DELETE FROM edges WHERE src_id = ?1 OR dst_id = ?1",
            [node_id],
        )?;
        tx.execute(
            "UPDATE observations SET node_id = NULL, edge_id = NULL WHERE node_id = ?1",
            [node_id],
        )?;
        tx.execute(
            "UPDATE nodes SET merged_into = NULL WHERE merged_into = ?1",
            [node_id],
        )?;
        tx.execute("DELETE FROM nodes WHERE id = ?1", [node_id])?;
    }
    Ok(())
}

fn assign_placeholder_key(tx: &Transaction<'_>, node_id: i64, key: &str) -> Result<i64> {
    let occupant: Option<i64> = tx
        .query_row(
            "SELECT id FROM nodes WHERE placeholder_key = ?1 AND id != ?2",
            params![key, node_id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(other) = occupant {
        return Ok(other);
    }
    tx.execute(
        "UPDATE nodes SET placeholder_key = ?1 WHERE id = ?2",
        params![key, node_id],
    )?;
    Ok(node_id)
}

fn placeholder_with_key(tx: &Transaction<'_>, template: i64, key: &str) -> Result<i64> {
    if let Some(id) = tx
        .query_row(
            "SELECT id FROM nodes WHERE placeholder_key = ?1",
            [key],
            |r| r.get(0),
        )
        .optional()?
    {
        return Ok(id);
    }
    tx.execute(
        "INSERT INTO nodes (kind, placeholder_key, label, first_seen, last_seen)
         SELECT 'placeholder', ?1, label, first_seen, last_seen FROM nodes WHERE id = ?2",
        params![key, template],
    )?;
    Ok(tx.last_insert_rowid())
}

fn ensure_path_edges(tx: &Transaction<'_>) -> Result<()> {
    let pairs: Vec<(i64, i64, i64, i64)> = {
        let mut stmt = tx.prepare(
            "SELECT h1.node_id, h2.node_id, MIN(p.first_seen), MAX(p.last_seen)
             FROM path_hops h1
             JOIN path_hops h2 ON h2.path_id = h1.path_id AND h2.pos = h1.pos + 1
             JOIN paths p ON p.id = h1.path_id
             WHERE h1.node_id != h2.node_id
             GROUP BY h1.node_id, h2.node_id",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (src, dst, first, last) in pairs {
        let exists: Option<i64> = tx
            .query_row(
                "SELECT id FROM edges WHERE src_id = ?1 AND dst_id = ?2",
                params![src, dst],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            tx.execute(
                "INSERT INTO edges (src_id, dst_id, first_seen, last_seen, seen_count)
                 VALUES (?1, ?2, ?3, ?4, 1)",
                params![src, dst, first, last],
            )?;
        }
    }
    Ok(())
}

fn note_slot_answered(tx: &Transaction<'_>, key: &str, ip: IpAddr, ts: i64) -> Result<bool> {
    let row: Option<(i64, Option<String>)> = tx
        .query_row(
            "SELECT id, answered_as FROM nodes
             WHERE placeholder_key = ?1 AND kind = 'placeholder' AND merged_into IS NULL",
            [key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((id, answered)) = row else {
        return Ok(false);
    };
    if answered.is_some() {
        return Ok(false);
    }
    tx.execute(
        "UPDATE nodes SET answered_as = ?1, last_seen = MAX(last_seen, ?2) WHERE id = ?3",
        params![ip.to_string(), ts, id],
    )?;
    Ok(true)
}

fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: gethostname writes a NUL-terminated name into `buf` and does not
    // retain the pointer. A failure leaves the buffer untouched and we fall
    // back to a static label.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if rc == 0 {
        let len = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        let name = String::from_utf8_lossy(&buf[..len]).trim().to_string();
        if !name.is_empty() {
            return name;
        }
    }
    "this-host".to_string()
}

fn row_target(r: &rusqlite::Row<'_>) -> rusqlite::Result<Target> {
    let enabled: i64 = r.get(3)?;
    let paused: i64 = r.get(8)?;
    let requested: i64 = r.get(9)?;
    let archived: i64 = r.get(10)?;
    Ok(Target {
        id: r.get(0)?,
        host: r.get(1)?,
        interval_secs: r.get(2)?,
        enabled: enabled != 0,
        last_probe_at_ms: r.get(4)?,
        created_at_ms: r.get(5)?,
        status: r.get(6)?,
        last_error: r.get(7)?,
        paused: paused != 0,
        probe_requested: requested != 0,
        archived: archived != 0,
        protocols: r.get(11)?,
        ip_versions: r.get(12)?,
        flows: r.get(13)?,
        max_ttl: r.get(14)?,
        timeout_ms: r.get(15)?,
        path_count: r.get(16)?,
    })
}

fn load_target_by_host(conn: &Connection, host: &str) -> Result<Option<Target>> {
    let sql = format!("{TARGET_SELECT} WHERE t.host = ?1");
    let row = conn.query_row(&sql, [host], row_target).optional()?;
    Ok(row)
}

fn insert_event(conn: &Connection, event: &PathEvent) -> Result<()> {
    let payload = serde_json::to_string(event).unwrap_or_else(|_| "{}".to_string());
    conn.execute(
        "INSERT INTO events (ts, kind, payload) VALUES (?1, ?2, ?3)",
        params![event.ts_ms(), event.kind(), payload],
    )?;
    Ok(())
}

fn ingest_tx(
    tx: &Transaction<'_>,
    trace: &RawTrace,
    opts: &IngestOpts,
    local_label: &str,
) -> Result<IngestOutcome> {
    let ts = trace.probed_at_ms;
    let dst = canon(trace.dst);
    let origin_key = if opts.origin_key.is_empty() {
        "local"
    } else {
        opts.origin_key.as_str()
    };
    let planned = if opts.phase == IngestPhase::Growing {
        graph::plan_trace_partial_from(&trace.target_host, origin_key, &trace.hops, dst)
    } else {
        graph::plan_trace_from(&trace.target_host, origin_key, &trace.hops, dst, true)
    };
    let fp = graph::fingerprint(&planned);
    let local_id = if let Some(id) = opts.origin_node_id {
        id
    } else {
        ensure_local(tx, local_label, ts)?
    };

    let mut resolved: Vec<(String, IpAddr)> = Vec::new();
    let mut hop_nodes: Vec<(i64, PlannedHop, bool)> = Vec::with_capacity(planned.hops.len());

    for hop in &planned.hops {
        match &hop.id {
            HopId::Ip(ip) => {
                // The address keeps its own name. The domain it terminates is
                // a separate node, so twelve answers for one name are twelve
                // leaves under one label instead of twelve copies of the name.
                let label = ip.to_string();
                let (id, is_new) = upsert_ip(tx, *ip, &label, ts)?;
                if *ip == dst {
                    let (domain_id, _) = ensure_domain(tx, &trace.target_host, ts)?;
                    link_domain(tx, domain_id, id)?;
                    tx.execute(
                        "UPDATE nodes SET label = ip WHERE id = ?1 AND label = ?2",
                        params![id, trace.target_host],
                    )?;
                }
                if let Some(key) = &hop.resolves {
                    // Remember that this offset has answered, but do not move
                    // other traces off the diamond. They may still be timing out.
                    if note_slot_answered(tx, &key.encode(), *ip, ts)? {
                        resolved.push((key.encode(), *ip));
                    }
                }
                hop_nodes.push((id, hop.clone(), is_new));
            }
            HopId::Placeholder(key) => {
                let (id, is_new) = upsert_placeholder(tx, &key.encode(), hop.ttl, ts)?;
                hop_nodes.push((id, hop.clone(), is_new));
            }
        }
    }

    let mut chain = Vec::with_capacity(hop_nodes.len() + 1);
    chain.push(local_id);
    chain.extend(hop_nodes.iter().map(|(id, _, _)| *id));

    let mut edge_into: Vec<Option<i64>> = Vec::with_capacity(hop_nodes.len());
    let mut new_edges: Vec<(i64, i64, i64)> = Vec::new();
    // A growing round is called once per new hop. Only the newest edge is
    // counted, or seen_count would climb with every TTL. Finalize already
    // counted those edges while the round was open.
    let bump_from = match opts.phase {
        IngestPhase::Finalize => usize::MAX,
        IngestPhase::Growing => chain.len().saturating_sub(2),
        IngestPhase::Complete => 0,
    };
    for (i, pair) in chain.windows(2).enumerate() {
        if i < bump_from {
            edge_into.push(None);
            continue;
        }
        if let Some((eid, is_new)) = upsert_edge(tx, pair[0], pair[1], ts)? {
            if is_new {
                new_edges.push((eid, pair[0], pair[1]));
            }
            edge_into.push(Some(eid));
        } else {
            edge_into.push(None);
        }
    }

    // A reply at a previously silent offset is a different hop list from the
    // traces that still time out there. The diamond stays; this flow gets a
    // path that names the address.
    let fkey = flow_key(trace.proto, trace.flow_src_port, trace.flow_dst_port);
    let (path_id, new_path, path_changed) = bind_path(
        tx,
        trace,
        &dst,
        &fkey,
        &fp,
        ts,
        local_id,
        &hop_nodes,
        opts.phase,
        opts.origin_id,
    )?;

    let record_from = match opts.phase {
        IngestPhase::Finalize => usize::MAX,
        IngestPhase::Growing => hop_nodes.len().saturating_sub(1),
        IngestPhase::Complete => 0,
    };
    let mut spikes: Vec<PathEvent> = Vec::new();
    for (idx, (node_id, hop, _)) in hop_nodes.iter().enumerate() {
        if idx < record_from {
            continue;
        }
        if opts.detect_spikes {
            if let Some(rtt) = hop.rtt_us {
                if let Some(avg) = baseline_avg(tx, *node_id, ts)? {
                    if stats::is_latency_spike(
                        rtt,
                        Some(avg),
                        opts.spike_floor_us,
                        opts.spike_factor,
                    ) {
                        let ip = match &hop.id {
                            HopId::Ip(ip) => Some(ip.to_string()),
                            HopId::Placeholder(_) => None,
                        };
                        let label = node_label(tx, *node_id)?;
                        spikes.push(PathEvent::LatencySpike {
                            ts_ms: ts,
                            node_id: *node_id,
                            ip,
                            rtt_us: rtt,
                            baseline_us: avg as u64,
                            summary: format!(
                                "latency spike at {label}: {:.1} ms (baseline {:.1} ms)",
                                rtt as f64 / 1000.0,
                                avg / 1000.0
                            ),
                        });
                    }
                }
            }
        }
        let edge_id = edge_into.get(idx).copied().flatten();
        tx.execute(
            "INSERT INTO observations
                (ts, target_id, path_id, node_id, edge_id, ttl, rtt_us, responded, protocol, ip_version, origin_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                ts,
                trace.target_id,
                path_id,
                node_id,
                edge_id,
                hop.ttl as i64,
                hop.rtt_us.map(|v| v as i64),
                hop.responded as i64,
                trace.proto.as_str(),
                ip_version(dst) as i64,
                opts.origin_id,
            ],
        )?;
    }

    let focus = hop_nodes.last().map(|(id, _, is_new)| {
        let edge = edge_into.last().copied().flatten();
        (*id, edge, *is_new)
    });

    let mut events = Vec::new();
    if opts.record_events && opts.phase != IngestPhase::Growing {
        if new_path && path_changed {
            events.push(PathEvent::PathChanged {
                ts_ms: ts,
                target: trace.target_host.clone(),
                dst: dst.to_string(),
                protocol: trace.proto.as_str().to_string(),
                flow: fkey.clone(),
                summary: format!(
                    "{} route changed toward {} ({})",
                    trace.target_host, dst, trace.proto
                ),
            });
        } else if new_path {
            events.push(PathEvent::PathDiscovered {
                ts_ms: ts,
                target: trace.target_host.clone(),
                dst: dst.to_string(),
                protocol: trace.proto.as_str().to_string(),
                flow: fkey,
                hops: planned.hops.len(),
                summary: format!(
                    "new path to {} ({}, {} hops)",
                    trace.target_host,
                    trace.proto,
                    planned.hops.len()
                ),
            });
        }
        for (key, ip) in &resolved {
            events.push(PathEvent::PlaceholderResolved {
                ts_ms: ts,
                placeholder: key.clone(),
                ip: ip.to_string(),
                summary: format!(
                "unknown hop {key} answered as {ip}; traces that still time out keep the diamond"
            ),
            });
        }
        for (_eid, src, dst_id) in &new_edges {
            let from = node_label(tx, *src)?;
            let to = node_label(tx, *dst_id)?;
            events.push(PathEvent::NewEdge {
                ts_ms: ts,
                from: from.clone(),
                to: to.clone(),
                summary: format!("new edge {from} → {to}"),
            });
        }
        events.extend(spikes);
        for event in &events {
            insert_event(tx, event)?;
        }
    } else if opts.record_events {
        for (key, ip) in &resolved {
            events.push(PathEvent::PlaceholderResolved {
                ts_ms: ts,
                placeholder: key.clone(),
                ip: ip.to_string(),
                summary: format!(
                "unknown hop {key} answered as {ip}; traces that still time out keep the diamond"
            ),
            });
        }
        for (_eid, src, dst_id) in &new_edges {
            let from = node_label(tx, *src)?;
            let to = node_label(tx, *dst_id)?;
            events.push(PathEvent::NewEdge {
                ts_ms: ts,
                from: from.clone(),
                to: to.clone(),
                summary: format!("new edge {from} → {to}"),
            });
        }
        events.extend(spikes);
        for event in &events {
            insert_event(tx, event)?;
        }
    }

    Ok(IngestOutcome {
        path_id,
        fingerprint: fp,
        new_path,
        path_changed,
        resolved_placeholders: resolved,
        events,
        focus_node_id: focus.map(|(id, _, _)| id),
        focus_edge_id: focus.and_then(|(_, edge, _)| edge),
        focus_node_is_new: focus.map(|(_, _, is_new)| is_new).unwrap_or(false),
    })
}

#[allow(clippy::too_many_arguments)]
fn bind_path(
    tx: &Transaction<'_>,
    trace: &RawTrace,
    dst: &IpAddr,
    fkey: &str,
    fp: &str,
    ts: i64,
    local_id: i64,
    hop_nodes: &[(i64, PlannedHop, bool)],
    phase: IngestPhase,
    origin_id: Option<i64>,
) -> Result<(i64, bool, bool)> {
    let origin_match = origin_id.unwrap_or(0);
    let hops: Vec<(i64, PlannedHop)> = hop_nodes
        .iter()
        .map(|(id, hop, _)| (*id, hop.clone()))
        .collect();
    if phase == IngestPhase::Growing {
        let existing: Option<i64> = tx
            .query_row(
                "SELECT id FROM paths
                 WHERE target_id = ?1 AND dst_addr = ?2 AND protocol = ?3 AND flow_key = ?4
                   AND in_progress = 1 AND COALESCE(origin_id, 0) = ?5
                 ORDER BY id DESC LIMIT 1",
                params![
                    trace.target_id,
                    dst.to_string(),
                    trace.proto.as_str(),
                    fkey,
                    origin_match
                ],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = existing {
            tx.execute(
                "UPDATE paths SET fingerprint = ?1, last_seen = ?2, reached = ?3 WHERE id = ?4",
                params![fp, ts, trace.reached as i64, id],
            )?;
            tx.execute("DELETE FROM path_hops WHERE path_id = ?1", [id])?;
            insert_hops(tx, id, local_id, &hops)?;
            return Ok((id, false, false));
        }
        let id = insert_path(tx, trace, dst, fkey, fp, ts, origin_id)?;
        tx.execute("UPDATE paths SET in_progress = 1 WHERE id = ?1", [id])?;
        insert_hops(tx, id, local_id, &hops)?;
        return Ok((id, true, false));
    }

    let inflight: Option<i64> = if phase == IngestPhase::Finalize {
        tx.query_row(
            "SELECT id FROM paths
             WHERE target_id = ?1 AND dst_addr = ?2 AND protocol = ?3 AND flow_key = ?4
               AND in_progress = 1 AND COALESCE(origin_id, 0) = ?5
             ORDER BY id DESC LIMIT 1",
            params![
                trace.target_id,
                dst.to_string(),
                trace.proto.as_str(),
                fkey,
                origin_match
            ],
            |r| r.get(0),
        )
        .optional()?
    } else {
        None
    };

    let previous: Option<(i64, String)> = tx
        .query_row(
            "SELECT id, fingerprint FROM paths
             WHERE target_id = ?1 AND dst_addr = ?2 AND protocol = ?3 AND flow_key = ?4
               AND in_progress = 0 AND COALESCE(origin_id, 0) = ?5
             ORDER BY last_seen DESC, id DESC LIMIT 1",
            params![
                trace.target_id,
                dst.to_string(),
                trace.proto.as_str(),
                fkey,
                origin_match
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;

    if let Some(id) = inflight {
        if let Some((old, old_fp)) = previous.clone() {
            if old_fp == fp {
                tx.execute(
                    "UPDATE observations SET path_id = ?1 WHERE path_id = ?2",
                    params![old, id],
                )?;
                tx.execute("DELETE FROM path_hops WHERE path_id = ?1", [id])?;
                tx.execute("DELETE FROM paths WHERE id = ?1", [id])?;
                tx.execute(
                    "UPDATE paths SET last_seen = MAX(last_seen, ?2), reached = ?3 WHERE id = ?1",
                    params![old, ts, trace.reached as i64],
                )?;
                return Ok((old, false, false));
            }
        }
        tx.execute(
            "UPDATE paths SET fingerprint = ?1, last_seen = ?2, reached = ?3, in_progress = 0 WHERE id = ?4",
            params![fp, ts, trace.reached as i64, id],
        )?;
        tx.execute("DELETE FROM path_hops WHERE path_id = ?1", [id])?;
        insert_hops(tx, id, local_id, &hops)?;
        let changed = previous.is_some();
        return Ok((id, true, changed));
    }

    let (path_id, new_path, path_changed) = match previous {
        Some((pid, old_fp)) if old_fp == fp => {
            tx.execute(
                "UPDATE paths SET last_seen = MAX(last_seen, ?2), first_seen = MIN(first_seen, ?2)
                 WHERE id = ?1",
                params![pid, ts],
            )?;
            (pid, false, false)
        }
        Some(_) => {
            let id = insert_path(tx, trace, dst, fkey, fp, ts, origin_id)?;
            insert_hops(tx, id, local_id, &hops)?;
            (id, true, true)
        }
        None => {
            let id = insert_path(tx, trace, dst, fkey, fp, ts, origin_id)?;
            insert_hops(tx, id, local_id, &hops)?;
            (id, true, false)
        }
    };
    Ok((path_id, new_path, path_changed))
}

fn ensure_local(tx: &Transaction<'_>, label: &str, ts: i64) -> Result<i64> {
    let existing: Option<i64> = tx
        .query_row(
            "SELECT id FROM nodes WHERE kind = 'local' LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(id) = existing {
        tx.execute(
            "UPDATE nodes SET label = ?1, last_seen = MAX(last_seen, ?2) WHERE id = ?3",
            params![label, ts, id],
        )?;
        Ok(id)
    } else {
        tx.execute(
            "INSERT INTO nodes (kind, placeholder_key, label, first_seen, last_seen)
             VALUES ('local', 'local', ?1, ?2, ?2)",
            params![label, ts],
        )?;
        Ok(tx.last_insert_rowid())
    }
}

fn upsert_ip(tx: &Transaction<'_>, ip: IpAddr, label: &str, ts: i64) -> Result<(i64, bool)> {
    let ip_s = ip.to_string();
    let existing: Option<i64> = tx
        .query_row("SELECT id FROM nodes WHERE ip = ?1", [&ip_s], |r| r.get(0))
        .optional()?;
    if let Some(id) = existing {
        tx.execute(
            "UPDATE nodes SET
                last_seen = MAX(last_seen, ?2),
                first_seen = MIN(first_seen, ?2),
                label = CASE WHEN label IS NULL OR label = ip THEN ?3 ELSE label END
             WHERE id = ?1",
            params![id, ts, label],
        )?;
        Ok((id, false))
    } else {
        tx.execute(
            "INSERT INTO nodes (kind, ip, ip_version, label, first_seen, last_seen)
             VALUES ('ip', ?1, ?2, ?3, ?4, ?4)",
            params![ip_s, ip_version(ip) as i64, label, ts],
        )?;
        Ok((tx.last_insert_rowid(), true))
    }
}

fn upsert_placeholder(tx: &Transaction<'_>, key: &str, ttl: u8, ts: i64) -> Result<(i64, bool)> {
    let existing: Option<(i64, Option<i64>)> = tx
        .query_row(
            "SELECT id, merged_into FROM nodes WHERE placeholder_key = ?1",
            [key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((id, merged)) = existing {
        if let Some(into_id) = merged {
            return Ok((into_id, false));
        }
        tx.execute(
            "UPDATE nodes SET last_seen = MAX(last_seen, ?2), first_seen = MIN(first_seen, ?2)
             WHERE id = ?1",
            params![id, ts],
        )?;
        return Ok((id, false));
    }
    let label = format!("* @ ttl {ttl}");
    tx.execute(
        "INSERT INTO nodes (kind, placeholder_key, label, first_seen, last_seen)
         VALUES ('placeholder', ?1, ?2, ?3, ?3)",
        params![key, label, ts],
    )?;
    Ok((tx.last_insert_rowid(), true))
}

fn upsert_edge(tx: &Transaction<'_>, src: i64, dst: i64, ts: i64) -> Result<Option<(i64, bool)>> {
    if src == dst {
        return Ok(None);
    }
    let existing: Option<i64> = tx
        .query_row(
            "SELECT id FROM edges WHERE src_id = ?1 AND dst_id = ?2",
            params![src, dst],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(id) = existing {
        tx.execute(
            "UPDATE edges SET
                last_seen = MAX(last_seen, ?2),
                first_seen = MIN(first_seen, ?2),
                seen_count = seen_count + 1
             WHERE id = ?1",
            params![id, ts],
        )?;
        Ok(Some((id, false)))
    } else {
        tx.execute(
            "INSERT INTO edges (src_id, dst_id, first_seen, last_seen, seen_count)
             VALUES (?1, ?2, ?3, ?3, 1)",
            params![src, dst, ts],
        )?;
        Ok(Some((tx.last_insert_rowid(), true)))
    }
}

fn recompute_fingerprint(tx: &Transaction<'_>, path_id: i64) -> Result<()> {
    let parts: Vec<String> = {
        let mut stmt = tx.prepare(
            "SELECT n.kind, n.ip, n.placeholder_key
             FROM path_hops h JOIN nodes n ON n.id = h.node_id
             WHERE h.path_id = ?1 ORDER BY h.pos",
        )?;
        let rows = stmt.query_map([path_id], |r| {
            let kind: String = r.get(0)?;
            let ip: Option<String> = r.get(1)?;
            let ph: Option<String> = r.get(2)?;
            Ok(match kind.as_str() {
                "local" => "local".to_string(),
                "origin" => format!("origin|{}", ph.unwrap_or_default()),
                "ip" => format!("ip|{}", ip.unwrap_or_default()),
                _ => ph.unwrap_or_default(),
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    let fp = parts.join(">");
    tx.execute(
        "UPDATE paths SET fingerprint = ?1 WHERE id = ?2",
        params![fp, path_id],
    )?;
    Ok(())
}

fn insert_path(
    tx: &Transaction<'_>,
    trace: &RawTrace,
    dst: &IpAddr,
    fkey: &str,
    fp: &str,
    ts: i64,
    origin_id: Option<i64>,
) -> Result<i64> {
    tx.execute(
        "INSERT INTO paths
            (target_id, dst_addr, ip_version, protocol, flow_key, fingerprint, reached, first_seen, last_seen, origin_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8, ?9)",
        params![
            trace.target_id,
            dst.to_string(),
            ip_version(*dst) as i64,
            trace.proto.as_str(),
            fkey,
            fp,
            trace.reached as i64,
            ts,
            origin_id,
        ],
    )?;
    Ok(tx.last_insert_rowid())
}

fn insert_hops(
    tx: &Transaction<'_>,
    path_id: i64,
    local_id: i64,
    hops: &[(i64, PlannedHop)],
) -> Result<()> {
    tx.execute(
        "INSERT INTO path_hops (path_id, pos, ttl, node_id) VALUES (?1, 0, 0, ?2)",
        params![path_id, local_id],
    )?;
    for (i, (node_id, hop)) in hops.iter().enumerate() {
        tx.execute(
            "INSERT INTO path_hops (path_id, pos, ttl, node_id) VALUES (?1, ?2, ?3, ?4)",
            params![path_id, (i + 1) as i64, hop.ttl as i64, node_id],
        )?;
    }
    Ok(())
}

fn baseline_avg(tx: &Transaction<'_>, node_id: i64, before_ts: i64) -> Result<Option<f64>> {
    let avg: Option<f64> = tx.query_row(
        "SELECT AVG(rtt_us) FROM (
            SELECT rtt_us FROM observations
            WHERE node_id = ?1 AND responded = 1 AND rtt_us IS NOT NULL AND ts < ?2
            ORDER BY ts DESC LIMIT 30
         )",
        params![node_id, before_ts],
        |r| r.get(0),
    )?;
    Ok(avg)
}

fn node_label(tx: &Transaction<'_>, id: i64) -> Result<String> {
    let label: String = tx.query_row(
        "SELECT COALESCE(label, '?') FROM nodes WHERE id = ?1",
        [id],
        |r| r.get(0),
    )?;
    Ok(label)
}

struct HopRef {
    path_id: i64,
    pos: i64,
    ttl: i64,
    node_id: i64,
    host: String,
    ip_version: u8,
    dst: String,
}

struct NodeAcc {
    min_ttl: u8,
    targets: BTreeSet<String>,
}

struct EdgeAcc {
    targets: BTreeSet<String>,
    versions: BTreeSet<u8>,
    seen: i64,
}

struct RttAcc {
    sum: f64,
    n: u64,
    loss: u64,
}

impl RttAcc {
    fn avg(&self) -> Option<f64> {
        if self.n == 0 {
            None
        } else {
            Some(self.sum / self.n as f64)
        }
    }

    fn loss_pct(&self) -> Option<f64> {
        let total = self.n + self.loss;
        if total == 0 {
            None
        } else {
            Some(self.loss as f64 * 100.0 / total as f64)
        }
    }
}

fn graph_query(conn: &Connection, q: &GraphQuery) -> Result<GraphDto> {
    let host = q.target_host.clone();
    let ver = q.ip_version.map(i64::from);
    let proto = q.protocol.map(|p| p.as_str().to_string());
    let hops: Vec<HopRef> = {
        let mut stmt = conn.prepare(
            "SELECT h.path_id, h.pos, h.ttl, h.node_id, t.host, p.ip_version, p.dst_addr
             FROM path_hops h
             JOIN paths p ON p.id = h.path_id
             JOIN targets t ON t.id = p.target_id
             WHERE p.last_seen >= ?1 AND p.first_seen <= ?2
               AND (?3 IS NULL OR t.host = ?3)
               AND (?4 IS NULL OR p.ip_version = ?4)
               AND (?5 IS NULL OR p.protocol = ?5)
               AND (?6 IS NULL OR p.origin_id = ?6)
             ORDER BY h.path_id, h.pos",
        )?;
        let rows = stmt.query_map(
            params![q.since_ms, q.until_ms, host, ver, proto, q.origin_id],
            |r| {
                let ver_i: i64 = r.get(5)?;
                Ok(HopRef {
                    path_id: r.get(0)?,
                    pos: r.get(1)?,
                    ttl: r.get(2)?,
                    node_id: r.get(3)?,
                    host: r.get(4)?,
                    ip_version: ver_i as u8,
                    dst: r.get(6)?,
                })
            },
        )?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };

    let mut grouped: Vec<Vec<HopRef>> = Vec::new();
    for hop in hops {
        if grouped.last().map(|g| g[0].path_id) != Some(hop.path_id) {
            grouped.push(Vec::new());
        }
        grouped.last_mut().expect("just pushed").push(hop);
    }

    let mut nodes: HashMap<i64, NodeAcc> = HashMap::new();
    let mut edges: BTreeMap<(i64, i64), EdgeAcc> = BTreeMap::new();
    for path in &grouped {
        let host = path.first().map(|h| h.host.clone()).unwrap_or_default();
        let ver = path.first().map(|h| h.ip_version).unwrap_or(4);
        for hop in path {
            let acc = nodes.entry(hop.node_id).or_insert(NodeAcc {
                min_ttl: hop.ttl as u8,
                targets: BTreeSet::new(),
            });
            acc.min_ttl = acc.min_ttl.min(hop.ttl as u8);
            if hop.pos != 0 {
                acc.targets.insert(host.clone());
            }
        }
        for pair in path.windows(2) {
            let acc = edges
                .entry((pair[0].node_id, pair[1].node_id))
                .or_insert(EdgeAcc {
                    targets: BTreeSet::new(),
                    versions: BTreeSet::new(),
                    seen: 0,
                });
            acc.targets.insert(host.clone());
            acc.versions.insert(ver);
            acc.seen += 1;
        }
    }

    // Mark destinations by address match against any filtered path.
    let dests: BTreeSet<String> = grouped
        .iter()
        .filter_map(|p| p.first().map(|h| h.dst.clone()))
        .collect();

    if nodes.is_empty() {
        return Ok(GraphDto {
            nodes: Vec::new(),
            edges: Vec::new(),
            possible_same: Vec::new(),
            groups: Vec::new(),
            generated_at_ms: now_ms(),
        });
    }

    let mut node_rows: HashMap<i64, NodeRow> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT id, kind, ip, ip_version, label, ptr, asn, as_name, country, city, lat, lon,
                    first_seen, last_seen, merged_into
             FROM nodes WHERE id = ?1",
        )?;
        for id in nodes.keys() {
            if let Some(row) = stmt.query_row([id], read_node_row).optional()? {
                if row.merged_into.is_none() {
                    node_rows.insert(*id, row);
                }
            }
        }
    }

    let node_stats = load_rtt_by(conn, "node_id", q.since_ms, q.until_ms)?;
    let edge_stats = load_rtt_by(conn, "edge_id", q.since_ms, q.until_ms)?;

    let rank_nodes: Vec<crate::layout::RankNode> = nodes
        .keys()
        .filter_map(|id| node_rows.get(id).map(|row| (id, row)))
        .map(|(id, row)| {
            let is_target = row
                .ip
                .as_ref()
                .map(|ip| dests.contains(ip))
                .unwrap_or(false);
            crate::layout::RankNode {
                id: *id,
                is_root: row.kind == "local" || row.kind == "origin",
                is_target,
            }
        })
        .collect();
    let rank_edges: Vec<crate::layout::RankEdge> = edges
        .iter()
        .filter(|((src, dst), _)| node_rows.contains_key(src) && node_rows.contains_key(dst))
        .map(|((src, dst), acc)| crate::layout::RankEdge {
            source: *src,
            target: *dst,
            weight: acc.seen.max(1),
        })
        .collect();
    let ranking = crate::layout::assign_ranks(&rank_nodes, &rank_edges);

    let mut out_nodes = Vec::new();
    for (id, acc) in &nodes {
        let Some(row) = node_rows.get(id) else {
            continue;
        };
        let stats = node_stats.get(id);
        let is_target = row
            .ip
            .as_ref()
            .map(|ip| dests.contains(ip))
            .unwrap_or(false);
        let mut targets: Vec<String> = acc.targets.iter().cloned().collect();
        targets.sort();
        out_nodes.push(GraphNode {
            id: *id,
            kind: row.kind.clone(),
            ip: row.ip.clone(),
            ip_version: row.ip_version,
            label: row.label.clone(),
            ptr: row.ptr.clone(),
            asn: row.asn,
            as_name: row.as_name.clone(),
            country: row.country.clone(),
            city: row.city.clone(),
            lat: row.lat,
            lon: row.lon,
            min_ttl: acc.min_ttl,
            rank: ranking.rank.get(id).copied().unwrap_or(0),
            targets,
            avg_rtt_us: stats.and_then(|s| s.avg()),
            loss_pct: stats.and_then(|s| s.loss_pct()),
            first_seen: row.first_seen,
            last_seen: row.last_seen,
            stale: is_stale(row.last_seen, q.until_ms, q.stale_after_ms),
            is_target,
            domain_key: None,
            domains: Vec::new(),
        });
    }
    out_nodes.sort_by(|a, b| a.min_ttl.cmp(&b.min_ttl).then(a.id.cmp(&b.id)));

    let mut out_edges = Vec::new();
    for ((src, dst), acc) in &edges {
        if !node_rows.contains_key(src) || !node_rows.contains_key(dst) {
            continue;
        }
        let row: Option<(i64, i64, i64, i64)> = conn
            .query_row(
                "SELECT id, first_seen, last_seen, seen_count FROM edges
                 WHERE src_id = ?1 AND dst_id = ?2",
                params![src, dst],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((id, first_seen, last_seen, seen_count)) = row else {
            continue;
        };
        let stats = edge_stats.get(&id);
        let mut targets: Vec<String> = acc.targets.iter().cloned().collect();
        targets.sort();
        let mut versions: Vec<u8> = acc.versions.iter().copied().collect();
        versions.sort_unstable();
        out_edges.push(GraphEdge {
            id,
            source: *src,
            target: *dst,
            first_seen,
            last_seen,
            seen_count,
            avg_rtt_us: stats.and_then(|s| s.avg()),
            stale: is_stale(last_seen, q.until_ms, q.stale_after_ms),
            targets,
            ip_versions: versions,
            feedback: ranking.feedback.contains(&(*src, *dst)),
        });
    }
    out_edges.sort_by_key(|e| e.id);

    let possible_same = possible_links(conn, &node_rows)?;
    let groups = attach_domains(conn, &mut out_nodes)?;

    Ok(GraphDto {
        nodes: out_nodes,
        edges: out_edges,
        possible_same,
        groups,
        generated_at_ms: now_ms(),
    })
}

fn attach_domains(
    conn: &Connection,
    nodes: &mut Vec<GraphNode>,
) -> Result<Vec<crate::model::DomainGroup>> {
    use crate::model::DomainGroup;
    if nodes.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<i64> = nodes.iter().map(|n| n.id).collect();
    let mut stmt = conn.prepare(
        "SELECT m.leaf_id, d.id, d.label, d.domain_key, d.first_seen, d.last_seen
         FROM domain_members m
         JOIN nodes d ON d.id = m.domain_id
         WHERE m.leaf_id = ?1",
    )?;
    let mut groups: BTreeMap<i64, DomainGroup> = BTreeMap::new();
    let mut domain_seen: BTreeMap<i64, (i64, i64, u32)> = BTreeMap::new();
    for id in ids {
        let rows = stmt.query_map([id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })?;
        for row in rows {
            let (leaf_id, domain_id, label, key, first, last) = row?;
            if let Some(node) = nodes.iter_mut().find(|n| n.id == leaf_id) {
                node.domains.push(label.clone());
                domain_seen
                    .entry(domain_id)
                    .and_modify(|(_, _, rank)| *rank = (*rank).max(node.rank))
                    .or_insert((first, last, node.rank));
            }
            let group = groups.entry(domain_id).or_insert(DomainGroup {
                id: domain_id,
                domain: label,
                key,
                members: Vec::new(),
            });
            group.members.push(leaf_id);
        }
    }
    for group in groups.values_mut() {
        group.members.sort_unstable();
        group.members.dedup();
    }
    for (domain_id, (first, last, rank)) in domain_seen {
        let Some(group) = groups.get(&domain_id) else {
            continue;
        };
        nodes.push(GraphNode {
            id: domain_id,
            kind: "domain".into(),
            ip: None,
            ip_version: None,
            label: group.domain.clone(),
            ptr: None,
            asn: None,
            as_name: None,
            country: None,
            city: None,
            lat: None,
            lon: None,
            min_ttl: 0,
            rank,
            targets: vec![group.domain.clone()],
            avg_rtt_us: None,
            loss_pct: None,
            first_seen: first,
            last_seen: last,
            stale: false,
            is_target: false,
            domain_key: Some(group.key.clone()),
            domains: Vec::new(),
        });
    }
    let mut out: Vec<DomainGroup> = groups.into_values().collect();
    out.sort_by(|a, b| a.domain.cmp(&b.domain));
    Ok(out)
}

/// Diamonds whose keys share an anchor and offset, on different target hosts.
/// Pairs are undirected and ordered by node id. Known hops are not included:
/// an address is already one node across every target.
fn possible_links(
    conn: &Connection,
    node_rows: &HashMap<i64, NodeRow>,
) -> Result<Vec<crate::model::PossibleSame>> {
    use crate::graph::parse_placeholder_key;
    use crate::model::PossibleSame;

    let ids: Vec<i64> = node_rows.keys().copied().collect();
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut slots: BTreeMap<(String, u8), Vec<(i64, String)>> = BTreeMap::new();
    for id in ids {
        let key: Option<String> = conn
            .query_row(
                "SELECT placeholder_key FROM nodes WHERE id = ?1 AND kind = 'placeholder'",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(key) = key else {
            continue;
        };
        let Some((target, anchor, offset)) = parse_placeholder_key(&key) else {
            continue;
        };
        slots
            .entry((anchor, offset))
            .or_default()
            .push((id, target));
    }
    let mut out = Vec::new();
    for ((anchor, offset), mut group) in slots {
        group.sort_by_key(|(id, _)| *id);
        group.dedup_by_key(|(id, _)| *id);
        if group.len() < 2 {
            continue;
        }
        for i in 0..group.len() {
            for j in (i + 1)..group.len() {
                if group[i].1 == group[j].1 {
                    continue;
                }
                let (source, source_host) = group[i].clone();
                let (target, other_host) = group[j].clone();
                out.push(PossibleSame {
                    id: format!("ps|{anchor}|{offset}|{source}|{target}"),
                    source,
                    target,
                    anchor: anchor.clone(),
                    offset,
                    source_host,
                    other_host,
                });
            }
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

fn is_stale(last_seen: i64, until_ms: i64, stale_after_ms: i64) -> bool {
    until_ms.saturating_sub(last_seen) > stale_after_ms
}

struct NodeRow {
    kind: String,
    ip: Option<String>,
    ip_version: Option<u8>,
    label: String,
    ptr: Option<String>,
    asn: Option<u32>,
    as_name: Option<String>,
    country: Option<String>,
    city: Option<String>,
    lat: Option<f64>,
    lon: Option<f64>,
    first_seen: i64,
    last_seen: i64,
    merged_into: Option<i64>,
}

fn read_node_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<NodeRow> {
    let ver: Option<i64> = r.get(3)?;
    let asn: Option<i64> = r.get(6)?;
    Ok(NodeRow {
        kind: r.get(1)?,
        ip: r.get(2)?,
        ip_version: ver.map(|v| v as u8),
        label: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
        ptr: r.get(5)?,
        asn: asn.map(|v| v as u32),
        as_name: r.get(7)?,
        country: r.get(8)?,
        city: r.get(9)?,
        lat: r.get(10)?,
        lon: r.get(11)?,
        first_seen: r.get(12)?,
        last_seen: r.get(13)?,
        merged_into: r.get(14)?,
    })
}

fn load_node(conn: &Connection, id: i64) -> Result<Option<NodeRecord>> {
    let row = conn
        .query_row(
            "SELECT id, kind, ip, ip_version, label, ptr, asn, as_name, country, city, lat, lon,
                    first_seen, last_seen, merged_into
             FROM nodes WHERE id = ?1",
            [id],
            |r| {
                let node = read_node_row(r)?;
                let id: i64 = r.get(0)?;
                Ok((id, node))
            },
        )
        .optional()?;
    let Some((id, row)) = row else {
        return Ok(None);
    };
    let mut targets = BTreeSet::new();
    {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT t.host
             FROM path_hops h
             JOIN paths p ON p.id = h.path_id
             JOIN targets t ON t.id = p.target_id
             WHERE h.node_id = ?1 AND h.pos != 0
             ORDER BY t.host",
        )?;
        let rows = stmt.query_map([id], |r| r.get::<_, String>(0))?;
        for host in rows {
            targets.insert(host?);
        }
    }
    Ok(Some(NodeRecord {
        id,
        kind: row.kind,
        ip: row.ip,
        ip_version: row.ip_version,
        label: row.label,
        ptr: row.ptr,
        asn: row.asn,
        as_name: row.as_name,
        country: row.country,
        city: row.city,
        lat: row.lat,
        lon: row.lon,
        first_seen: row.first_seen,
        last_seen: row.last_seen,
        targets: targets.into_iter().collect(),
        merged_into: row.merged_into,
        possible_same: notes_for_placeholder(conn, id)?,
        domains: domains_of(conn, id)?,
        members: members_of(conn, id)?,
    }))
}

fn domains_of(conn: &Connection, id: i64) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT d.label FROM domain_members m
         JOIN nodes d ON d.id = m.domain_id
         WHERE m.leaf_id = ?1 ORDER BY d.label",
    )?;
    let rows = stmt.query_map([id], |r| r.get(0))?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

fn members_of(conn: &Connection, id: i64) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT COALESCE(n.ip, n.label) FROM domain_members m
         JOIN nodes n ON n.id = m.leaf_id
         WHERE m.domain_id = ?1 ORDER BY n.ip",
    )?;
    let rows = stmt.query_map([id], |r| r.get(0))?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

fn notes_for_placeholder(conn: &Connection, id: i64) -> Result<Vec<crate::model::PossibleNote>> {
    use crate::graph::parse_placeholder_key;
    use crate::model::PossibleNote;
    let key: Option<String> = conn
        .query_row(
            "SELECT placeholder_key FROM nodes WHERE id = ?1 AND kind = 'placeholder'",
            [id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(key) = key else {
        return Ok(Vec::new());
    };
    let Some((_, anchor, offset)) = parse_placeholder_key(&key) else {
        return Ok(Vec::new());
    };
    let mut stmt = conn.prepare(
        "SELECT id, placeholder_key FROM nodes
         WHERE kind = 'placeholder' AND merged_into IS NULL AND id != ?1",
    )?;
    let rows = stmt.query_map([id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
    let mut notes = Vec::new();
    for row in rows {
        let (other_id, other_key) = row?;
        let Some((target, other_anchor, other_offset)) = parse_placeholder_key(&other_key) else {
            continue;
        };
        if other_anchor == anchor && other_offset == offset {
            notes.push(PossibleNote {
                node_id: other_id,
                target,
                anchor: anchor.clone(),
                offset,
            });
        }
    }
    notes.sort_by(|a, b| a.target.cmp(&b.target).then(a.node_id.cmp(&b.node_id)));
    Ok(notes)
}

fn load_rtt_by(
    conn: &Connection,
    column: &str,
    since_ms: i64,
    until_ms: i64,
) -> Result<HashMap<i64, RttAcc>> {
    // `column` is one of two fixed identifiers, never user input.
    let sql = format!(
        "SELECT {column},
                SUM(CASE WHEN responded = 1 AND rtt_us IS NOT NULL THEN rtt_us ELSE 0 END),
                SUM(CASE WHEN responded = 1 AND rtt_us IS NOT NULL THEN 1 ELSE 0 END),
                SUM(CASE WHEN responded = 0 OR rtt_us IS NULL THEN 1 ELSE 0 END)
         FROM observations
         WHERE ts >= ?1 AND ts <= ?2 AND {column} IS NOT NULL
         GROUP BY {column}"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![since_ms, until_ms], |r| {
        let id: i64 = r.get(0)?;
        let sum: Option<i64> = r.get(1)?;
        let n: Option<i64> = r.get(2)?;
        let loss: Option<i64> = r.get(3)?;
        Ok((
            id,
            RttAcc {
                sum: sum.unwrap_or(0) as f64,
                n: n.unwrap_or(0) as u64,
                loss: loss.unwrap_or(0) as u64,
            },
        ))
    })?;
    let mut map = HashMap::new();
    for row in rows {
        let (id, acc) = row?;
        map.insert(id, acc);
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Protocol, RawHop};
    use crate::probe::mock::MockProber;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_store() -> (SqliteStore, PathBuf) {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "pathweb-{}-{}.db",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&path);
        let store = SqliteStore::open(&path).unwrap();
        (store, path)
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(PathBuf::from(format!("{}-wal", path.display())));
        let _ = std::fs::remove_file(PathBuf::from(format!("{}-shm", path.display())));
    }

    fn hop(ttl: u8, addr: Option<&str>, rtt_ms: Option<u64>) -> RawHop {
        RawHop {
            ttl,
            addr: addr.map(|s| s.parse().unwrap()),
            rtt_us: rtt_ms.map(|m| m * 1000),
            responded: rtt_ms.is_some(),
        }
    }

    fn trace(id: i64, host: &str, dst: &str, hops: Vec<RawHop>, ts: i64) -> RawTrace {
        RawTrace {
            target_host: host.into(),
            target_id: id,
            dst: dst.parse().unwrap(),
            proto: Protocol::Udp,
            flow_src_port: 50000,
            flow_dst_port: 33434,
            hops,
            reached: true,
            probed_at_ms: ts,
        }
    }

    fn quiet() -> IngestOpts {
        IngestOpts {
            record_events: true,
            detect_spikes: false,
            ..IngestOpts::default()
        }
    }

    fn window() -> GraphQuery {
        GraphQuery {
            target_host: None,
            ip_version: None,
            protocol: None,
            since_ms: 0,
            until_ms: 10_000_000_000,
            stale_after_ms: 10_000_000_000,
            origin_id: None,
        }
    }

    #[test]
    fn shared_hops_are_one_node() {
        let (store, path) = temp_store();
        let g = store.upsert_target("google.com", 60, true).unwrap();
        let y = store.upsert_target("yahoo.com", 60, true).unwrap();
        store
            .ingest(
                &trace(
                    g.id,
                    "google.com",
                    "192.0.2.55",
                    vec![
                        hop(1, Some("192.0.2.1"), Some(1)),
                        hop(2, Some("198.51.100.1"), Some(8)),
                        hop(3, Some("192.0.2.55"), Some(20)),
                    ],
                    1_000,
                ),
                &quiet(),
            )
            .unwrap();
        store
            .ingest(
                &trace(
                    y.id,
                    "yahoo.com",
                    "198.51.100.80",
                    vec![
                        hop(1, Some("192.0.2.1"), Some(1)),
                        hop(2, Some("198.51.100.1"), Some(9)),
                        hop(3, Some("198.51.100.80"), Some(22)),
                    ],
                    1_000,
                ),
                &quiet(),
            )
            .unwrap();
        let graph = store.graph(&window()).unwrap();
        let shared: Vec<_> = graph
            .nodes
            .iter()
            .filter(|n| n.ip.as_deref() == Some("192.0.2.1"))
            .collect();
        assert_eq!(shared.len(), 1);
        assert_eq!(shared[0].targets, vec!["google.com", "yahoo.com"]);
        let edge = graph.edges.iter().find(|e| {
            let src = graph.nodes.iter().find(|n| n.id == e.source).unwrap();
            let dst = graph.nodes.iter().find(|n| n.id == e.target).unwrap();
            src.ip.as_deref() == Some("192.0.2.1") && dst.ip.as_deref() == Some("198.51.100.1")
        });
        assert!(edge.is_some());
        assert_eq!(edge.unwrap().targets.len(), 2);
        cleanup(&path);
    }

    #[test]
    fn placeholder_is_reused_then_merged() {
        let (store, path) = temp_store();
        let g = store.upsert_target("google.com", 60, true).unwrap();
        let y = store.upsert_target("yahoo.com", 60, true).unwrap();
        let silent = |id, host, dst, ts| {
            trace(
                id,
                host,
                dst,
                vec![
                    hop(1, Some("192.0.2.1"), Some(1)),
                    hop(2, None, None),
                    hop(3, Some("198.51.100.1"), Some(8)),
                    hop(4, Some(dst), Some(20)),
                ],
                ts,
            )
        };
        store
            .ingest(&silent(g.id, "google.com", "192.0.2.55", 1_000), &quiet())
            .unwrap();
        store
            .ingest(&silent(y.id, "yahoo.com", "198.51.100.80", 1_500), &quiet())
            .unwrap();
        let mid = store.graph(&window()).unwrap();
        let placeholders: Vec<_> = mid
            .nodes
            .iter()
            .filter(|n| n.kind == "placeholder")
            .collect();
        assert_eq!(
            placeholders.len(),
            2,
            "the same silence on two targets is two diamonds"
        );
        assert!(placeholders.iter().all(|n| n.targets.len() == 1));
        assert_eq!(mid.possible_same.len(), 1);
        let hint = &mid.possible_same[0];
        let hosts = [hint.source_host.as_str(), hint.other_host.as_str()];
        assert!(hosts.contains(&"google.com") && hosts.contains(&"yahoo.com"));

        let resolved = store
            .ingest(
                &trace(
                    g.id,
                    "google.com",
                    "192.0.2.55",
                    vec![
                        hop(1, Some("192.0.2.1"), Some(1)),
                        hop(2, Some("203.0.113.9"), Some(4)),
                        hop(3, Some("198.51.100.1"), Some(8)),
                        hop(4, Some("192.0.2.55"), Some(20)),
                    ],
                    2_000,
                ),
                &quiet(),
            )
            .unwrap();
        assert_eq!(resolved.resolved_placeholders.len(), 1);
        assert_eq!(
            resolved.resolved_placeholders[0].1,
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
        let after = store.graph(&window()).unwrap();
        assert!(
            after
                .nodes
                .iter()
                .any(|n| n.kind == "placeholder" && n.targets == vec!["yahoo.com".to_string()]),
            "yahoo still times out, so its diamond stays"
        );
        assert!(after
            .nodes
            .iter()
            .any(|n| n.ip.as_deref() == Some("203.0.113.9")));
        let resolved_node = after
            .nodes
            .iter()
            .find(|n| n.ip.as_deref() == Some("203.0.113.9"))
            .unwrap();
        assert_eq!(resolved_node.targets, vec!["google.com".to_string()]);
        assert!(
            !resolved_node.targets.iter().any(|t| t == "yahoo.com"),
            "a reply on one target does not confirm the other target's diamond"
        );
        cleanup(&path);
    }

    #[test]
    fn route_change_keeps_the_old_edge_and_marks_it_stale() {
        let (store, path) = temp_store();
        let g = store.upsert_target("google.com", 60, true).unwrap();
        store
            .ingest(
                &trace(
                    g.id,
                    "google.com",
                    "192.0.2.55",
                    vec![
                        hop(1, Some("192.0.2.1"), Some(1)),
                        hop(2, Some("203.0.113.10"), Some(10)),
                        hop(3, Some("192.0.2.55"), Some(20)),
                    ],
                    1_000,
                ),
                &quiet(),
            )
            .unwrap();
        let second = store
            .ingest(
                &trace(
                    g.id,
                    "google.com",
                    "192.0.2.55",
                    vec![
                        hop(1, Some("192.0.2.1"), Some(1)),
                        hop(2, Some("203.0.113.11"), Some(12)),
                        hop(3, Some("192.0.2.55"), Some(21)),
                    ],
                    5_000,
                ),
                &quiet(),
            )
            .unwrap();
        assert!(second.path_changed);
        let graph = store
            .graph(&GraphQuery {
                target_host: Some("google.com".into()),
                ip_version: None,
                protocol: None,
                since_ms: 0,
                until_ms: 5_000,
                stale_after_ms: 1_000,
                origin_id: None,
            })
            .unwrap();
        assert!(graph
            .nodes
            .iter()
            .any(|n| n.ip.as_deref() == Some("203.0.113.10")));
        assert!(graph
            .nodes
            .iter()
            .any(|n| n.ip.as_deref() == Some("203.0.113.11")));
        let old_edge = graph.edges.iter().find(|e| {
            let dst = graph.nodes.iter().find(|n| n.id == e.target).unwrap();
            dst.ip.as_deref() == Some("203.0.113.10")
        });
        assert!(old_edge.unwrap().stale);
        let new_edge = graph.edges.iter().find(|e| {
            let dst = graph.nodes.iter().find(|n| n.id == e.target).unwrap();
            dst.ip.as_deref() == Some("203.0.113.11")
        });
        assert!(!new_edge.unwrap().stale);
        cleanup(&path);
    }

    #[test]
    fn repeated_trace_is_not_a_new_path() {
        let (store, path) = temp_store();
        let g = store.upsert_target("google.com", 60, true).unwrap();
        let hops = vec![
            hop(1, Some("192.0.2.1"), Some(1)),
            hop(2, Some("192.0.2.55"), Some(5)),
        ];
        let first = store
            .ingest(
                &trace(g.id, "google.com", "192.0.2.55", hops.clone(), 1_000),
                &quiet(),
            )
            .unwrap();
        assert!(first.new_path);
        let second = store
            .ingest(
                &trace(g.id, "google.com", "192.0.2.55", hops, 2_000),
                &quiet(),
            )
            .unwrap();
        assert!(!second.new_path);
        assert!(!second.path_changed);
        assert_eq!(first.fingerprint, second.fingerprint);
        cleanup(&path);
    }

    #[test]
    fn latency_buckets_follow_samples() {
        let (store, path) = temp_store();
        let g = store.upsert_target("google.com", 60, true).unwrap();
        for (i, rtt) in [10u64, 20, 30, 40].into_iter().enumerate() {
            store
                .ingest(
                    &trace(
                        g.id,
                        "google.com",
                        "192.0.2.55",
                        vec![
                            hop(1, Some("192.0.2.1"), Some(rtt)),
                            hop(2, Some("192.0.2.55"), Some(rtt + 5)),
                        ],
                        1_000 + i as i64 * 100,
                    ),
                    &quiet(),
                )
                .unwrap();
        }
        let graph = store.graph(&window()).unwrap();
        let hop = graph
            .nodes
            .iter()
            .find(|n| n.ip.as_deref() == Some("192.0.2.1"))
            .unwrap();
        let report = store
            .latency(LatencySubject::Node(hop.id), 0, 10_000, 1_000)
            .unwrap();
        assert_eq!(report.summary.samples, 4);
        assert_eq!(report.summary.min_us, Some(10_000));
        assert_eq!(report.summary.max_us, Some(40_000));
        assert!(report.summary.p90_us.unwrap() >= 30_000);
        assert_eq!(report.buckets.len(), 1);
        cleanup(&path);
    }

    #[test]
    fn target_filter_hides_the_other_destination() {
        let (store, path) = temp_store();
        let g = store.upsert_target("google.com", 60, true).unwrap();
        let y = store.upsert_target("yahoo.com", 60, true).unwrap();
        store
            .ingest(
                &trace(
                    g.id,
                    "google.com",
                    "192.0.2.55",
                    vec![
                        hop(1, Some("192.0.2.1"), Some(1)),
                        hop(2, Some("192.0.2.55"), Some(5)),
                    ],
                    1_000,
                ),
                &quiet(),
            )
            .unwrap();
        store
            .ingest(
                &trace(
                    y.id,
                    "yahoo.com",
                    "198.51.100.80",
                    vec![
                        hop(1, Some("192.0.2.1"), Some(1)),
                        hop(2, Some("198.51.100.80"), Some(5)),
                    ],
                    1_000,
                ),
                &quiet(),
            )
            .unwrap();
        let mut q = window();
        q.target_host = Some("google.com".into());
        let graph = store.graph(&q).unwrap();
        assert!(graph
            .nodes
            .iter()
            .any(|n| n.ip.as_deref() == Some("192.0.2.55")));
        assert!(graph
            .nodes
            .iter()
            .all(|n| n.ip.as_deref() != Some("198.51.100.80")));
        assert!(graph
            .nodes
            .iter()
            .any(|n| n.ip.as_deref() == Some("192.0.2.1")));
        cleanup(&path);
    }

    #[test]
    fn silent_tails_to_different_destinations_share_placeholders() {
        let (store, path) = temp_store();
        let g = store.upsert_target("google.com", 60, true).unwrap();
        let o = store.upsert_target("example.org", 60, true).unwrap();
        let mut tail = vec![hop(1, Some("192.0.2.1"), Some(2))];
        for ttl in 2..25 {
            tail.push(hop(ttl, None, None));
        }
        store
            .ingest(
                &trace(g.id, "google.com", "192.0.2.55", tail.clone(), 5_000),
                &quiet(),
            )
            .unwrap();
        store
            .ingest(
                &trace(o.id, "example.org", "198.51.100.80", tail, 5_000),
                &quiet(),
            )
            .unwrap();
        let graph = store.graph(&window()).unwrap();
        let stars: Vec<_> = graph
            .nodes
            .iter()
            .filter(|n| n.kind == "placeholder")
            .collect();
        for host in ["google.com", "example.org"] {
            let n = stars
                .iter()
                .filter(|s| s.targets == vec![host.to_string()])
                .count();
            assert!(n <= 3, "{host} kept {n} tail diamonds; the cap is 3");
        }
        assert!(stars.iter().all(|n| n.targets.len() == 1));
        assert!(!graph.possible_same.is_empty());
        assert!(graph
            .nodes
            .iter()
            .any(|n| n.ip.as_deref() == Some("192.0.2.55")));
        assert!(graph
            .nodes
            .iter()
            .any(|n| n.ip.as_deref() == Some("198.51.100.80")));
        cleanup(&path);
    }

    #[test]
    fn two_targets_with_the_same_anchor_stay_separate_and_record_a_possible_link() {
        let (store, path) = temp_store();
        let g = store.upsert_target("google.com", 60, true).unwrap();
        let y = store.upsert_target("yahoo.com", 60, true).unwrap();
        let hops = vec![
            hop(1, Some("192.0.2.1"), Some(1)),
            hop(2, None, None),
            hop(3, None, None),
            hop(4, None, None),
        ];
        store
            .ingest(
                &trace(g.id, "google.com", "192.0.2.55", hops.clone(), 2_000),
                &quiet(),
            )
            .unwrap();
        let mut shorter = hops;
        shorter.pop();
        shorter.push(hop(4, Some("198.51.100.8"), Some(9)));
        store
            .ingest(
                &trace(y.id, "yahoo.com", "198.51.100.80", shorter, 2_000),
                &quiet(),
            )
            .unwrap();
        let graph = store.graph(&window()).unwrap();
        let stars: Vec<_> = graph
            .nodes
            .iter()
            .filter(|n| n.kind == "placeholder")
            .collect();
        let google_stars = stars
            .iter()
            .filter(|n| n.targets == vec!["google.com".to_string()])
            .count();
        let yahoo_stars = stars
            .iter()
            .filter(|n| n.targets == vec!["yahoo.com".to_string()])
            .count();
        assert_eq!(google_stars, 3, "A+1 A+2 A+3 toward google.com");
        assert_eq!(yahoo_stars, 2, "A+1 A+2 toward yahoo.com, then a real hop");
        assert!(stars.iter().all(|n| n.targets.len() == 1));
        let router = graph
            .nodes
            .iter()
            .find(|n| n.ip.as_deref() == Some("192.0.2.1"))
            .unwrap();
        assert_eq!(
            router.targets.len(),
            2,
            "a reply is one node for every target"
        );
        assert!(
            graph.possible_same.len() >= 2,
            "A+1 and A+2 each hint across the two targets, got {}",
            graph.possible_same.len()
        );
        assert!(graph.possible_same.iter().any(|hint| {
            let hosts = [hint.source_host.as_str(), hint.other_host.as_str()];
            hosts.contains(&"google.com") && hosts.contains(&"yahoo.com") && hint.offset == 1
        }));
        let yahoo_star = stars
            .iter()
            .find(|n| n.targets == vec!["yahoo.com".to_string()])
            .unwrap();
        let detail = store.node(yahoo_star.id).unwrap().unwrap();
        assert!(detail
            .possible_same
            .iter()
            .any(|n| n.target == "google.com"));
        cleanup(&path);
    }

    fn assert_forward(graph: &crate::model::GraphDto) {
        let ranks: std::collections::BTreeMap<i64, u32> =
            graph.nodes.iter().map(|n| (n.id, n.rank)).collect();
        for edge in &graph.edges {
            if edge.feedback {
                continue;
            }
            let src = ranks[&edge.source];
            let dst = ranks[&edge.target];
            assert!(
                dst > src,
                "edge {} -> {} runs backward (rank {src} to {dst})",
                edge.source,
                edge.target
            );
        }
    }

    #[test]
    fn many_final_hops_share_one_domain_node() {
        let (store, path) = temp_store();
        let target = store.upsert_target("cnn.com", 60, true).unwrap();
        let leaves = ["192.0.2.10", "192.0.2.11", "192.0.2.12"];
        for (i, addr) in leaves.iter().enumerate() {
            let ts = 1_000 + i as i64;
            store
                .ingest(
                    &trace(
                        target.id,
                        "cnn.com",
                        addr,
                        vec![
                            hop(1, Some("192.0.2.1"), Some(1)),
                            hop(2, Some(addr), Some(5)),
                        ],
                        ts,
                    ),
                    &quiet(),
                )
                .unwrap();
        }
        // A second pass must not create another domain node.
        store
            .ingest(
                &trace(
                    target.id,
                    "cnn.com",
                    leaves[0],
                    vec![
                        hop(1, Some("192.0.2.1"), Some(1)),
                        hop(2, Some(leaves[0]), Some(5)),
                    ],
                    9_000,
                ),
                &quiet(),
            )
            .unwrap();
        let graph = store.graph(&window()).unwrap();
        let domains: Vec<_> = graph.nodes.iter().filter(|n| n.kind == "domain").collect();
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0].label, "cnn.com");
        assert_eq!(domains[0].domain_key.as_deref(), Some("dom|cnn.com"));
        assert_eq!(graph.groups.len(), 1);
        assert_eq!(graph.groups[0].members.len(), 3);
        let leaf_nodes: Vec<_> = graph
            .nodes
            .iter()
            .filter(|n| n.ip.as_deref().is_some_and(|ip| leaves.contains(&ip)))
            .collect();
        assert_eq!(leaf_nodes.len(), 3);
        assert!(leaf_nodes
            .iter()
            .all(|n| n.domains == vec!["cnn.com".to_string()]));
        assert!(leaf_nodes.iter().all(|n| n.is_target));
        let detail = store.node(domains[0].id).unwrap().unwrap();
        assert_eq!(detail.members.len(), 3);
        cleanup(&path);
    }

    #[test]
    fn two_attachments_are_two_roots_and_do_not_share_a_leading_diamond() {
        use crate::origin::OriginSnapshot;
        let (store, path) = temp_store();
        let target = store.upsert_target("example.com", 60, true).unwrap();
        let home = OriginSnapshot {
            iface: "wlan0".into(),
            source: "10.0.0.8".into(),
            gateway: "10.0.0.1".into(),
            public_ip: Some("203.0.113.8".into()),
            asn: Some(64500),
            network_name: Some("Home".into()),
        };
        let cafe = OriginSnapshot {
            iface: "wlan0".into(),
            source: "192.168.1.20".into(),
            gateway: "192.168.1.1".into(),
            public_ip: None,
            asn: None,
            network_name: None,
        };
        let first = store.record_origin(&home, 1_000).unwrap();
        assert!(!first.changed);
        let second = store.record_origin(&cafe, 2_000).unwrap();
        assert!(second.changed);
        assert_ne!(first.node_id, second.node_id);
        let opts_for = |o: &crate::store::OriginUpdate| IngestOpts {
            origin_key: o.key.clone(),
            origin_id: Some(o.id),
            origin_node_id: Some(o.node_id),
            origin_label: o.label.clone(),
            ..quiet()
        };
        let silent = |ts| {
            trace(
                target.id,
                "example.com",
                "203.0.113.9",
                vec![hop(1, None, None), hop(2, Some("203.0.113.9"), Some(8))],
                ts,
            )
        };
        store.ingest(&silent(3_000), &opts_for(&first)).unwrap();
        store.ingest(&silent(4_000), &opts_for(&second)).unwrap();
        let graph = store.graph(&window()).unwrap();
        let roots: Vec<_> = graph.nodes.iter().filter(|n| n.kind == "origin").collect();
        assert_eq!(roots.len(), 2);
        let diamonds: Vec<_> = graph
            .nodes
            .iter()
            .filter(|n| n.kind == "placeholder")
            .collect();
        assert_eq!(diamonds.len(), 2, "each origin keeps its own leading star");
        let mut only_home = window();
        only_home.origin_id = Some(first.id);
        let filtered = store.graph(&only_home).unwrap();
        assert_eq!(
            filtered.nodes.iter().filter(|n| n.kind == "origin").count(),
            1
        );
        assert_eq!(
            filtered
                .nodes
                .iter()
                .filter(|n| n.kind == "placeholder")
                .count(),
            1
        );
        cleanup(&path);
    }

    #[test]
    fn a_two_hop_path_and_a_nine_hop_path_do_not_draw_backward() {
        let (store, path) = temp_store();
        let target = store.upsert_target("example.com", 60, true).unwrap();
        let short = trace(
            target.id,
            "example.com",
            "203.0.113.9",
            vec![
                hop(1, Some("192.0.2.2"), Some(1)),
                hop(2, Some("203.0.113.9"), Some(4)),
            ],
            1_000,
        );
        let mid: Vec<String> = (2..9).map(|ttl| format!("198.51.100.{ttl}")).collect();
        let mut long_hops = vec![hop(1, Some("192.0.2.11"), Some(1))];
        for (ttl, addr) in (2..9).zip(mid.iter()) {
            long_hops.push(hop(ttl, Some(addr), Some(u64::from(ttl))));
        }
        long_hops.push(hop(9, Some("203.0.113.9"), Some(20)));
        let long = trace(target.id, "example.com", "203.0.113.9", long_hops, 2_000);
        // Different flow so both paths stay in the graph.
        let mut long = long;
        long.flow_src_port = 50001;
        store.ingest(&short, &quiet()).unwrap();
        store.ingest(&long, &quiet()).unwrap();
        let graph = store.graph(&window()).unwrap();
        assert_forward(&graph);
        let dest = graph
            .nodes
            .iter()
            .find(|n| n.ip.as_deref() == Some("203.0.113.9"))
            .unwrap();
        let early = graph
            .nodes
            .iter()
            .find(|n| n.ip.as_deref() == Some("192.0.2.2"))
            .unwrap();
        assert!(
            dest.rank > early.rank,
            "the target is past the short-path hop, not pulled back to min TTL"
        );
        assert!(
            dest.rank >= 9,
            "nine hops keep nine columns, got {}",
            dest.rank
        );
        assert!(dest.min_ttl <= 2, "min TTL is still the short observation");
        if let Ok(dest_path) = std::env::var("PATHWEB_SPAN_DB") {
            store
                .lock()
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
                .ok();
            std::fs::copy(&path, dest_path).ok();
        }
        cleanup(&path);
    }

    #[test]
    fn the_demo_web_has_no_backward_edges() {
        let (store, path) = temp_store();
        let prober = MockProber { peer_shift_ms: 0 };
        let now = 8_000i64;
        for (host, interval) in [
            ("google.com", 30i64),
            ("yahoo.com", 45),
            ("cloudflare.com", 60),
        ] {
            let target = store.upsert_target(host, interval, true).unwrap();
            for trace in prober.traces_for(target.id, host, now, &[4, 6], &[Protocol::Udp], 2) {
                store.ingest(&trace, &quiet()).unwrap();
            }
        }
        let graph = store.graph(&window()).unwrap();
        assert!(!graph.nodes.is_empty());
        assert_forward(&graph);
        cleanup(&path);
    }

    #[test]
    fn pause_holds_a_target_until_a_scan_or_a_purge() {
        let (store, path) = temp_store();
        let added = store.add_target("example.com", 120).unwrap();
        assert!(added.probe_requested);
        assert_eq!(store.due_targets(now_ms()).unwrap().len(), 1);
        store.begin_probe(added.id, now_ms()).unwrap();
        assert!(store.due_targets(now_ms()).unwrap().is_empty());
        store.end_probe(added.id, None).unwrap();
        assert!(
            store.due_targets(now_ms()).unwrap().is_empty(),
            "a finished round waits for the interval"
        );
        assert!(store.set_paused("example.com", true).unwrap());
        assert!(store.due_targets(now_ms() + 10_000_000).unwrap().is_empty());
        assert!(store.request_probe("example.com").unwrap());
        let due = store.due_targets(now_ms()).unwrap();
        assert_eq!(due.len(), 1);
        assert!(due[0].probe_requested);
        assert!(store.archive_target("example.com").unwrap());
        assert!(store.due_targets(now_ms() + 10_000_000).unwrap().is_empty());
        let update = TargetUpdate {
            protocols: Some("udp,icmp".into()),
            ip_versions: Some("4".into()),
            flows: Some(Some(2)),
            ..TargetUpdate::default()
        }
        .normalized()
        .unwrap();
        assert!(store
            .update_target("example.com", &update)
            .unwrap()
            .is_none());
        cleanup(&path);
    }

    #[test]
    fn purge_drops_a_private_destination_and_keeps_the_shared_hop() {
        let (store, path) = temp_store();
        let g = store.upsert_target("google.com", 60, true).unwrap();
        let y = store.upsert_target("yahoo.com", 60, true).unwrap();
        store
            .ingest(
                &trace(
                    g.id,
                    "google.com",
                    "192.0.2.55",
                    vec![
                        hop(1, Some("192.0.2.1"), Some(1)),
                        hop(2, Some("192.0.2.55"), Some(8)),
                    ],
                    1_000,
                ),
                &quiet(),
            )
            .unwrap();
        store
            .ingest(
                &trace(
                    y.id,
                    "yahoo.com",
                    "198.51.100.80",
                    vec![
                        hop(1, Some("192.0.2.1"), Some(1)),
                        hop(2, Some("198.51.100.80"), Some(9)),
                    ],
                    1_000,
                ),
                &quiet(),
            )
            .unwrap();
        assert!(store.purge_target("yahoo.com").unwrap());
        assert!(!store.purge_target("yahoo.com").unwrap());
        let graph = store.graph(&window()).unwrap();
        assert!(graph
            .nodes
            .iter()
            .any(|n| n.ip.as_deref() == Some("192.0.2.1")));
        assert!(graph
            .nodes
            .iter()
            .any(|n| n.ip.as_deref() == Some("192.0.2.55")));
        assert!(graph
            .nodes
            .iter()
            .all(|n| n.ip.as_deref() != Some("198.51.100.80")));
        assert!(store
            .list_targets()
            .unwrap()
            .iter()
            .all(|t| t.host != "yahoo.com"));
        cleanup(&path);
    }

    #[test]
    fn a_growing_round_records_each_hop_once() {
        let (store, path) = temp_store();
        let g = store.upsert_target("google.com", 60, true).unwrap();
        let full = trace(
            g.id,
            "google.com",
            "192.0.2.55",
            vec![
                hop(1, Some("192.0.2.1"), Some(1)),
                hop(2, Some("198.51.100.1"), Some(8)),
                hop(3, Some("192.0.2.55"), Some(20)),
            ],
            4_000,
        );
        let grow = IngestOpts {
            phase: IngestPhase::Growing,
            ..quiet()
        };
        for n in 1..=full.hops.len() {
            let mut partial = full.clone();
            partial.hops.truncate(n);
            partial.reached = n == full.hops.len();
            let outcome = store.ingest(&partial, &grow).unwrap();
            assert!(outcome.focus_node_id.is_some());
        }
        let fin = IngestOpts {
            phase: IngestPhase::Finalize,
            ..quiet()
        };
        let closed = store.ingest(&full, &fin).unwrap();
        assert!(closed.new_path);
        let observations: i64 = store
            .lock()
            .query_row("SELECT COUNT(*) FROM observations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(observations, 3, "finalize must not write the hops again");
        let inflight: i64 = store
            .lock()
            .query_row(
                "SELECT COUNT(*) FROM paths WHERE in_progress = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(inflight, 0);
        let cursor = store.max_event_id().unwrap();
        let hub = crate::events::LiveHub::new(crate::events::EventBus::new(), 0);
        let mut rx = hub.bus().subscribe_live();
        hub.sync(&store).unwrap();
        let mut kinds = Vec::new();
        while let Ok(event) = rx.try_recv() {
            kinds.push(event.kind().to_string());
        }
        assert!(kinds.iter().any(|k| k == "path_discovered"));
        hub.sync(&store).unwrap();
        assert!(
            rx.try_recv().is_err(),
            "a second sync does not repeat events"
        );
        assert!(cursor > 0);
        cleanup(&path);
    }
}
