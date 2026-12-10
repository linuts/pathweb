-- pathweb graph store.
--
-- Nodes are global: the same IP observed on the way to two targets is one row,
-- which is what makes paths merge into a single web. Placeholders (silent hops)
-- are nodes too, keyed by the known hops around them so repeats reuse the row.
-- When a silent hop later answers, merged_into points at the real IP and the
-- graph queries hide the placeholder.
--
-- Edges are directed adjacencies. Paths remember one concrete flow's hop list
-- so a later change of route is a new row rather than an overwrite; last_seen
-- on the old edges then ages out and the UI can fade them.
--
-- Observations are the raw RTT/loss samples. Aggregates (min/max/avg/p90) are
-- computed when the dashboard asks, so the bucket size stays a query parameter.

CREATE TABLE targets (
    id INTEGER PRIMARY KEY,
    host TEXT NOT NULL UNIQUE,
    interval_secs INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_probe_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE target_addrs (
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    addr TEXT NOT NULL,
    ip_version INTEGER NOT NULL,
    last_resolved INTEGER NOT NULL,
    PRIMARY KEY (target_id, addr)
);

CREATE TABLE nodes (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL, -- local | ip | placeholder
    ip TEXT,
    ip_version INTEGER,
    placeholder_key TEXT,
    label TEXT,
    ptr TEXT,
    asn INTEGER,
    as_name TEXT,
    country TEXT,
    city TEXT,
    lat REAL,
    lon REAL,
    merged_into INTEGER REFERENCES nodes(id),
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL
);

-- Partial unique indexes: SQLite allows many NULLs, but a partial index makes
-- the conflict target explicit for ON CONFLICT.
CREATE UNIQUE INDEX idx_nodes_ip ON nodes(ip) WHERE ip IS NOT NULL;
CREATE UNIQUE INDEX idx_nodes_placeholder ON nodes(placeholder_key) WHERE placeholder_key IS NOT NULL;

CREATE TABLE edges (
    id INTEGER PRIMARY KEY,
    src_id INTEGER NOT NULL REFERENCES nodes(id),
    dst_id INTEGER NOT NULL REFERENCES nodes(id),
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    seen_count INTEGER NOT NULL DEFAULT 0
);

CREATE UNIQUE INDEX idx_edges_pair ON edges(src_id, dst_id);

CREATE TABLE paths (
    id INTEGER PRIMARY KEY,
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    dst_addr TEXT NOT NULL,
    ip_version INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    flow_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    reached INTEGER NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL
);

CREATE INDEX idx_paths_flow ON paths(target_id, dst_addr, protocol, flow_key, last_seen);
CREATE INDEX idx_paths_window ON paths(last_seen, first_seen);

CREATE TABLE path_hops (
    path_id INTEGER NOT NULL REFERENCES paths(id) ON DELETE CASCADE,
    pos INTEGER NOT NULL,
    ttl INTEGER NOT NULL,
    node_id INTEGER NOT NULL REFERENCES nodes(id),
    PRIMARY KEY (path_id, pos)
);

CREATE INDEX idx_path_hops_node ON path_hops(node_id);

CREATE TABLE observations (
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    target_id INTEGER,
    path_id INTEGER,
    node_id INTEGER,
    edge_id INTEGER,
    ttl INTEGER,
    rtt_us INTEGER,
    responded INTEGER NOT NULL,
    protocol TEXT,
    ip_version INTEGER
);

CREATE INDEX idx_obs_node_ts ON observations(node_id, ts);
CREATE INDEX idx_obs_edge_ts ON observations(edge_id, ts);

CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL
);

CREATE INDEX idx_events_id ON events(id);
