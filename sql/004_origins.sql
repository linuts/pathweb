-- Where this machine was attached when a trace was sent. The key is the
-- interface, the source address, and the gateway. Public IP and ASN are
-- attributes of a stay, not part of the key: a CGNAT pool can rotate the
-- public address without changing the first hops.
--
-- A session is one continuous stay on an origin. Coming back later reuses
-- the origin and opens another session.

CREATE TABLE origins (
    id INTEGER PRIMARY KEY,
    origin_key TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL,
    iface TEXT,
    source_addr TEXT,
    gateway TEXT,
    public_ip TEXT,
    asn INTEGER,
    network_name TEXT,
    node_id INTEGER REFERENCES nodes(id),
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL
);

CREATE TABLE origin_sessions (
    id INTEGER PRIMARY KEY,
    origin_id INTEGER NOT NULL REFERENCES origins(id),
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    public_ip TEXT,
    asn INTEGER,
    network_name TEXT
);

ALTER TABLE paths ADD COLUMN origin_id INTEGER REFERENCES origins(id);
ALTER TABLE observations ADD COLUMN origin_id INTEGER;
