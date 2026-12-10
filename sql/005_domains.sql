-- One node per domain name. Final-hop addresses stay their own nodes, with
-- their own latency, and point at the domain through domain_members. That
-- table is the relation a graph database would store as an edge from the
-- address to the domain. domain_key is unique so a name cannot get a second
-- domain node.

ALTER TABLE nodes ADD COLUMN domain_key TEXT;
CREATE UNIQUE INDEX idx_nodes_domain ON nodes(domain_key) WHERE domain_key IS NOT NULL;

CREATE TABLE domain_members (
    domain_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    leaf_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    PRIMARY KEY (domain_id, leaf_id)
);
