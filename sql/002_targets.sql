-- Per-target probe settings and live status. NULL settings inherit the
-- process-wide config. probe_requested is how another process (the CLI)
-- asks the running daemon for a round without a restart. archived targets
-- are gone from the schedule but their paths stay in the graph.
-- in_progress marks a flow that is still being traced hop by hop.

ALTER TABLE targets ADD COLUMN status TEXT NOT NULL DEFAULT 'idle';
ALTER TABLE targets ADD COLUMN last_error TEXT;
ALTER TABLE targets ADD COLUMN paused INTEGER NOT NULL DEFAULT 0;
ALTER TABLE targets ADD COLUMN probe_requested INTEGER NOT NULL DEFAULT 0;
ALTER TABLE targets ADD COLUMN archived INTEGER NOT NULL DEFAULT 0;
ALTER TABLE targets ADD COLUMN protocols TEXT;
ALTER TABLE targets ADD COLUMN ip_versions TEXT;
ALTER TABLE targets ADD COLUMN flows INTEGER;
ALTER TABLE targets ADD COLUMN max_ttl INTEGER;
ALTER TABLE targets ADD COLUMN timeout_ms INTEGER;

ALTER TABLE paths ADD COLUMN in_progress INTEGER NOT NULL DEFAULT 0;
