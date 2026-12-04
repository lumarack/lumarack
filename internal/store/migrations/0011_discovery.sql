-- 0011_discovery: the CIDR ranges a workspace admin allows discovery to
-- scan, and the progress columns of discovery runs (T5.3b; T31, T33). No
-- range means no scan. A range is a canonical prefix, checked by the
-- service; the primary key refuses a duplicate.
CREATE TABLE discovery_ranges (
	workspace_id TEXT NOT NULL REFERENCES workspaces (id),
	cidr         TEXT NOT NULL CHECK (length(cidr) BETWEEN 6 AND 43),
	created_at   TEXT NOT NULL,
	created_by   TEXT NOT NULL,
	PRIMARY KEY (workspace_id, cidr)
) STRICT;

ALTER TABLE discovery_runs ADD COLUMN created_by TEXT NOT NULL DEFAULT '';
ALTER TABLE discovery_runs ADD COLUMN started_at TEXT;
ALTER TABLE discovery_runs ADD COLUMN finished_at TEXT;
ALTER TABLE discovery_runs ADD COLUMN total INTEGER NOT NULL DEFAULT 0 CHECK (total BETWEEN 0 AND 1024);
ALTER TABLE discovery_runs ADD COLUMN scanned INTEGER NOT NULL DEFAULT 0 CHECK (scanned BETWEEN 0 AND 1024);
ALTER TABLE discovery_runs ADD COLUMN skipped INTEGER NOT NULL DEFAULT 0 CHECK (skipped BETWEEN 0 AND 1024);
ALTER TABLE discovery_runs ADD COLUMN found INTEGER NOT NULL DEFAULT 0 CHECK (found BETWEEN 0 AND 1024);
CREATE INDEX discovery_runs_started ON discovery_runs (workspace_id, started_at);
