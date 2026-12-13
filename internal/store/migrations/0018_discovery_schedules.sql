-- 0018_discovery_schedules: scheduled discovery scans (T9.8; T80). A
-- workspace admin schedules one canonical CIDR inside an allowed range to
-- be scanned daily or weekly at a UTC minute of the day. The service
-- checks the range when the schedule is saved and again at every run.
-- created_by is the admin the schedule acts for: each run checks that this
-- user still holds manage_workspace, and pauses the schedule otherwise.
-- baseline holds the address and fingerprint of each row of the last
-- complete run, so the next run can mark what is new; it is reset when the
-- CIDR changes.
CREATE TABLE discovery_schedules (
	id           TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
	cidr         TEXT NOT NULL CHECK (length(cidr) BETWEEN 6 AND 43),
	frequency    TEXT NOT NULL CHECK (frequency IN ('daily', 'weekly')),
	weekday      INTEGER NOT NULL DEFAULT 0 CHECK (weekday BETWEEN 0 AND 6),
	minute       INTEGER NOT NULL CHECK (minute BETWEEN 0 AND 1439),
	paused       INTEGER NOT NULL DEFAULT 0 CHECK (paused IN (0, 1)),
	pause_reason TEXT NOT NULL DEFAULT '' CHECK (pause_reason IN ('', 'admin', 'creator_revoked')),
	created_by   TEXT NOT NULL,
	created_at   TEXT NOT NULL,
	updated_at   TEXT NOT NULL,
	next_run_at  TEXT,
	last_run_at  TEXT,
	last_run_id  TEXT NOT NULL DEFAULT '',
	last_skip    TEXT NOT NULL DEFAULT '' CHECK (length(last_skip) <= 32),
	last_skip_at TEXT,
	baseline     TEXT CHECK (baseline IS NULL OR json_valid(baseline))
) STRICT;
CREATE INDEX discovery_schedules_workspace ON discovery_schedules (workspace_id);
CREATE INDEX discovery_schedules_next ON discovery_schedules (paused, next_run_at);

-- How a run started, and for a scheduled run its schedule, the admin it
-- acted for and the addresses new or changed since the schedule's last
-- complete run. seen is 0 while a scheduled run with marks is unopened.
ALTER TABLE discovery_runs ADD COLUMN trigger TEXT NOT NULL DEFAULT 'user' CHECK (trigger IN ('user', 'schedule'));
ALTER TABLE discovery_runs ADD COLUMN schedule_id TEXT NOT NULL DEFAULT '';
ALTER TABLE discovery_runs ADD COLUMN schedule_creator TEXT NOT NULL DEFAULT '';
ALTER TABLE discovery_runs ADD COLUMN baseline INTEGER NOT NULL DEFAULT 0 CHECK (baseline IN (0, 1));
ALTER TABLE discovery_runs ADD COLUMN new_count INTEGER NOT NULL DEFAULT 0 CHECK (new_count BETWEEN 0 AND 1024);
ALTER TABLE discovery_runs ADD COLUMN changed_count INTEGER NOT NULL DEFAULT 0 CHECK (changed_count BETWEEN 0 AND 1024);
ALTER TABLE discovery_runs ADD COLUMN marks TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(marks));
ALTER TABLE discovery_runs ADD COLUMN seen INTEGER NOT NULL DEFAULT 1 CHECK (seen IN (0, 1));
