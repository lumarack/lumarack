-- 0044_schedules: commands and runbooks that run at a set time (R0.17; G3, G4,
-- G11; T207, T208).

-- The hosts where an admin allows schedules; no row means no.
CREATE TABLE schedule_hosts (
	host_id      TEXT PRIMARY KEY REFERENCES hosts (id) ON DELETE CASCADE,
	workspace_id TEXT NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
	allowed_at   TEXT NOT NULL,
	allowed_by   TEXT NOT NULL
) STRICT;
CREATE INDEX schedule_hosts_workspace ON schedule_hosts (workspace_id);

-- A schedule belongs to one user and repeats exactly what that user confirmed
-- in a preview: spec_secret is a vault secret with the command, or the
-- runbook's parameters, bound to the workspace and the schedule. state is
-- active, paused (by a person) or stopped (by Lumarack, reason says why).
CREATE TABLE run_schedules (
	id            TEXT PRIMARY KEY,
	workspace_id  TEXT NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
	owner_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	name          TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
	kind          TEXT NOT NULL CHECK (kind IN ('command', 'runbook')),
	spec_secret   TEXT NOT NULL REFERENCES secrets (id),
	runbook_id    TEXT NOT NULL DEFAULT '',
	runbook_name  TEXT NOT NULL DEFAULT '',
	revision      INTEGER NOT NULL DEFAULT 0,
	manifest      TEXT NOT NULL DEFAULT '',
	concurrency   INTEGER NOT NULL,
	timeout_ms    INTEGER NOT NULL,
	prod          INTEGER NOT NULL CHECK (prod IN (0, 1)),
	destructive   INTEGER NOT NULL CHECK (destructive IN (0, 1)),
	cron          TEXT NOT NULL CHECK (length(cron) <= 200),
	zone          TEXT NOT NULL CHECK (length(zone) <= 64),
	notify        INTEGER NOT NULL CHECK (notify IN (0, 1)),
	state         TEXT NOT NULL CHECK (state IN ('active', 'paused', 'stopped')),
	reason        TEXT NOT NULL DEFAULT '',
	next_at       TEXT,
	last_run_id   TEXT NOT NULL DEFAULT '',
	created_at    TEXT NOT NULL,
	updated_at    TEXT NOT NULL
) STRICT;
CREATE INDEX run_schedules_workspace ON run_schedules (workspace_id);
CREATE INDEX run_schedules_due ON run_schedules (state, next_at);

CREATE TABLE run_schedule_hosts (
	schedule_id TEXT NOT NULL REFERENCES run_schedules (id) ON DELETE CASCADE,
	seq         INTEGER NOT NULL,
	host_id     TEXT NOT NULL,
	host_name   TEXT NOT NULL,
	endpoint_id TEXT NOT NULL,
	address     TEXT NOT NULL,
	port        INTEGER NOT NULL,
	-- a hash of the addresses, host keys and logins on the way
	way         TEXT NOT NULL,
	PRIMARY KEY (schedule_id, seq)
) STRICT;

-- What became of each time: a run, or why there was none.
CREATE TABLE run_schedule_log (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	schedule_id TEXT NOT NULL REFERENCES run_schedules (id) ON DELETE CASCADE,
	at          TEXT NOT NULL,
	run_id      TEXT NOT NULL DEFAULT '',
	result      TEXT NOT NULL,
	bad         INTEGER NOT NULL DEFAULT 0,
	hosts       INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX run_schedule_log_schedule ON run_schedule_log (schedule_id, id);

-- The schedule that started a run, or NULL. No foreign key: a run outlives its
-- schedule.
ALTER TABLE fleet_runs ADD COLUMN schedule_id TEXT CHECK (schedule_id IS NULL OR length(schedule_id) <= 64);
-- One schedule never runs twice at once.
CREATE UNIQUE INDEX fleet_runs_one_scheduled ON fleet_runs (schedule_id) WHERE status = 'running' AND schedule_id IS NOT NULL;

-- A schedule that goes with its user or workspace takes its secret along.
CREATE TRIGGER run_schedules_secret AFTER DELETE ON run_schedules
BEGIN
	DELETE FROM secrets WHERE id = OLD.spec_secret;
END;
