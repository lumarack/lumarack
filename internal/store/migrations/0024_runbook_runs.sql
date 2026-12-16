-- 0024_runbook_runs: runs of YAML runbooks (T10.2b; G1, G3, G4, G7, G9, G11,
-- G12, T12, T13, T14, T18, T19, T21, T73, T75, T81, T83, T84, T85).
--
-- A runbook run is a fleet_runs row (same slots, owner, status, retention and
-- purge as Run Command) plus one fleet_runbook_runs row that pins what ran:
-- the runbook by ID, its revision and manifest SHA-256. fleet_runs.command_secret
-- holds a one-line description of the run ("runbook NAME revision N"); the
-- parameter values and every step's expanded text are in spec_secret, a vault
-- secret bound to the workspace and run (never in an event, T10.2 review M3);
-- spec_sha256 is the hash of that text and params_sha256 that of the values.
-- The runbook is kept by ID without a foreign key, like the user of a run: a
-- run outlives its runbook until its retention ends. The runbook service keeps
-- every superseded revision that a row here names (runbook_revisions).
--
-- A run that stopped over its failure threshold is complete in fleet_runs
-- (its status check cannot take another value) with stopped_threshold set
-- here; hosts it never reached are cancelled with the reason
-- stopped_threshold.
CREATE TABLE fleet_runbook_runs (
	run_id           TEXT PRIMARY KEY REFERENCES fleet_runs (id) ON DELETE CASCADE,
	workspace_id     TEXT NOT NULL REFERENCES workspaces (id),
	runbook_id       TEXT NOT NULL CHECK (length(runbook_id) BETWEEN 1 AND 64),
	runbook_name     TEXT NOT NULL CHECK (length(runbook_name) BETWEEN 1 AND 64),
	revision         INTEGER NOT NULL CHECK (revision >= 1),
	manifest_sha256  TEXT NOT NULL CHECK (length(manifest_sha256) = 64),
	params_sha256    TEXT NOT NULL CHECK (length(params_sha256) = 64),
	spec_sha256      TEXT NOT NULL CHECK (length(spec_sha256) = 64),
	spec_secret      TEXT NOT NULL REFERENCES secrets (id),
	step_count       INTEGER NOT NULL CHECK (step_count BETWEEN 1 AND 50),
	batch_size       INTEGER NOT NULL CHECK (batch_size BETWEEN 1 AND 100),
	max_fail_percent INTEGER NOT NULL CHECK (max_fail_percent BETWEEN 0 AND 100),
	run_timeout_ms   INTEGER NOT NULL CHECK (run_timeout_ms BETWEEN 60000 AND 14400000),
	stopped_threshold INTEGER NOT NULL DEFAULT 0 CHECK (stopped_threshold IN (0, 1)),
	failing_batch    INTEGER CHECK (failing_batch IS NULL OR failing_batch >= 1)
) STRICT;
CREATE INDEX fleet_runbook_runs_revision ON fleet_runbook_runs (workspace_id, runbook_id, revision);

-- The row names the workspace of its run: readers filter on this column, so a
-- mismatch would quietly turn their guards off.
CREATE TRIGGER fleet_runbook_runs_workspace_insert BEFORE INSERT ON fleet_runbook_runs
WHEN NEW.workspace_id IS NOT (SELECT workspace_id FROM fleet_runs WHERE id = NEW.run_id)
BEGIN
	SELECT RAISE(ABORT, 'runbook run workspace differs from its run');
END;

CREATE TRIGGER fleet_runbook_runs_workspace_update BEFORE UPDATE OF workspace_id, run_id ON fleet_runbook_runs
WHEN NEW.workspace_id IS NOT (SELECT workspace_id FROM fleet_runs WHERE id = NEW.run_id)
BEGIN
	SELECT RAISE(ABORT, 'runbook run workspace differs from its run');
END;

-- fleet_runbook_steps is one step on one host (host_seq is the seq of
-- fleet_run_hosts). Its output is its own encrypted file under the run's
-- directory, a STREAM under its own random key (key_secret, bound to the
-- workspace, run, host and step), so no two streams share a key; head_secret
-- is its first 4 KiB for the results grid, and file_sha256 is the SHA-256 of
-- the file a copy step sent. A step that did not run is skipped.
CREATE TABLE fleet_runbook_steps (
	run_id           TEXT NOT NULL REFERENCES fleet_runs (id) ON DELETE CASCADE,
	host_seq         INTEGER NOT NULL CHECK (host_seq BETWEEN 0 AND 499),
	step             INTEGER NOT NULL CHECK (step BETWEEN 0 AND 49),
	status           TEXT NOT NULL CHECK (status IN ('pending', 'running', 'done', 'failed', 'timeout', 'skipped',
		'cancelled', 'revoked', 'interrupted')),
	exit_code        INTEGER,
	reason           TEXT NOT NULL DEFAULT '',
	started_at       TEXT,
	ended_at         TEXT,
	duration_ms      INTEGER NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
	output_bytes     INTEGER NOT NULL DEFAULT 0 CHECK (output_bytes >= 0),
	output_truncated INTEGER NOT NULL DEFAULT 0 CHECK (output_truncated IN (0, 1)),
	output_sha256    TEXT NOT NULL DEFAULT '',
	file_sha256      TEXT NOT NULL DEFAULT '',
	key_secret       TEXT REFERENCES secrets (id),
	head_secret      TEXT REFERENCES secrets (id),
	PRIMARY KEY (run_id, host_seq, step),
	FOREIGN KEY (run_id, host_seq) REFERENCES fleet_run_hosts (run_id, seq) ON DELETE CASCADE
) STRICT;
