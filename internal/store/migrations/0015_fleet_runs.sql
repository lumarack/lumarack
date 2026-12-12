-- 0015_fleet_runs: Run Command on many hosts (T9.3b; G4, G11, T73).
--
-- fleet_policies holds a workspace admin's retention choice for runs; no
-- row means the default of 30 days.
CREATE TABLE fleet_policies (
	workspace_id   TEXT PRIMARY KEY REFERENCES workspaces (id) ON DELETE CASCADE,
	retention_days INTEGER NOT NULL CHECK (retention_days BETWEEN 1 AND 365),
	updated_at     TEXT NOT NULL,
	updated_by     TEXT NOT NULL
) STRICT;

-- fleet_runs is one run of one command on many hosts. The command text is
-- kept only as a vault secret bound to the workspace and run
-- (command_secret); command_sha256 and targets_sha256 are the hashes
-- the fleet.run start event carries, so the chain proves what ran. The
-- user is kept by ID without a foreign key: a run outlives its user until
-- its retention ends. A workspace with runs cannot be deleted
-- (org.DeleteWorkspace).
CREATE TABLE fleet_runs (
	id                    TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
	workspace_id          TEXT NOT NULL REFERENCES workspaces (id),
	user_id               TEXT NOT NULL,
	username              TEXT NOT NULL,
	command_secret        TEXT NOT NULL REFERENCES secrets (id),
	command_sha256        TEXT NOT NULL CHECK (length(command_sha256) = 64),
	command_bytes         INTEGER NOT NULL CHECK (command_bytes BETWEEN 1 AND 8192),
	targets_sha256        TEXT NOT NULL CHECK (length(targets_sha256) = 64),
	host_count            INTEGER NOT NULL CHECK (host_count BETWEEN 1 AND 500),
	concurrency           INTEGER NOT NULL CHECK (concurrency BETWEEN 1 AND 32),
	timeout_ms            INTEGER NOT NULL CHECK (timeout_ms BETWEEN 1 AND 1800000),
	confirmed_environment INTEGER NOT NULL CHECK (confirmed_environment IN (0, 1)),
	confirmed_destructive INTEGER NOT NULL CHECK (confirmed_destructive IN (0, 1)),
	rerun_of              TEXT,
	started_at            TEXT NOT NULL,
	ended_at              TEXT,
	status                TEXT NOT NULL CHECK (status IN ('running', 'complete', 'cancelled', 'revoked',
		'interrupted')),
	output_bytes          INTEGER NOT NULL DEFAULT 0 CHECK (output_bytes >= 0)
) STRICT;
CREATE INDEX fleet_runs_workspace ON fleet_runs (workspace_id, started_at);
CREATE INDEX fleet_runs_status ON fleet_runs (status);

-- fleet_run_hosts is one target of a run, in run order. The host and
-- endpoint are kept by ID, with the name and environment copied at the
-- start. Output is an encrypted file under the runs directory, a T8.D3
-- STREAM under its own random key (key_secret, a vault secret bound to the
-- workspace, run and host), so no two streams ever share a key.
-- head_secret is the output's first 4 KiB for the results grid, a vault
-- secret with the same kind of binding. output_sha256 is the SHA-256 of
-- the kept output, which the fleet.run.host event carries too.
CREATE TABLE fleet_run_hosts (
	run_id           TEXT NOT NULL REFERENCES fleet_runs (id) ON DELETE CASCADE,
	seq              INTEGER NOT NULL CHECK (seq BETWEEN 0 AND 499),
	host_id          TEXT NOT NULL,
	host_name        TEXT NOT NULL,
	environment      TEXT NOT NULL,
	endpoint_id      TEXT NOT NULL,
	status           TEXT NOT NULL CHECK (status IN ('pending', 'connecting', 'running', 'done', 'failed',
		'timeout', 'cancelled', 'revoked', 'interrupted')),
	exit_code        INTEGER,
	reason           TEXT NOT NULL DEFAULT '',
	connection_id    TEXT NOT NULL DEFAULT '',
	started_at       TEXT,
	ended_at         TEXT,
	output_bytes     INTEGER NOT NULL DEFAULT 0 CHECK (output_bytes >= 0),
	output_truncated INTEGER NOT NULL DEFAULT 0 CHECK (output_truncated IN (0, 1)),
	output_sha256    TEXT NOT NULL DEFAULT '',
	key_secret       TEXT REFERENCES secrets (id),
	head_secret      TEXT REFERENCES secrets (id),
	PRIMARY KEY (run_id, seq),
	UNIQUE (run_id, host_id)
) STRICT;
