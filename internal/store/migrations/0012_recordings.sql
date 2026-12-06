-- 0012_recordings: terminal session recording (T8.D3; T66, T67).
--
-- recording_policies holds a workspace admin's choice; no row means off,
-- with the default retention.
CREATE TABLE recording_policies (
	workspace_id   TEXT PRIMARY KEY REFERENCES workspaces (id) ON DELETE CASCADE,
	mode           TEXT NOT NULL CHECK (mode IN ('off', 'prod', 'all')),
	retention_days INTEGER NOT NULL CHECK (retention_days BETWEEN 1 AND 3650),
	updated_at     TEXT NOT NULL,
	updated_by     TEXT NOT NULL
) STRICT;

-- recordings is one encrypted .cast file under the recordings directory,
-- named by id. The host, endpoint and user are kept by ID without foreign
-- keys, because a recording outlives them until its retention ends; the
-- name, environment and username are copies from when it started.
-- key_secret is the per-recording key, a vault secret bound to the
-- workspace and recording. audit_seq is the seq of the ssh.recording end
-- event that holds the file's SHA-256. A workspace with recordings cannot
-- be deleted (org.DeleteWorkspace).
CREATE TABLE recordings (
	id            TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
	workspace_id  TEXT NOT NULL REFERENCES workspaces (id),
	user_id       TEXT NOT NULL,
	username      TEXT NOT NULL,
	host_id       TEXT NOT NULL,
	host_name     TEXT NOT NULL,
	environment   TEXT NOT NULL,
	endpoint_id   TEXT NOT NULL,
	connection_id TEXT NOT NULL,
	key_secret    TEXT NOT NULL REFERENCES secrets (id),
	started_at    TEXT NOT NULL,
	ended_at      TEXT,
	status        TEXT NOT NULL CHECK (status IN ('recording', 'complete', 'failed', 'incomplete')),
	end_reason    TEXT NOT NULL DEFAULT '',
	size_bytes    INTEGER NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
	sha256        TEXT NOT NULL DEFAULT '',
	audit_seq     INTEGER
) STRICT;
CREATE INDEX recordings_workspace ON recordings (workspace_id, started_at);
CREATE INDEX recordings_status ON recordings (status);
