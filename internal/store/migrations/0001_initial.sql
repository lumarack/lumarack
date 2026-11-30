-- 0001_initial: the v1.0 data model from docs/PLAN.md.
-- IDs are UUIDv7 text. Timestamps are RFC 3339 UTC text. JSON columns are validated.
-- Append-only: never edit this file after it is merged; add a new migration.

CREATE TABLE workspaces (
	id    TEXT PRIMARY KEY,
	name  TEXT NOT NULL UNIQUE COLLATE NOCASE,
	color TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE folders (
	id           TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces (id),
	parent_id    TEXT,
	name         TEXT NOT NULL,
	sort_order   INTEGER NOT NULL DEFAULT 0,
	settings     TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(settings)),
	UNIQUE (workspace_id, id),
	FOREIGN KEY (workspace_id, parent_id) REFERENCES folders (workspace_id, id),
	-- Longer cycles are prevented by the org package's move operation.
	CHECK (parent_id IS NULL OR parent_id <> id)
) STRICT;
CREATE INDEX folders_parent ON folders (workspace_id, parent_id);

CREATE TABLE hosts (
	id                TEXT PRIMARY KEY,
	workspace_id      TEXT NOT NULL REFERENCES workspaces (id),
	folder_id         TEXT,
	name              TEXT NOT NULL,
	setting_overrides TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(setting_overrides)),
	notes             TEXT NOT NULL DEFAULT '',
	UNIQUE (workspace_id, id),
	FOREIGN KEY (workspace_id, folder_id) REFERENCES folders (workspace_id, id)
) STRICT;
CREATE INDEX hosts_folder ON hosts (workspace_id, folder_id);

CREATE TABLE endpoints (
	id              TEXT PRIMARY KEY,
	host_id         TEXT NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
	kind            TEXT NOT NULL CHECK (kind IN ('ssh', 'bmc', 'https')),
	address         TEXT NOT NULL,
	port            INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
	driver          TEXT NOT NULL DEFAULT '',
	tls_fingerprint TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX endpoints_host ON endpoints (host_id);

CREATE TABLE tags (
	id           TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces (id),
	key          TEXT NOT NULL,
	value        TEXT NOT NULL,
	UNIQUE (workspace_id, key, value),
	UNIQUE (workspace_id, id)
) STRICT;

-- workspace_id is not in the plan's column list; it lets the composite keys
-- guarantee that a host and its tags belong to the same workspace.
CREATE TABLE host_tags (
	workspace_id TEXT NOT NULL,
	host_id      TEXT NOT NULL,
	tag_id       TEXT NOT NULL,
	PRIMARY KEY (host_id, tag_id),
	FOREIGN KEY (workspace_id, host_id) REFERENCES hosts (workspace_id, id) ON DELETE CASCADE,
	FOREIGN KEY (workspace_id, tag_id) REFERENCES tags (workspace_id, id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;
CREATE INDEX host_tags_tag ON host_tags (workspace_id, tag_id);
CREATE INDEX host_tags_host ON host_tags (workspace_id, host_id);

CREATE TABLE smart_folders (
	id           TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces (id),
	name         TEXT NOT NULL,
	filter       TEXT NOT NULL CHECK (json_valid(filter))
) STRICT;
CREATE INDEX smart_folders_workspace ON smart_folders (workspace_id);

CREATE TABLE secrets (
	id         TEXT PRIMARY KEY,
	ciphertext BLOB NOT NULL,
	nonce      BLOB NOT NULL CHECK (length(nonce) = 12),
	created_at TEXT NOT NULL,
	rotated_at TEXT
) STRICT;

CREATE TABLE credential_profiles (
	id           TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces (id),
	name         TEXT NOT NULL,
	kind         TEXT NOT NULL,
	username     TEXT NOT NULL DEFAULT '',
	secret_ref   TEXT UNIQUE REFERENCES secrets (id),
	UNIQUE (workspace_id, name)
) STRICT;

CREATE TABLE vault_keys (
	id          TEXT PRIMARY KEY,
	mode        TEXT NOT NULL UNIQUE CHECK (mode IN ('passphrase', 'key')),
	wrapped_dek BLOB NOT NULL,
	kdf_params  TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(kdf_params)),
	CHECK (mode = 'key' OR kdf_params <> '{}')
) STRICT;

CREATE TABLE users (
	id                TEXT PRIMARY KEY,
	username          TEXT NOT NULL UNIQUE COLLATE NOCASE,
	password_hash     TEXT NOT NULL DEFAULT '',
	totp_secret_ref   TEXT UNIQUE REFERENCES secrets (id),
	external_provider TEXT,
	external_subject  TEXT,
	UNIQUE (external_provider, external_subject)
) STRICT;

-- A secret has exactly one owner: one credential profile or one user's TOTP.
-- The UNIQUE columns cover sharing within a table; these triggers cover
-- sharing across the two tables.
CREATE TRIGGER credential_profiles_secret_owned_insert BEFORE INSERT ON credential_profiles
WHEN NEW.secret_ref IN (SELECT totp_secret_ref FROM users WHERE totp_secret_ref IS NOT NULL)
BEGIN
	SELECT RAISE(ABORT, 'secret already has an owner');
END;

CREATE TRIGGER credential_profiles_secret_owned_update BEFORE UPDATE OF secret_ref ON credential_profiles
WHEN NEW.secret_ref IN (SELECT totp_secret_ref FROM users WHERE totp_secret_ref IS NOT NULL)
BEGIN
	SELECT RAISE(ABORT, 'secret already has an owner');
END;

CREATE TRIGGER users_totp_secret_owned_insert BEFORE INSERT ON users
WHEN NEW.totp_secret_ref IN (SELECT secret_ref FROM credential_profiles WHERE secret_ref IS NOT NULL)
BEGIN
	SELECT RAISE(ABORT, 'secret already has an owner');
END;

CREATE TRIGGER users_totp_secret_owned_update BEFORE UPDATE OF totp_secret_ref ON users
WHEN NEW.totp_secret_ref IN (SELECT secret_ref FROM credential_profiles WHERE secret_ref IS NOT NULL)
BEGIN
	SELECT RAISE(ABORT, 'secret already has an owner');
END;

CREATE TABLE memberships (
	user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	workspace_id TEXT NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
	role         TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
	PRIMARY KEY (user_id, workspace_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX memberships_workspace ON memberships (workspace_id);

CREATE TABLE sessions (
	id        TEXT PRIMARY KEY,
	user_id   TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	last_seen TEXT NOT NULL,
	ip        TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX sessions_user ON sessions (user_id);

CREATE TABLE redfish_cache (
	endpoint_id TEXT PRIMARY KEY REFERENCES endpoints (id) ON DELETE CASCADE,
	power       TEXT NOT NULL DEFAULT '',
	health      TEXT NOT NULL DEFAULT '',
	sensors     TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(sensors)),
	alerts      TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(alerts)),
	updated_at  TEXT NOT NULL
) STRICT;

CREATE TABLE discovery_runs (
	id           TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces (id),
	cidr         TEXT NOT NULL,
	status       TEXT NOT NULL,
	results      TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(results))
) STRICT;
CREATE INDEX discovery_runs_workspace ON discovery_runs (workspace_id);

-- Audit rows outlive the users and workspaces they mention, so there are no
-- foreign keys here. The chain hash makes tampering detectable; the triggers
-- stop accidental changes through SQL.
CREATE TABLE audit_events (
	id           TEXT PRIMARY KEY,
	ts           TEXT NOT NULL,
	user_id      TEXT,
	workspace_id TEXT,
	target       TEXT NOT NULL,
	action       TEXT NOT NULL,
	result       TEXT NOT NULL,
	-- UNIQUE keeps the chain linear and allows a single genesis row ('').
	prev_hash    TEXT NOT NULL UNIQUE,
	hash         TEXT NOT NULL UNIQUE
) STRICT;
CREATE INDEX audit_events_workspace_ts ON audit_events (workspace_id, ts);

-- INSERT OR REPLACE would delete the old row without firing the DELETE
-- trigger, so a conflicting insert is rejected before conflict resolution.
CREATE TRIGGER audit_events_no_replace BEFORE INSERT ON audit_events
WHEN EXISTS (
	SELECT 1 FROM audit_events
	WHERE id = NEW.id OR hash = NEW.hash OR prev_hash = NEW.prev_hash
)
BEGIN
	SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
BEGIN
	SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
BEGIN
	SELECT RAISE(ABORT, 'audit_events is append-only');
END;
