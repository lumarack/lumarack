-- 0002_auth: instance admins, hashed session tokens with lifetimes, and
-- instance-wide settings (T1.2a).

-- Instance admins manage the vault, workspaces and users. Workspace roles
-- (memberships) are unchanged.
ALTER TABLE users ADD COLUMN instance_admin INTEGER NOT NULL DEFAULT 0 CHECK (instance_admin IN (0, 1));

-- No sessions exist before this migration, so the table is rebuilt. The id is
-- the SHA-256 (hex) of the session token; the token itself is never stored.
DROP TABLE sessions;
CREATE TABLE sessions (
	id         TEXT PRIMARY KEY CHECK (length(id) = 64),
	user_id    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	created_at TEXT NOT NULL,
	last_seen  TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	ip         TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_expires ON sessions (expires_at);

CREATE TABLE instance_settings (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL CHECK (json_valid(value))
) STRICT;
