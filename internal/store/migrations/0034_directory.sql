-- 0034_directory: sign-in with LDAP and Active Directory (R0.13, T163 to
-- T170).
--
-- The configuration is one row. config is the checked JSON without the
-- service account's secret, which is in the vault under secret_id, bound to
-- the servers and the account it was entered for. issuer names this
-- configuration in users.external_issuer, so that accounts linked to one
-- that was deleted do not match a later one.
CREATE TABLE directory_config (
	id         INTEGER PRIMARY KEY CHECK (id = 1),
	config     TEXT NOT NULL CHECK (json_valid(config) AND length(config) <= 131072),
	issuer     TEXT NOT NULL CHECK (length(issuer) BETWEEN 1 AND 128),
	secret_id  TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL
) STRICT;

-- The name a user last signed in with, needed to ask again for their password
-- when there is no service account.
CREATE TABLE directory_logins (
	user_id TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
	login   TEXT NOT NULL CHECK (length(login) BETWEEN 1 AND 512)
) STRICT;

-- How a session was opened, and until when the directory must have confirmed
-- its user again (NULL: never needed).
ALTER TABLE sessions ADD COLUMN via TEXT NOT NULL DEFAULT 'password'
	CHECK (via IN ('password', 'oidc', 'directory'));
ALTER TABLE sessions ADD COLUMN recheck_by TEXT;
CREATE INDEX sessions_via ON sessions (via, user_id);
