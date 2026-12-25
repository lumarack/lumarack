-- 0043_alerts: checks that run by themselves, what they found, and the
-- channels their messages go to (R0.17; G1, G3, G4, G7; T202 to T206).

-- When each account last signed in. What runs without its user (alerts,
-- schedules) stops for an account from a directory or sign-in provider that was
-- not used for a while, since nobody tells Lumarack that it was closed there.
CREATE TABLE user_signins (
	user_id TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
	at      TEXT NOT NULL
) STRICT;
INSERT INTO user_signins (user_id, at) SELECT id, strftime('%Y-%m-%dT%H:%M:%S', 'now') || '.000000000Z' FROM users;
CREATE TRIGGER user_signins_session AFTER INSERT ON sessions
BEGIN
	INSERT INTO user_signins (user_id, at) VALUES (NEW.user_id, NEW.created_at)
		ON CONFLICT (user_id) DO UPDATE SET at = excluded.at WHERE excluded.at > at;
END;

-- One row for a workspace whose alerts were ever set up; no row means off.
-- owner_id is the admin on whose behalf the checks run.
CREATE TABLE alert_settings (
	workspace_id  TEXT PRIMARY KEY REFERENCES workspaces (id) ON DELETE CASCADE,
	enabled       INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
	owner_id      TEXT NOT NULL DEFAULT '',
	rules         TEXT NOT NULL CHECK (json_valid(rules) AND length(rules) <= 4096),
	quiet_from    INTEGER NOT NULL DEFAULT -1 CHECK (quiet_from BETWEEN -1 AND 1439),
	quiet_to      INTEGER NOT NULL DEFAULT -1 CHECK (quiet_to BETWEEN -1 AND 1439),
	zone          TEXT NOT NULL DEFAULT 'UTC' CHECK (length(zone) <= 64),
	paused_reason TEXT NOT NULL DEFAULT '',
	paused_since  TEXT,
	last_round_at TEXT,
	summary_at    TEXT,
	updated_at    TEXT NOT NULL
) STRICT;

-- The chosen hosts and folders. A folder counts for every host in it and below,
-- also for those added later.
CREATE TABLE alert_targets (
	workspace_id TEXT NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
	host_id      TEXT UNIQUE REFERENCES hosts (id) ON DELETE CASCADE,
	folder_id    TEXT UNIQUE REFERENCES folders (id) ON DELETE CASCADE,
	added_by     TEXT NOT NULL,
	added_at     TEXT NOT NULL,
	CHECK ((host_id IS NULL) <> (folder_id IS NULL))
) STRICT;
CREATE INDEX alert_targets_workspace ON alert_targets (workspace_id);

-- The last check of each host. results and counters are JSON of
-- internal/core/alerts. stopped is the way to the host (a hash of its
-- addresses, keys and logins) on which a login was refused: nothing is sent
-- there again until it changes.
CREATE TABLE alert_hosts (
	host_id      TEXT PRIMARY KEY REFERENCES hosts (id) ON DELETE CASCADE,
	workspace_id TEXT NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
	checked_at   TEXT,
	ok_at        TEXT,
	reason       TEXT NOT NULL DEFAULT '',
	-- the reason the audit log last named
	told         TEXT NOT NULL DEFAULT '',
	stopped      TEXT NOT NULL DEFAULT '',
	next_at      TEXT NOT NULL,
	slow_at      TEXT,
	results      TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(results)),
	counters     TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(counters))
) STRICT;
CREATE INDEX alert_hosts_workspace ON alert_hosts (workspace_id);

-- Logins that were refused, by profile, revision and user: one account may
-- serve many hosts, and a few refusals lock it.
CREATE TABLE alert_logins (
	workspace_id TEXT NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
	login        TEXT NOT NULL CHECK (length(login) <= 400),
	refused      INTEGER NOT NULL,
	refused_at   TEXT NOT NULL,
	PRIMARY KEY (workspace_id, login)
) STRICT;

CREATE TABLE alert_problems (
	id           TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
	host_id      TEXT NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
	kind         TEXT NOT NULL,
	detail       TEXT NOT NULL CHECK (length(detail) <= 400),
	started_at   TEXT NOT NULL,
	ended_at     TEXT,
	end_reason   TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX alert_problems_open ON alert_problems (workspace_id, ended_at, started_at);
CREATE UNIQUE INDEX alert_problems_one ON alert_problems (host_id, kind) WHERE ended_at IS NULL;

-- Where messages go. config holds no secret; the address of a webhook and the
-- password of a mail server are in the vault under secret_id.
CREATE TABLE notify_channels (
	id            TEXT PRIMARY KEY,
	workspace_id  TEXT NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
	name          TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
	kind          TEXT NOT NULL CHECK (kind IN ('email', 'slack', 'teams', 'webhook')),
	enabled       INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
	config        TEXT NOT NULL CHECK (json_valid(config) AND length(config) <= 65536),
	secret_id     TEXT REFERENCES secrets (id),
	updated_at    TEXT NOT NULL,
	updated_by    TEXT NOT NULL,
	last_ok_at    TEXT,
	last_error    TEXT NOT NULL DEFAULT '',
	last_error_at TEXT
) STRICT;
CREATE INDEX notify_channels_workspace ON notify_channels (workspace_id);

-- Messages that wait to be sent. item is what one line says; several to one
-- channel leave as one message. pair ties the end of a problem to its start.
CREATE TABLE notify_outbox (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	workspace_id TEXT NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
	channel_id   TEXT NOT NULL REFERENCES notify_channels (id) ON DELETE CASCADE,
	item         TEXT NOT NULL CHECK (json_valid(item) AND length(item) <= 4096),
	pair         TEXT NOT NULL DEFAULT '',
	created_at   TEXT NOT NULL,
	not_before   TEXT NOT NULL,
	attempts     INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX notify_outbox_due ON notify_outbox (channel_id, not_before);

-- A channel that goes with its workspace takes its secret along.
CREATE TRIGGER notify_channels_secret AFTER DELETE ON notify_channels WHEN OLD.secret_id IS NOT NULL
BEGIN
	DELETE FROM secrets WHERE id = OLD.secret_id;
END;
