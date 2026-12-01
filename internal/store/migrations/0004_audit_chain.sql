-- 0004_audit_chain: the audit log gets an explicit chain order and a details
-- column (T1.4). Nothing wrote audit_events before this migration, so the
-- table is rebuilt; the guard below aborts the migration if it has rows.
-- The chain is ordered by seq, not rowid, which VACUUM may renumber.

CREATE TEMP TABLE audit_events_must_be_empty (n INTEGER NOT NULL CHECK (n = 0));
INSERT INTO audit_events_must_be_empty (n) SELECT count(*) FROM audit_events;
DROP TABLE audit_events_must_be_empty;

DROP TRIGGER audit_events_no_replace;
DROP TRIGGER audit_events_no_update;
DROP TRIGGER audit_events_no_delete;
DROP TABLE audit_events;

-- Audit rows outlive the users and workspaces they mention, so there are no
-- foreign keys here. The chain hash makes tampering detectable; the triggers
-- stop accidental changes through SQL. A NULL user_id means no user was known.
CREATE TABLE audit_events (
	id           TEXT PRIMARY KEY,
	seq          INTEGER NOT NULL UNIQUE CHECK (seq >= 1),
	ts           TEXT NOT NULL,
	user_id      TEXT CHECK (user_id IS NULL OR user_id <> ''),
	workspace_id TEXT CHECK (workspace_id IS NULL OR workspace_id <> ''),
	target       TEXT NOT NULL,
	action       TEXT NOT NULL,
	result       TEXT NOT NULL,
	details      TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(details)),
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
	WHERE id = NEW.id OR seq = NEW.seq OR hash = NEW.hash OR prev_hash = NEW.prev_hash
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
