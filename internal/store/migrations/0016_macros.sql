-- 0016_macros: macros and command snippets (T9.5a; G3, G4, G11, T12, T75).
--
-- One row per macro. owner_id is the user of a personal macro and NULL
-- for a macro shared in the workspace. A snippet is a macro without
-- parameters. internal/core/macro checks every field (the body's bytes,
-- lines and characters, the parameters against the placeholders, the
-- shortcut) and the limits; the CHECKs here are a backstop. Rows go with
-- their workspace, and personal rows with their user. updated_by keeps
-- who last changed the row for the change flag; it is cleared when that
-- user is deleted.
CREATE TABLE macros (
	id           TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
	owner_id     TEXT REFERENCES users (id) ON DELETE CASCADE,
	name         TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
	body         TEXT NOT NULL CHECK (length(CAST(body AS BLOB)) BETWEEN 1 AND 4096),
	params       TEXT NOT NULL CHECK (length(params) <= 32768 AND json_valid(params)),
	shortcut     TEXT CHECK (shortcut IS NULL OR (owner_id IS NOT NULL AND length(shortcut) <= 16)),
	revision     INTEGER NOT NULL CHECK (revision >= 1),
	updated_by   TEXT REFERENCES users (id) ON DELETE SET NULL,
	updated_at   TEXT NOT NULL
) STRICT;

-- Names are unique per owner and workspace, ignoring case. UNIQUE treats
-- NULLs as distinct, so shared rows get their own partial index.
CREATE UNIQUE INDEX macros_personal_name ON macros (workspace_id, owner_id, name COLLATE NOCASE) WHERE owner_id IS NOT NULL;
CREATE UNIQUE INDEX macros_shared_name ON macros (workspace_id, name COLLATE NOCASE) WHERE owner_id IS NULL;
-- A user's shortcut opens one of their personal macros in a workspace.
CREATE UNIQUE INDEX macros_personal_shortcut ON macros (workspace_id, owner_id, shortcut) WHERE shortcut IS NOT NULL;
-- The target of macro_revisions' key, so that a revision always names a
-- macro of its own workspace.
CREATE UNIQUE INDEX macros_workspace_id ON macros (workspace_id, id);

-- The previous revisions of each shared macro, at most 10 kept by the
-- service, so that an admin can see what an audited SHA-256 stood for and
-- a member can see what changed since they last sent it. They go with
-- their macro.
CREATE TABLE macro_revisions (
	macro_id     TEXT NOT NULL,
	workspace_id TEXT NOT NULL,
	revision     INTEGER NOT NULL CHECK (revision >= 1),
	name         TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
	body         TEXT NOT NULL CHECK (length(CAST(body AS BLOB)) BETWEEN 1 AND 4096),
	params       TEXT NOT NULL CHECK (length(params) <= 32768 AND json_valid(params)),
	updated_by   TEXT REFERENCES users (id) ON DELETE SET NULL,
	updated_at   TEXT NOT NULL,
	PRIMARY KEY (macro_id, revision),
	FOREIGN KEY (workspace_id, macro_id) REFERENCES macros (workspace_id, id) ON DELETE CASCADE
) STRICT;
