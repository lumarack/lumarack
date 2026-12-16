-- 0023_runbooks: YAML runbooks, their revisions and attached files (T10.2a;
-- G1, G3, G4, G7, G9, G11, G12, T12, T13, T75, T83, T84, T85).
--
-- A runbook is shared in its workspace: every member with view reads it,
-- only workspace admins write it (checked by the API's router through
-- rbac.Authorize). internal/core/runbook parses and checks every field
-- (the closed schema, the limits, the secret-looking guard); the CHECKs
-- here are a backstop. body is the YAML text as saved; name is the name
-- inside it, kept to make it unique. manifest_sha256 covers the body and
-- every attached file's name and SHA-256, so that a change to a file is a
-- change to the runbook. Rows go with their workspace; updated_by is
-- cleared when that user is deleted.
CREATE TABLE runbooks (
	id              TEXT PRIMARY KEY,
	workspace_id    TEXT NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
	name            TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
	revision        INTEGER NOT NULL CHECK (revision >= 1),
	body            TEXT NOT NULL CHECK (length(CAST(body AS BLOB)) BETWEEN 1 AND 65536),
	body_sha256     TEXT NOT NULL CHECK (length(body_sha256) = 64),
	manifest_sha256 TEXT NOT NULL CHECK (length(manifest_sha256) = 64),
	updated_by      TEXT REFERENCES users (id) ON DELETE SET NULL,
	updated_at      TEXT NOT NULL
) STRICT;

-- Names are unique per workspace, ignoring case.
CREATE UNIQUE INDEX runbooks_name ON runbooks (workspace_id, name COLLATE NOCASE);
-- The target of the child tables' keys, so that a revision or a file always
-- names a runbook of its own workspace (T12).
CREATE UNIQUE INDEX runbooks_workspace_id ON runbooks (workspace_id, id);

-- The superseded revisions of each runbook: the newest 20 are kept by the
-- service (T10.2b adds the ones a run references). They go with their
-- runbook.
CREATE TABLE runbook_revisions (
	runbook_id      TEXT NOT NULL,
	workspace_id    TEXT NOT NULL,
	revision        INTEGER NOT NULL CHECK (revision >= 1),
	name            TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
	body            TEXT NOT NULL CHECK (length(CAST(body AS BLOB)) BETWEEN 1 AND 65536),
	body_sha256     TEXT NOT NULL CHECK (length(body_sha256) = 64),
	manifest_sha256 TEXT NOT NULL CHECK (length(manifest_sha256) = 64),
	updated_by      TEXT REFERENCES users (id) ON DELETE SET NULL,
	updated_at      TEXT NOT NULL,
	PRIMARY KEY (runbook_id, revision),
	FOREIGN KEY (workspace_id, runbook_id) REFERENCES runbooks (workspace_id, id) ON DELETE CASCADE
) STRICT;

-- The files a runbook's copy steps send, stored with the revision they
-- belong to. content is kept for the runbook's current revision only; a
-- superseded revision keeps each file's name, size and SHA-256, so that its
-- manifest can still be explained, without keeping up to 4 MiB per revision.
CREATE TABLE runbook_files (
	runbook_id   TEXT NOT NULL,
	workspace_id TEXT NOT NULL,
	revision     INTEGER NOT NULL CHECK (revision >= 1),
	name         TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
	size         INTEGER NOT NULL CHECK (size BETWEEN 0 AND 1048576),
	sha256       TEXT NOT NULL CHECK (length(sha256) = 64),
	content      BLOB CHECK (content IS NULL OR length(content) = size),
	PRIMARY KEY (runbook_id, revision, name),
	FOREIGN KEY (workspace_id, runbook_id) REFERENCES runbooks (workspace_id, id) ON DELETE CASCADE
) STRICT;
