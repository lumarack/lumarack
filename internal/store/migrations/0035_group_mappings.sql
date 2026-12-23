-- 0035_group_mappings: rights from groups of the directory or of a single
-- sign-on provider (R0.13, T171, T172).
--
-- memberships and folder_grants hold only what was given by hand, and
-- nothing here changes them. What a user may do is read from the views
-- below, which join both.

-- One mapping gives the members of one group one right: a role in a
-- workspace, a role on a folder and below, or instance administration
-- (no workspace). A mapping is made and deleted, never changed.
CREATE TABLE group_mappings (
	id           TEXT PRIMARY KEY,
	provider     TEXT NOT NULL CHECK (length(provider) BETWEEN 1 AND 32),
	-- The issuer the provider had: the same group name at another issuer is
	-- another group.
	issuer       TEXT NOT NULL CHECK (length(issuer) BETWEEN 1 AND 512),
	-- The group's SID or entryUUID, or the exact value of the claim.
	group_key    TEXT NOT NULL CHECK (length(group_key) BETWEEN 1 AND 255),
	group_name   TEXT NOT NULL CHECK (length(group_name) BETWEEN 1 AND 255),
	workspace_id TEXT REFERENCES workspaces (id) ON DELETE CASCADE,
	folder_id    TEXT,
	role         TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer', 'instance_admin')),
	fleet        INTEGER NOT NULL DEFAULT 0 CHECK (fleet IN (0, 1) AND (fleet = 0 OR role = 'operator')),
	created_at   TEXT NOT NULL,
	CHECK ((role = 'instance_admin') = (workspace_id IS NULL)),
	CHECK (folder_id IS NULL OR (workspace_id IS NOT NULL AND role IN ('operator', 'viewer'))),
	FOREIGN KEY (workspace_id, folder_id) REFERENCES folders (workspace_id, id) ON DELETE CASCADE
) STRICT;
CREATE UNIQUE INDEX group_mappings_target
	ON group_mappings (provider, issuer, group_key, ifnull(workspace_id, ''), ifnull(folder_id, ''));
CREATE INDEX group_mappings_workspace ON group_mappings (workspace_id, folder_id);

-- Who is in a mapped group, as the last complete answer of the provider
-- said.
CREATE TABLE group_holders (
	user_id    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	mapping_id TEXT NOT NULL REFERENCES group_mappings (id) ON DELETE CASCADE,
	PRIMARY KEY (user_id, mapping_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX group_holders_mapping ON group_holders (mapping_id);

-- When that answer came.
CREATE TABLE group_checks (
	user_id    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	provider   TEXT NOT NULL,
	checked_at TEXT NOT NULL,
	PRIMARY KEY (user_id, provider)
) STRICT, WITHOUT ROWID;

-- An account that is linked to something else, or to nothing, is in no
-- group of the provider it was linked to.
CREATE TRIGGER users_identity_groups AFTER UPDATE OF external_provider, external_issuer, external_subject ON users
WHEN OLD.external_provider IS NOT NULL AND (NEW.external_provider IS NOT OLD.external_provider
	OR NEW.external_issuer IS NOT OLD.external_issuer OR NEW.external_subject IS NOT OLD.external_subject)
BEGIN
	DELETE FROM group_holders WHERE user_id = OLD.id;
	DELETE FROM group_checks WHERE user_id = OLD.id;
	DELETE FROM directory_logins WHERE user_id = OLD.id;
END;

-- Every folder grant, whoever gave it. One folder may appear twice.
CREATE VIEW effective_grants (workspace_id, user_id, folder_id, role, fleet) AS
	SELECT workspace_id, user_id, folder_id, role, fleet FROM folder_grants
	UNION ALL
	SELECT g.workspace_id, h.user_id, g.folder_id, g.role, g.fleet
	FROM group_holders h JOIN group_mappings g ON g.id = h.mapping_id WHERE g.folder_id IS NOT NULL;

-- The one membership a user has in a workspace: the highest workspace-wide
-- role. A viewer of the whole workspace who also has folder grants is
-- folder-scoped with the base role viewer, which means the same.
CREATE VIEW effective_memberships (user_id, workspace_id, role, fleet, scope) AS
	SELECT user_id, workspace_id,
		CASE top WHEN 3 THEN 'admin' WHEN 2 THEN 'operator' WHEN 1 THEN 'viewer' ELSE iif(base, 'viewer', 'none') END,
		iif(top = 2, fleet, 0),
		CASE WHEN top >= 2 OR (top = 1 AND NOT granted) THEN 'workspace' ELSE 'folders' END
	-- The subqueries read the tables, not a view of both, so that every one
	-- is an index search.
	FROM (SELECT k.user_id, k.workspace_id,
			max(ifnull((SELECT CASE m.role WHEN 'admin' THEN 3 WHEN 'operator' THEN 2 WHEN 'viewer' THEN 1 ELSE 0 END
					FROM memberships m
					WHERE m.user_id = k.user_id AND m.workspace_id = k.workspace_id AND m.scope = 'workspace'), 0),
				ifnull((SELECT max(CASE g.role WHEN 'admin' THEN 3 WHEN 'operator' THEN 2 WHEN 'viewer' THEN 1 ELSE 0 END)
					FROM group_holders h JOIN group_mappings g ON g.id = h.mapping_id
					WHERE h.user_id = k.user_id AND g.workspace_id = k.workspace_id AND g.folder_id IS NULL), 0)) AS top,
			max(ifnull((SELECT m.fleet FROM memberships m
					WHERE m.user_id = k.user_id AND m.workspace_id = k.workspace_id), 0),
				ifnull((SELECT max(g.fleet) FROM group_holders h JOIN group_mappings g ON g.id = h.mapping_id
					WHERE h.user_id = k.user_id AND g.workspace_id = k.workspace_id AND g.folder_id IS NULL), 0)) AS fleet,
			EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = k.user_id AND m.workspace_id = k.workspace_id
				AND m.scope = 'folders' AND m.role = 'viewer') AS base,
			(EXISTS (SELECT 1 FROM folder_grants f WHERE f.user_id = k.user_id AND f.workspace_id = k.workspace_id)
				OR EXISTS (SELECT 1 FROM group_holders h JOIN group_mappings g ON g.id = h.mapping_id
					WHERE h.user_id = k.user_id AND g.workspace_id = k.workspace_id AND g.folder_id IS NOT NULL)) AS granted
		FROM (SELECT user_id, workspace_id FROM memberships
			UNION
			SELECT h.user_id, g.workspace_id FROM group_holders h JOIN group_mappings g ON g.id = h.mapping_id
			WHERE g.workspace_id IS NOT NULL) k);

-- Instance admins, by hand or by a group.
CREATE VIEW effective_instance_admins (user_id) AS
	SELECT id FROM users WHERE instance_admin = 1
	UNION
	SELECT h.user_id FROM group_holders h JOIN group_mappings g ON g.id = h.mapping_id WHERE g.role = 'instance_admin';
