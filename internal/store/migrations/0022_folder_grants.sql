-- 0022_folder_grants: folder-scoped memberships and folder grants (T10.1a;
-- G12, T81, T82).
--
-- A membership gets a scope: 'workspace' (every existing row: the role
-- applies to the whole workspace, as before) or 'folders'. A scoped
-- membership has a base role of 'none' or 'viewer' only, applied to the
-- whole workspace, and zero or more folder grants, each 'viewer' or
-- 'operator' on a folder and everything below it. Grants only ever add
-- access; there are no deny rules and no folder admins. The run_fleet
-- grant (fleet) stays on workspace operators and on operator folder grants
-- only.
--
-- The role CHECK of 0001 cannot be altered in place, so memberships is
-- rebuilt with the same columns, keys and index. Nothing references it
-- before this migration, and every existing row keeps its role and fleet
-- with scope 'workspace'.
CREATE TABLE memberships_new (
	user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	workspace_id TEXT NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
	role         TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer', 'none')),
	fleet        INTEGER NOT NULL DEFAULT 0
		CHECK (fleet IN (0, 1) AND (fleet = 0 OR role = 'operator')),
	scope        TEXT NOT NULL DEFAULT 'workspace' CHECK (scope IN ('workspace', 'folders')),
	PRIMARY KEY (user_id, workspace_id),
	-- A workspace-wide membership has a real role; a scoped one has 'none'
	-- or 'viewer' as its base and never admin or operator workspace-wide.
	CHECK ((scope = 'workspace' AND role IN ('admin', 'operator', 'viewer'))
		OR (scope = 'folders' AND role IN ('none', 'viewer')))
) STRICT, WITHOUT ROWID;
INSERT INTO memberships_new (user_id, workspace_id, role, fleet, scope)
	SELECT user_id, workspace_id, role, fleet, 'workspace' FROM memberships;
DROP TABLE memberships;
ALTER TABLE memberships_new RENAME TO memberships;
CREATE INDEX memberships_workspace ON memberships (workspace_id);

-- folder_grants: role on folder_id and its subtree for a scoped member.
-- The composite keys keep a grant inside its membership's workspace: a
-- grant on another workspace's folder is refused by the database. Deleting
-- the membership or the folder deletes its grants.
CREATE TABLE folder_grants (
	workspace_id TEXT NOT NULL,
	user_id      TEXT NOT NULL,
	folder_id    TEXT NOT NULL,
	role         TEXT NOT NULL CHECK (role IN ('viewer', 'operator')),
	fleet        INTEGER NOT NULL DEFAULT 0
		CHECK (fleet IN (0, 1) AND (fleet = 0 OR role = 'operator')),
	PRIMARY KEY (workspace_id, user_id, folder_id),
	FOREIGN KEY (user_id, workspace_id) REFERENCES memberships (user_id, workspace_id) ON DELETE CASCADE,
	FOREIGN KEY (workspace_id, folder_id) REFERENCES folders (workspace_id, id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;
CREATE INDEX folder_grants_folder ON folder_grants (workspace_id, folder_id);
CREATE INDEX folder_grants_member ON folder_grants (user_id, workspace_id);

-- Grants belong to scoped memberships only. internal/core/rbac deletes a
-- membership's grants in the same transaction as a change to workspace
-- scope; these triggers make the database refuse the states that rbac
-- never writes, so that a grant can never sit unused on a workspace-wide
-- membership and come back when the scope changes again.
CREATE TRIGGER folder_grants_scoped_insert BEFORE INSERT ON folder_grants
WHEN (SELECT scope FROM memberships WHERE user_id = NEW.user_id AND workspace_id = NEW.workspace_id) IS NOT 'folders'
BEGIN
	SELECT RAISE(ABORT, 'folder grants need a folder-scoped membership');
END;
CREATE TRIGGER folder_grants_scoped_update BEFORE UPDATE ON folder_grants
WHEN (SELECT scope FROM memberships WHERE user_id = NEW.user_id AND workspace_id = NEW.workspace_id) IS NOT 'folders'
BEGIN
	SELECT RAISE(ABORT, 'folder grants need a folder-scoped membership');
END;
CREATE TRIGGER memberships_scope_with_grants BEFORE UPDATE OF scope ON memberships
WHEN NEW.scope <> 'folders' AND EXISTS (
	SELECT 1 FROM folder_grants WHERE user_id = OLD.user_id AND workspace_id = OLD.workspace_id)
BEGIN
	SELECT RAISE(ABORT, 'delete the folder grants before changing the scope');
END;
