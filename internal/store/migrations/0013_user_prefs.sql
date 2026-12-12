-- 0013_user_prefs: per-user preferences (T9.2d; T12, T72).
--
-- One row per user, key and workspace; workspace_id NULL is a global
-- preference. Keys and values are checked by internal/core/prefs, which
-- takes keys from a fixed list, each with its own validator and bound.
-- The first key is "layouts", the user's saved window layouts in one
-- workspace. Rows go with their user or workspace.
CREATE TABLE user_prefs (
	user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	workspace_id TEXT REFERENCES workspaces (id) ON DELETE CASCADE,
	key          TEXT NOT NULL CHECK (length(key) BETWEEN 1 AND 64),
	value        TEXT NOT NULL CHECK (length(value) <= 1048576 AND json_valid(value)),
	updated_at   TEXT NOT NULL
) STRICT;

-- UNIQUE treats NULLs as distinct, so one partial index per kind of row:
-- without the second, an upsert of a global key would add a row on every
-- save.
CREATE UNIQUE INDEX user_prefs_workspace ON user_prefs (user_id, workspace_id, key) WHERE workspace_id IS NOT NULL;
CREATE UNIQUE INDEX user_prefs_global ON user_prefs (user_id, key) WHERE workspace_id IS NULL;
