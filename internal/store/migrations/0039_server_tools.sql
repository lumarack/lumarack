-- 0039_server_tools: the per-workspace policy of the server tools (R0.15; G3,
-- G11, T184, T185): Docker, cron, services and logs of a host.
--
-- It holds a workspace admin's choice; no row means off.
CREATE TABLE server_tools_policies (
	workspace_id TEXT PRIMARY KEY REFERENCES workspaces (id) ON DELETE CASCADE,
	mode         TEXT NOT NULL CHECK (mode IN ('off', 'view', 'change')),
	updated_at   TEXT NOT NULL,
	updated_by   TEXT NOT NULL
) STRICT;
