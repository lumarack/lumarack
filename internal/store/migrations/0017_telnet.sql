-- 0017_telnet: Telnet targets and the per-workspace Telnet policy (T9.7a;
-- G3, G4, G7, G9, T12, T77).
--
-- telnet_policies holds a workspace admin's choice; no row means off.
CREATE TABLE telnet_policies (
	workspace_id TEXT PRIMARY KEY REFERENCES workspaces (id) ON DELETE CASCADE,
	mode         TEXT NOT NULL CHECK (mode IN ('off', 'on')),
	updated_at   TEXT NOT NULL,
	updated_by   TEXT NOT NULL
) STRICT;

-- telnet_endpoints is one Telnet target of a host, kept apart from
-- endpoints so that no credential path ever sees one (T9.7 Decision 1).
-- The composite key ties a row to a host of its own workspace (T12); rows
-- go with their host. internal/core/telnetx checks the address as
-- inventory does and allows at most 4 per host; the CHECKs here are a
-- backstop.
CREATE TABLE telnet_endpoints (
	id           TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
	workspace_id TEXT NOT NULL,
	host_id      TEXT NOT NULL,
	address      TEXT NOT NULL CHECK (length(address) BETWEEN 1 AND 253),
	port         INTEGER NOT NULL DEFAULT 23 CHECK (port BETWEEN 1 AND 65535),
	created_at   TEXT NOT NULL,
	FOREIGN KEY (workspace_id, host_id) REFERENCES hosts (workspace_id, id) ON DELETE CASCADE
) STRICT;
CREATE INDEX telnet_endpoints_host ON telnet_endpoints (workspace_id, host_id);
