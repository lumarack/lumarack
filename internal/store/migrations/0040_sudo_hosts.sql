-- 0040_sudo_hosts: the hosts where the server tools may ask for a sudo
-- password (R0.16; G3, G11, T195). A row is a workspace admin's yes; no row
-- means no. No password is ever stored, here or anywhere else.
CREATE TABLE sudo_hosts (
	host_id      TEXT PRIMARY KEY REFERENCES hosts (id) ON DELETE CASCADE,
	workspace_id TEXT NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
	allowed_at   TEXT NOT NULL,
	allowed_by   TEXT NOT NULL
) STRICT;
CREATE INDEX sudo_hosts_workspace ON sudo_hosts (workspace_id);
