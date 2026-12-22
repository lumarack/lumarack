-- 0029_remote_endpoints: VNC and RDP targets of hosts (R0.11; T119, T122).
--
-- They are endpoints of a host to the API, kept in a table of their own, as
-- Telnet targets are, so that endpoints and its CHECK on kind stay as they
-- are and no pin, host key or credential path ever sees one. via says how
-- Lumarack reaches the address: 'network' is through the host's jump host
-- when it has one, else directly; 'ssh' is through the host's own SSH
-- connection, so that the address is as the host sees it. The composite key
-- ties a row to a host of its own workspace (T12); rows go with their host.
CREATE TABLE remote_endpoints (
	id              TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
	workspace_id    TEXT NOT NULL,
	host_id         TEXT NOT NULL,
	kind            TEXT NOT NULL CHECK (kind IN ('vnc', 'rdp')),
	address         TEXT NOT NULL CHECK (length(address) BETWEEN 1 AND 253),
	port            INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
	via             TEXT NOT NULL DEFAULT 'network' CHECK (via IN ('network', 'ssh')),
	username        TEXT NOT NULL DEFAULT '' CHECK (length(username) <= 104),
	domain          TEXT NOT NULL DEFAULT '' CHECK (length(domain) <= 255),
	share_drives    INTEGER NOT NULL DEFAULT 0 CHECK (share_drives IN (0, 1)),
	share_printers  INTEGER NOT NULL DEFAULT 0 CHECK (share_printers IN (0, 1)),
	share_clipboard INTEGER NOT NULL DEFAULT 0 CHECK (share_clipboard IN (0, 1)),
	FOREIGN KEY (workspace_id, host_id) REFERENCES hosts (workspace_id, id) ON DELETE CASCADE
) STRICT;
CREATE INDEX remote_endpoints_host ON remote_endpoints (workspace_id, host_id);
