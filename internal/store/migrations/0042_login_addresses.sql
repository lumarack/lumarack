-- 0042_login_addresses: where a saved password may be sent (R0.17; G1, G7,
-- T211). A row is somebody's yes, given with a fresh proof of who they are:
-- this profile's password may go to this address and port, if the server there
-- proves this key (the fingerprint of its SSH host key or TLS certificate, or
-- "ssh:" and that of the SSH server a VNC connection runs through). "*" and an
-- endpoint is a login typed together with that endpoint, which is dialled
-- directly: the first key an admin confirms for it takes its place.
CREATE TABLE login_addresses (
	workspace_id TEXT NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
	profile_id   TEXT NOT NULL REFERENCES credential_profiles (id) ON DELETE CASCADE,
	address      TEXT NOT NULL CHECK (length(address) BETWEEN 1 AND 255),
	port         INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
	host_key     TEXT NOT NULL CHECK (length(host_key) <= 160),
	endpoint_id  TEXT REFERENCES endpoints (id) ON DELETE CASCADE,
	confirmed_at TEXT NOT NULL,
	confirmed_by TEXT NOT NULL,
	how          TEXT NOT NULL,
	PRIMARY KEY (profile_id, address, port, host_key)
) STRICT;
CREATE INDEX login_addresses_workspace ON login_addresses (workspace_id);

-- One row once the addresses in use before this version were taken over.
CREATE TABLE login_addresses_seeded (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	at TEXT NOT NULL
) STRICT;
