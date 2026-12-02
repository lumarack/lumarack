-- 0007_ssh_host_keys: SSH host keys per endpoint (T3.1a; G7, T32, T44).
-- The pinned slot holds the key a workspace admin confirmed; no credential
-- is sent to an endpoint until it matches. The pending slot holds the last
-- key a connection saw that did not match, for an admin to confirm. Keys
-- are in SSH wire format; fingerprints are SHA-256 ("SHA256:…").
CREATE TABLE ssh_host_keys (
	endpoint_id         TEXT PRIMARY KEY REFERENCES endpoints(id) ON DELETE CASCADE,
	pinned_type         TEXT CHECK (pinned_type IN ('ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa')),
	pinned_key          BLOB CHECK (pinned_key IS NULL OR length(pinned_key) BETWEEN 1 AND 16384),
	pinned_fingerprint  TEXT CHECK (length(pinned_fingerprint) <= 128),
	pinned_at           TEXT,
	pinned_by           TEXT,
	pending_type        TEXT CHECK (pending_type IN ('ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa')),
	pending_key         BLOB CHECK (pending_key IS NULL OR length(pending_key) BETWEEN 1 AND 16384),
	pending_fingerprint TEXT CHECK (length(pending_fingerprint) <= 128),
	observed_at         TEXT,
	observed_by         TEXT,
	CHECK ((pinned_key IS NULL) = (pinned_type IS NULL) AND (pinned_key IS NULL) = (pinned_fingerprint IS NULL)
		AND (pinned_key IS NULL) = (pinned_at IS NULL) AND (pinned_key IS NULL) = (pinned_by IS NULL)),
	CHECK ((pending_key IS NULL) = (pending_type IS NULL) AND (pending_key IS NULL) = (pending_fingerprint IS NULL)
		AND (pending_key IS NULL) = (observed_at IS NULL) AND (pending_key IS NULL) = (observed_by IS NULL))
) STRICT;

-- A changed address or port is another device: its keys go, so it needs a
-- confirmed first pin again (T44). This backs up the inventory service,
-- which clears tls_fingerprint in the same case (T2.2a).
CREATE TRIGGER ssh_host_keys_endpoint_moved AFTER UPDATE OF address, port ON endpoints
WHEN OLD.address IS NOT NEW.address OR OLD.port IS NOT NEW.port
BEGIN
	DELETE FROM ssh_host_keys WHERE endpoint_id = NEW.id;
END;
