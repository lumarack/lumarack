-- 0051_rdp_certs: the certificates of RDP targets opened inside Lumarack
-- (R0.20A; G7, T44, T227). The pinned slot holds the one a workspace admin
-- confirmed: no login goes to the server until it shows exactly that
-- certificate. The pending slot holds the last other one a connection saw,
-- whose key the server proved in the handshake, for an admin to confirm.
-- Fingerprints are SHA-256 of the certificate's DER, in hex.
CREATE TABLE rdp_certs (
	endpoint_id         TEXT PRIMARY KEY REFERENCES remote_endpoints (id) ON DELETE CASCADE,
	workspace_id        TEXT NOT NULL,
	pinned_fingerprint  TEXT CHECK (length(pinned_fingerprint) = 64),
	pinned_cert         BLOB CHECK (pinned_cert IS NULL OR length(pinned_cert) BETWEEN 1 AND 16384),
	pinned_at           TEXT,
	pinned_by           TEXT,
	pending_fingerprint TEXT CHECK (length(pending_fingerprint) = 64),
	pending_cert        BLOB CHECK (pending_cert IS NULL OR length(pending_cert) BETWEEN 1 AND 16384),
	observed_at         TEXT,
	observed_by         TEXT,
	CHECK ((pinned_cert IS NULL) = (pinned_fingerprint IS NULL) AND (pinned_cert IS NULL) = (pinned_at IS NULL)
		AND (pinned_cert IS NULL) = (pinned_by IS NULL)),
	CHECK ((pending_cert IS NULL) = (pending_fingerprint IS NULL) AND (pending_cert IS NULL) = (observed_at IS NULL)
		AND (pending_cert IS NULL) = (observed_by IS NULL))
) STRICT;

-- Another address, port or way there is another server: what was confirmed
-- for the old one goes (T44), as tls_pins_endpoint_moved does for a BMC.
CREATE TRIGGER rdp_certs_endpoint_moved AFTER UPDATE OF address, port, via ON remote_endpoints
WHEN OLD.address IS NOT NEW.address OR OLD.port IS NOT NEW.port OR OLD.via IS NOT NEW.via
BEGIN
	DELETE FROM rdp_certs WHERE endpoint_id = NEW.id;
END;
