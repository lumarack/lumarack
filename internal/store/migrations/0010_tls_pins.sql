-- 0010_tls_pins: TLS certificate pins per BMC and HTTPS endpoint (T4.1b;
-- G7, T29, T31, T44). The pinned slot holds the certificate a workspace
-- admin confirmed; no request, and so no credential, goes to the endpoint
-- until its key matches. The pending slot holds the last certificate a
-- connection saw that did not match, for an admin to confirm; only a
-- certificate whose key the peer proved in the handshake is stored.
-- Fingerprints are SHA-256 of the leaf's SubjectPublicKeyInfo
-- ("SHA256:…"); certificates are the leaf's DER. *_tls is the negotiated
-- version and suite ("TLS 1.2 TLS_ECDHE_…"). endpoints.tls_fingerprint
-- stays unused: this table is the only source of truth.
CREATE TABLE tls_pins (
	endpoint_id         TEXT PRIMARY KEY REFERENCES endpoints(id) ON DELETE CASCADE,
	pinned_fingerprint  TEXT CHECK (length(pinned_fingerprint) BETWEEN 1 AND 128),
	pinned_cert         BLOB CHECK (pinned_cert IS NULL OR length(pinned_cert) BETWEEN 1 AND 16384),
	pinned_profile      TEXT CHECK (pinned_profile IN ('modern', 'legacy')),
	pinned_tls          TEXT CHECK (length(pinned_tls) <= 128),
	pinned_at           TEXT,
	pinned_by           TEXT,
	pending_fingerprint TEXT CHECK (length(pending_fingerprint) BETWEEN 1 AND 128),
	pending_cert        BLOB CHECK (pending_cert IS NULL OR length(pending_cert) BETWEEN 1 AND 16384),
	pending_profile     TEXT CHECK (pending_profile IN ('modern', 'legacy')),
	pending_tls         TEXT CHECK (length(pending_tls) <= 128),
	observed_at         TEXT,
	observed_by         TEXT,
	CHECK ((pinned_cert IS NULL) = (pinned_fingerprint IS NULL) AND (pinned_cert IS NULL) = (pinned_profile IS NULL)
		AND (pinned_cert IS NULL) = (pinned_tls IS NULL) AND (pinned_cert IS NULL) = (pinned_at IS NULL)
		AND (pinned_cert IS NULL) = (pinned_by IS NULL)),
	CHECK ((pending_cert IS NULL) = (pending_fingerprint IS NULL) AND (pending_cert IS NULL) = (pending_profile IS NULL)
		AND (pending_cert IS NULL) = (pending_tls IS NULL) AND (pending_cert IS NULL) = (observed_at IS NULL)
		AND (pending_cert IS NULL) = (observed_by IS NULL))
) STRICT;

-- A changed address or port is another device: its pins go, so it needs a
-- confirmed first pin again (T44), as ssh_host_keys_endpoint_moved does
-- for SSH.
CREATE TRIGGER tls_pins_endpoint_moved AFTER UPDATE OF address, port ON endpoints
WHEN OLD.address IS NOT NEW.address OR OLD.port IS NOT NEW.port
BEGIN
	DELETE FROM tls_pins WHERE endpoint_id = NEW.id;
END;
