-- 0030_vnc_credentials: a stored password for a VNC target (R0.12, T138).
--
-- A VNC endpoint may name a credential profile of the new kind 'vnc', which
-- holds a password only: an SSH or BMC password must never be answered over
-- VNC's weak DES exchange. credential_unverified says that an admin allowed
-- the password to be used on a path that does not prove who the server is.
-- The service checks the reference, as it does for settings, and clears both
-- when the address, port or path changes.
ALTER TABLE remote_endpoints ADD COLUMN credential_profile TEXT NOT NULL DEFAULT ''
	CHECK (length(credential_profile) <= 64);
ALTER TABLE remote_endpoints ADD COLUMN credential_unverified INTEGER NOT NULL DEFAULT 0
	CHECK (credential_unverified IN (0, 1));
-- The path the admin approved: 'direct', 'jump:<host id>' or 'ssh'. A jump
-- host set later, by a setting or a move, is another path.
ALTER TABLE remote_endpoints ADD COLUMN credential_path TEXT NOT NULL DEFAULT ''
	CHECK (length(credential_path) <= 80);

DROP TRIGGER credential_profiles_kind_insert;
DROP TRIGGER credential_profiles_kind_update;

CREATE TRIGGER credential_profiles_kind_insert BEFORE INSERT ON credential_profiles
WHEN NEW.kind NOT IN ('ssh', 'bmc', 'vnc') OR (NEW.kind <> 'ssh' AND NEW.secret_type <> 'password')
BEGIN
	SELECT RAISE(ABORT, 'credential profile kind or secret type is not valid');
END;

CREATE TRIGGER credential_profiles_kind_update BEFORE UPDATE OF kind, secret_type ON credential_profiles
WHEN NEW.kind NOT IN ('ssh', 'bmc', 'vnc') OR (NEW.kind <> 'ssh' AND NEW.secret_type <> 'password')
BEGIN
	SELECT RAISE(ABORT, 'credential profile kind or secret type is not valid');
END;
