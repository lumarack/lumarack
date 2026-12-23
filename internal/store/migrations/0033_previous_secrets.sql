-- 0033_previous_secrets: changing a login safely (R0.13, T157-T161).
--
-- revision counts the changes of a profile's user name or secret, so that a
-- change made for all its hosts applies only to the profile the user saw.
ALTER TABLE credential_profiles ADD COLUMN revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1);

-- The login a profile had before its last change, kept encrypted for a
-- limited time so that a wrong change can be undone. It can be restored,
-- never shown. Times are Unix seconds. The vault row is deleted with it by
-- the credential service.
CREATE TABLE credential_previous (
	profile_id   TEXT PRIMARY KEY REFERENCES credential_profiles (id),
	workspace_id TEXT NOT NULL REFERENCES workspaces (id),
	username     TEXT NOT NULL,
	secret_ref   TEXT NOT NULL UNIQUE REFERENCES secrets (id),
	replaced_at  INTEGER NOT NULL,
	expires_at   INTEGER NOT NULL CHECK (expires_at > replaced_at)
) STRICT;
CREATE INDEX credential_previous_expires ON credential_previous (expires_at);

-- A secret still has exactly one owner.
CREATE TRIGGER credential_previous_owned_insert BEFORE INSERT ON credential_previous
WHEN NEW.secret_ref IN (SELECT secret_ref FROM credential_profiles WHERE secret_ref IS NOT NULL)
	OR NEW.secret_ref IN (SELECT totp_secret_ref FROM users WHERE totp_secret_ref IS NOT NULL)
BEGIN
	SELECT RAISE(ABORT, 'secret already has an owner');
END;

-- The key or certificate an endpoint had before its address or port changed.
-- It is shown next to the one the new address offers and never trusted by
-- itself: the pin itself is removed by the move, as before (T44).
CREATE TABLE endpoint_former_pins (
	endpoint_id TEXT PRIMARY KEY REFERENCES endpoints (id) ON DELETE CASCADE,
	fingerprint TEXT NOT NULL CHECK (length(fingerprint) BETWEEN 1 AND 128),
	address     TEXT NOT NULL,
	port        INTEGER NOT NULL,
	removed_at  INTEGER NOT NULL
) STRICT;
