-- 0026_totp: TOTP two-factor login (T1.8; G1, G3, G4, T95-T99).
--
-- users.totp_secret_ref (0001) names the user's vault secret; a user is
-- enrolled while it is set. totp_last_step is the RFC 6238 time step of the
-- last accepted code: a code of that step or an older one is refused.
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;

-- require_totp: members whose account has a password must have enrolled to
-- act in the workspace (checked by rbac).
ALTER TABLE workspaces ADD COLUMN require_totp INTEGER NOT NULL DEFAULT 0 CHECK (require_totp IN (0, 1));

-- Recovery codes, only as hashes; a used code is deleted.
CREATE TABLE totp_recovery_codes (
	user_id   TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	code_hash TEXT NOT NULL CHECK (length(code_hash) = 64),
	PRIMARY KEY (user_id, code_hash)
) STRICT;

-- A TOTP secret has no other owner, so it goes when its reference does.
-- Deleting ciphertext needs no key: an admin reset works while sealed.
CREATE TRIGGER users_totp_secret_released AFTER UPDATE OF totp_secret_ref ON users
WHEN OLD.totp_secret_ref IS NOT NULL AND OLD.totp_secret_ref IS NOT NEW.totp_secret_ref
BEGIN
	DELETE FROM secrets WHERE id = OLD.totp_secret_ref;
END;

CREATE TRIGGER users_totp_secret_removed AFTER DELETE ON users
WHEN OLD.totp_secret_ref IS NOT NULL
BEGIN
	DELETE FROM secrets WHERE id = OLD.totp_secret_ref;
END;
