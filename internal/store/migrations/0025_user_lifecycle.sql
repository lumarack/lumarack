-- 0025_user_lifecycle: user disable and external identities (T10.3a; G1, G3,
-- G4, T2, T4, T86, T88).
--
-- disabled: an instance admin turned the account off. Disabling ends every
-- session of the user in the same transaction; password and single sign-on
-- logins are refused and any remaining session stops authenticating.
--
-- external_issuer: the issuer URL of the identity provider that
-- external_provider named when the identity was linked. A login is matched
-- by (external_provider, external_subject) and refused if the provider's
-- configured issuer is no longer this one, so re-pointing a provider ID at
-- another IdP never reattaches old subjects (T10.3 decision 3).
ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1));
ALTER TABLE users ADD COLUMN external_issuer TEXT;

-- An external identity is all three columns or none of them.
CREATE TRIGGER users_external_identity_insert BEFORE INSERT ON users
WHEN NOT ((NEW.external_provider IS NULL AND NEW.external_subject IS NULL AND NEW.external_issuer IS NULL)
	OR (NEW.external_provider IS NOT NULL AND NEW.external_subject IS NOT NULL AND NEW.external_issuer IS NOT NULL))
BEGIN
	SELECT RAISE(ABORT, 'external identity is incomplete');
END;

CREATE TRIGGER users_external_identity_update
BEFORE UPDATE OF external_provider, external_subject, external_issuer ON users
WHEN NOT ((NEW.external_provider IS NULL AND NEW.external_subject IS NULL AND NEW.external_issuer IS NULL)
	OR (NEW.external_provider IS NOT NULL AND NEW.external_subject IS NOT NULL AND NEW.external_issuer IS NOT NULL))
BEGIN
	SELECT RAISE(ABORT, 'external identity is incomplete');
END;
