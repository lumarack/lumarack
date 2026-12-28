-- 0050_unproven_keys: a locked key may be stored before anybody typed its
-- passphrase (R0.19, T221). Until it was opened once, nobody knows whether the
-- public half that the file shows is the one of its private half, so it is not
-- handed out for servers.
ALTER TABLE credential_profiles ADD COLUMN key_unproven INTEGER NOT NULL DEFAULT 0
	CHECK (key_unproven IN (0, 1) AND (key_unproven = 0 OR key_locked = 1));
