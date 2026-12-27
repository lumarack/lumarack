-- 0049_locked_keys: a private key may be stored as the file it came in, still
-- locked with its own passphrase (R0.19, T221). The column says so for the
-- lists and before a connection is made; what the stored secret is decides
-- when it is used. The passphrase is stored nowhere.
ALTER TABLE credential_profiles ADD COLUMN key_locked INTEGER NOT NULL DEFAULT 0
	CHECK (key_locked IN (0, 1) AND (key_locked = 0 OR secret_type = 'private_key'));
