-- 0038_vault_recovery_key: a third kind of unseal slot, for the recovery key
-- (R0.15; G2, T7, T191). SQLite cannot change a CHECK, so the table is made
-- again with the same rows; nothing refers to it.
--
-- The key and the recovery slot hold the data key wrapped directly by a
-- random key, so they have no key derivation parameters.
CREATE TABLE vault_keys_new (
	id          TEXT PRIMARY KEY,
	mode        TEXT NOT NULL UNIQUE CHECK (mode IN ('passphrase', 'key', 'recovery')),
	wrapped_dek BLOB NOT NULL,
	kdf_params  TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(kdf_params)),
	CHECK (mode IN ('key', 'recovery') OR kdf_params <> '{}')
) STRICT;
INSERT INTO vault_keys_new (id, mode, wrapped_dek, kdf_params) SELECT id, mode, wrapped_dek, kdf_params FROM vault_keys;
DROP TABLE vault_keys;
ALTER TABLE vault_keys_new RENAME TO vault_keys;
