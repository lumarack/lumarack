-- The comment of a profile's SSH key, shown after its public key (R0.10).
-- The stored private key never carries one.
ALTER TABLE credential_profiles ADD COLUMN key_comment TEXT NOT NULL DEFAULT '';
