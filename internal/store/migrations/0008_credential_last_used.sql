-- 0008_credential_last_used: when a credential profile last authenticated
-- a connection (T3.1b). NULL until its first successful use. RFC 3339 UTC.
ALTER TABLE credential_profiles ADD COLUMN last_used_at TEXT;
