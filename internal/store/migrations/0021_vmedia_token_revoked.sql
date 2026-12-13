-- 0021_vmedia_token_revoked: a token's revocation, marked on its row before
-- the row is deleted (T9.9b review L3; T78). If the delete or its audit
-- event fails, the mark keeps the token revoked across a restart: startup
-- never serves a marked row and retries its delete. revoke_reason and
-- revoked_by are the reason and user its vmedia.token event records.
ALTER TABLE vmedia_tokens ADD COLUMN revoked_at TEXT;
ALTER TABLE vmedia_tokens ADD COLUMN revoke_reason TEXT NOT NULL DEFAULT '' CHECK (length(revoke_reason) <= 32);
ALTER TABLE vmedia_tokens ADD COLUMN revoked_by TEXT NOT NULL DEFAULT '' CHECK (length(revoked_by) <= 128);
