-- 0019_vmedia_tokens: tokens of the virtual media image listener (T9.9a;
-- T78). Each row lets one BMC read one library image until it expires or
-- is revoked. Only the SHA-256 of the token is kept, never the token.
-- endpoint_address is the endpoint's address when the token was issued:
-- a token whose endpoint is gone or has another address is revoked.
-- sources are the IP addresses that address resolved to at issue,
-- comma-separated; a fetch must come from one of them. dir, image, size
-- and mtime_ns bind the file served: if it changes, fetches get 410.
CREATE TABLE vmedia_tokens (
	id               TEXT PRIMARY KEY,
	token_hash       BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
	workspace_id     TEXT NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
	endpoint_id      TEXT NOT NULL,
	endpoint_address TEXT NOT NULL CHECK (length(endpoint_address) BETWEEN 1 AND 253),
	sources          TEXT NOT NULL CHECK (length(sources) BETWEEN 2 AND 512),
	dir              TEXT NOT NULL CHECK (length(dir) BETWEEN 1 AND 4096),
	image            TEXT NOT NULL CHECK (length(image) BETWEEN 5 AND 132),
	size             INTEGER NOT NULL CHECK (size > 0),
	mtime_ns         INTEGER NOT NULL,
	created_by       TEXT NOT NULL,
	created_at       TEXT NOT NULL,
	expires_at       TEXT NOT NULL,
	first_fetch_at   TEXT,
	bytes_served     INTEGER NOT NULL DEFAULT 0 CHECK (bytes_served >= 0)
) STRICT;
CREATE INDEX vmedia_tokens_endpoint ON vmedia_tokens (workspace_id, endpoint_id);
