-- 0031_assistant: the AI assistant's instance configuration (R0.12,
-- T149-T153). At most one row; no row means the assistant is off. secret_id
-- names the provider's API key in the vault, bound to this table, or is
-- empty. Questions and answers are not stored.
CREATE TABLE assistant_config (
	id          INTEGER PRIMARY KEY CHECK (id = 1),
	enabled     INTEGER NOT NULL CHECK (enabled IN (0, 1)),
	provider    TEXT NOT NULL CHECK (provider IN ('claude', 'openai', 'local')),
	base_url    TEXT NOT NULL CHECK (length(base_url) BETWEEN 1 AND 300),
	model       TEXT NOT NULL CHECK (length(model) BETWEEN 1 AND 120),
	secret_id   TEXT NOT NULL DEFAULT '' CHECK (length(secret_id) <= 64),
	daily_limit INTEGER NOT NULL CHECK (daily_limit BETWEEN 1 AND 10000),
	updated_at  TEXT NOT NULL
) STRICT;
