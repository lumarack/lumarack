-- 0032_assistant_gemini: Gemini becomes a provider of its own (R0.13). A
-- CHECK cannot be changed in place, so the table is made again with its row.
CREATE TABLE assistant_config_new (
	id          INTEGER PRIMARY KEY CHECK (id = 1),
	enabled     INTEGER NOT NULL CHECK (enabled IN (0, 1)),
	provider    TEXT NOT NULL CHECK (provider IN ('claude', 'gemini', 'openai', 'local')),
	base_url    TEXT NOT NULL CHECK (length(base_url) BETWEEN 1 AND 300),
	model       TEXT NOT NULL CHECK (length(model) BETWEEN 1 AND 120),
	secret_id   TEXT NOT NULL DEFAULT '' CHECK (length(secret_id) <= 64),
	daily_limit INTEGER NOT NULL CHECK (daily_limit BETWEEN 1 AND 10000),
	updated_at  TEXT NOT NULL
) STRICT;
INSERT INTO assistant_config_new (id, enabled, provider, base_url, model, secret_id, daily_limit, updated_at)
	SELECT id, enabled, provider, base_url, model, secret_id, daily_limit, updated_at FROM assistant_config;
DROP TABLE assistant_config;
ALTER TABLE assistant_config_new RENAME TO assistant_config;
