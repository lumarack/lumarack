-- 0041_assistant_providers: several AI providers at once (R0.16, T149-T153,
-- T201). What was set up moves over as the default one. Its key stays where it
-- is in the vault: it is bound to the provider and the address, which do not
-- change, so nobody has to enter it again.
CREATE TABLE assistant_providers (
	id          TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
	name        TEXT NOT NULL COLLATE NOCASE UNIQUE CHECK (length(name) BETWEEN 1 AND 60),
	enabled     INTEGER NOT NULL CHECK (enabled IN (0, 1)),
	is_default  INTEGER NOT NULL CHECK (is_default IN (0, 1)),
	provider    TEXT NOT NULL CHECK (provider IN ('claude', 'gemini', 'openai', 'local')),
	base_url    TEXT NOT NULL CHECK (length(base_url) BETWEEN 1 AND 300),
	model       TEXT NOT NULL CHECK (length(model) BETWEEN 1 AND 120),
	secret_id   TEXT NOT NULL DEFAULT '' CHECK (length(secret_id) <= 64),
	daily_limit INTEGER NOT NULL CHECK (daily_limit BETWEEN 1 AND 10000),
	updated_at  TEXT NOT NULL
) STRICT;
CREATE UNIQUE INDEX assistant_providers_default ON assistant_providers (is_default) WHERE is_default = 1;
INSERT INTO assistant_providers (id, name, enabled, is_default, provider, base_url, model, secret_id, daily_limit, updated_at)
	SELECT lower(hex(randomblob(16))),
		CASE provider WHEN 'claude' THEN 'Claude' WHEN 'gemini' THEN 'Gemini' WHEN 'local' THEN 'Local model' ELSE 'OpenAI-compatible' END,
		enabled, 1, provider, base_url, model, secret_id, daily_limit, updated_at
	FROM assistant_config;
DROP TABLE assistant_config;
