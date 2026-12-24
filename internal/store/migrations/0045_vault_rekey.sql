-- 0045_vault_rekey: how often the vault got a new data key (R0.17; A3, G2,
-- T212). No row means never. A program that still holds an older data key, such
-- as a backup command that ran at the same time, sees that it is out of date.
CREATE TABLE vault_rekeys (
	id    INTEGER PRIMARY KEY CHECK (id = 1),
	epoch INTEGER NOT NULL CHECK (epoch > 0),
	at    TEXT NOT NULL
) STRICT;
