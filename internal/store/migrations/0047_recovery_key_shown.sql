-- 0047_recovery_key_shown: whether the recovery key that a new data key made
-- was given to somebody (R0.18; G2, T212). 1 means that it was not: the old one
-- is dead and nobody has the new one, so the page says to make another.
ALTER TABLE vault_rekeys ADD COLUMN recovery_unseen INTEGER NOT NULL DEFAULT 0 CHECK (recovery_unseen IN (0, 1));
