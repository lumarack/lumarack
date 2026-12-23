-- 0036_experimental_login: the switch for a BMC driver that no real card
-- has been tried with (R0.13, T173). Off for every endpoint until someone who
-- may manage credentials turns it on; the service turns it off again when the
-- address, port or driver changes.
ALTER TABLE endpoints ADD COLUMN experimental_login INTEGER NOT NULL DEFAULT 0 CHECK (experimental_login IN (0, 1));
