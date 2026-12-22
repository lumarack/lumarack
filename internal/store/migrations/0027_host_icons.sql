-- 0027_host_icons: host icons (R0.10, T109).
--
-- icon is the user's choice and detected_icon what an SSH server's version
-- banner suggested; both are names from a fixed list in internal/core/
-- inventory, or empty. The banner itself is never stored.
ALTER TABLE hosts ADD COLUMN icon TEXT NOT NULL DEFAULT '' CHECK (length(icon) <= 32);
ALTER TABLE hosts ADD COLUMN detected_icon TEXT NOT NULL DEFAULT '' CHECK (length(detected_icon) <= 32);
