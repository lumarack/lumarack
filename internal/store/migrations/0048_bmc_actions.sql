-- 0048_bmc_actions: whether BMC power actions and virtual media are on for a
-- whole workspace (R0.19, T219). Folders and hosts keep theirs in their
-- settings. Off by default, also for the workspaces that exist.
ALTER TABLE workspaces ADD COLUMN bmc_actions INTEGER NOT NULL DEFAULT 0 CHECK (bmc_actions IN (0, 1));
