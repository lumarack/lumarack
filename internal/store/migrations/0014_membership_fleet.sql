-- 0014_membership_fleet: the run_fleet grant (T9.3a; G11, T73).
--
-- Admins hold run_fleet by role. An operator holds it only while an
-- admin's grant sets fleet = 1; viewers never do. The CHECK keeps the
-- grant on operators only, so a role change that does not clear it is
-- refused by the database as well as by internal/core/rbac, and a
-- demotion followed by a promotion back to operator never brings an old
-- grant back. Existing rows get 0, which the CHECK accepts.
ALTER TABLE memberships ADD COLUMN fleet INTEGER NOT NULL DEFAULT 0
	CHECK (fleet IN (0, 1) AND (fleet = 0 OR role = 'operator'));
