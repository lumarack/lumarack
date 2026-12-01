-- 0005_password_change_required: an account whose password was reset by
-- `lumarack admin reset-password` (T1.6) must choose a new password before
-- it can do anything else.
ALTER TABLE users ADD COLUMN password_change_required INTEGER NOT NULL DEFAULT 0
	CHECK (password_change_required IN (0, 1));
