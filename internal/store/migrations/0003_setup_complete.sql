-- 0003_setup_complete: first-run setup is recorded as complete in
-- instance_settings (T1.2d). Completion inserts this key in the same
-- transaction as the first admin; the primary key lets only one setup win.
-- Installs that already have a user completed setup under T1.2a.
INSERT INTO instance_settings (key, value)
SELECT 'setup_complete', json_object('migrated', json('true'))
WHERE EXISTS (SELECT 1 FROM users);
