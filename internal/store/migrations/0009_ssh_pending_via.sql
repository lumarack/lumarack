-- 0009_ssh_pending_via: the jump hosts a pending SSH host key was read
-- through (T3.1c), so that an admin confirms it only while the host still
-- uses that chain (T44, T45). A JSON array of "host/endpoint" IDs in dial
-- order, '[]' for a direct read; NULL with no pending key, or for a key
-- stored before this migration, which must be fetched again.
ALTER TABLE ssh_host_keys ADD COLUMN pending_via TEXT CHECK (pending_via IS NULL OR length(pending_via) <= 1024);
