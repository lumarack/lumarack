-- 0020_vmedia_token_slot: the virtual media slot a token was issued for
-- (T9.9b; T78, T79), as "<system>/<slot>", so an eject revokes the slot's
-- tokens even when the BMC does not echo the image URL back. Rows from
-- before have none.
ALTER TABLE vmedia_tokens ADD COLUMN slot TEXT NOT NULL DEFAULT '' CHECK (length(slot) <= 129);
