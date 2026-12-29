# Recovery

What an operator with shell access to the Lumarack server can recover, and what nobody can.

The commands below work directly on the database in the data directory: `--data-dir`, otherwise `LUMARACK_DATA_DIR`, otherwise `data_dir` in the config file `LUMARACK_CONFIG` names, otherwise `./data`, as the server finds it. A data directory from the environment or the config file must be an absolute path, since a relative one would resolve against your shell's directory rather than the server's. Ctrl+C at a password prompt restores the terminal before exiting. They never talk to a running server, so only someone who can read the data directory can use them. Run them as the user the server runs as, so that any files they create keep the right owner. On Linux and macOS they refuse to run when the data directory, the database, the `backups` directory or a file in it is accessible to other users; fix that with `chmod go-rwx`. On Windows there is no such check: restrict the data directory's ACL to the server's account yourself.

Give the server's `--data-dir` unless the same `LUMARACK_DATA_DIR` or `LUMARACK_CONFIG` is set in your shell. With the default `./data`, a command run from another directory works on a different (or new) database. The commands print the database path they used. `restore` always needs `--data-dir`.

## Completing first-run setup from the shell

Off a loopback address the server refuses plain HTTP, but with TLS or a trusted proxy the setup page is reachable over the network before setup is complete, protected by the one-time setup token. When the server listens on a network address, complete setup from the shell instead of the web UI:

```
lumarack admin setup --data-dir /var/lib/lumarack
```

With Docker:

```
docker exec -it lumarack lumarack admin setup --data-dir /data
```

(`/data` is the data directory in the container from [INSTALL.md](INSTALL.md). The image sets `LUMARACK_DATA_DIR=/data`, which admin commands read; the examples pass `--data-dir` anyway to be explicit. [INSTALL.md](INSTALL.md#backups-in-a-container) also shows backups and restores with Docker.)

The command asks for the first admin's username, password and the vault unseal passphrase. Passwords are typed twice and not shown. It reads them from a terminal only, so they never end up in a pipe or the shell history; without a terminal (for example `docker exec` without `-it`) it refuses. It creates the data directory and the database if they do not exist yet, and refuses if setup is already complete. The audit log records the new admin as `user.create_first_admin` with the actor `cli`.

If the server is already running while you do this, its setup page closes. The vault stays sealed in the server: open the web UI, log in, and unseal the vault with the passphrase you just chose.

## Resetting a password

An admin who has lost their password, or every admin being locked out, is fixed from the shell:

```
lumarack admin reset-password --data-dir /var/lib/lumarack admin
```

The command prints a one-time password once, on standard output. Lumarack never writes it to a log or a file; if you redirect the output, it warns, and you should delete that copy once the password has been changed. At the same moment every session of that user ends. The vault can be sealed or unsealed; the server can be running or stopped.

The user then logs in with the one-time password. Lumarack allows nothing but choosing a new password until they do; the new password replaces the one-time password, which stops working. Until then the one-time password stays valid, so hand it over through a channel you trust and have it used right away.

The reset is recorded in the audit log as `user.password_reset` with the actor `cli`. A reset of an unknown or invalid username is recorded as a failure.

Notes:

- A user locked out by too many wrong passwords is unlocked automatically within 15 minutes. The lockout lives in the server's memory; a reset does not clear it.
- If the database is busy, the command fails with a message saying so. Run it again.

## A lost authenticator (two-factor login)

A user with two-factor login who lost their device signs in with one of their recovery codes, then turns two-factor login off with another code and sets it up again. Without a recovery code, an instance admin resets it with **Reset 2FA** under Administration, Users and sign-in. For the last admin, run on the server, as the server's user:

```
lumarack admin reset-totp --data-dir /var/lib/lumarack admin
```

It removes the second factor and the recovery codes and ends the user's sessions; the password stays (use `reset-password` if that is lost too). It works while the vault is sealed and is audited.

While the vault is sealed, authenticator codes cannot be checked. A recovery code still works, and an instance admin can unseal the vault from the second login step with the unseal passphrase.

## Backing up the database

```
lumarack admin backup --data-dir /var/lib/lumarack
lumarack admin backup --data-dir /var/lib/lumarack --out /secure/place/lumarack.db
```

The command writes a consistent copy of the live database with SQLite's `VACUUM INTO`. The server can keep running and the vault can be sealed. Without `--out` the copy goes to `DATA_DIR/backups/lumarack-<UTC time>-v<schema>.db`; with `--out` the file must not exist yet, and the command never overwrites one. The file is created with mode `0600` and the `backups` directory with `0700`; the command refuses a `backups` directory that group or others can write. The copy is written to `<file>.partial` and gets its final name only when it is complete, so a failed or interrupted backup never leaves a file under a backup name (a stale `.partial` in `backups` is deleted after an hour). Each backup, and each failed attempt, is recorded in the audit log as `backup.create` with the actor `cli`, its file name, size and SHA-256; a copy written with `--out` is marked `location: custom`.

Instance admins can also create a backup in the web UI (**Administration**, **Backups**) or in the web API (`POST /api/admin/backups` with `{"kind": "db"}`). The server names the file and writes it to `DATA_DIR/backups`, one backup at a time and at most one a minute; the API lists backups by name, size and time and never serves a `.db` file over HTTP. Copy it off the server yourself.

**Every upgrade backs up first.** When a new version has a database migration to run, the server (and `lumarack admin setup` or `reset-password`) first writes `DATA_DIR/backups/pre-migrate-v<from>-to-v<to>-<UTC time>.db`, and only then migrates. If that backup fails, for example because the disk is full, nothing is migrated: the server does not start and says why. Free space in `DATA_DIR/backups` or move old backups away, then start again. There is no option to skip it. The newest three pre-migration backups are kept; older ones are deleted after a successful migration. Manual backups are never deleted automatically.

A plain backup holds what the database holds: the vault key only wrapped by the unseal passphrase, key file or recovery key, password and session hashes, the inventory and the audit log. Without the passphrase or key file it reveals no stored credential, but keep it as private as the database itself.

**Restoring a plain backup:** stop the server, move `DATA_DIR/lumarack.db` away (and any `lumarack.db-wal` and `lumarack.db-shm` beside it), copy the backup to `DATA_DIR/lumarack.db` with mode `0600`, owned by the server's user, and start the server. Unseal with the passphrase or key file that was in use when the backup was taken. Sessions in the backup are still valid until they expire; to end them all, reset the affected passwords.

### Encrypted backup

```
lumarack admin backup --encrypted --data-dir /var/lib/lumarack
lumarack admin backup --encrypted --data-dir /var/lib/lumarack --key-file /secure/vault.key --out /secure/place/lumarack.lrbk
```

An encrypted backup (`.lrbk`) is portable: it holds the whole database without sessions, sealed under a separate **export passphrase**, and carries the vault key inside, so it restores on another server without the unseal passphrase or key file. The command asks for the export passphrase twice (16 to 1,024 bytes; it must differ from the unseal passphrase), then for the unseal passphrase, unless `--key-file` is given. Names, modes, `--out` and auditing work as for a plain backup. Instance admins can also create one in the web API with `{"kind": "encrypted", "passphrase": "…", "confirm": {"password": "…"}}` while the vault is unsealed (`confirm` proves who you are, with `code` for two-factor login or `passphrase` in the desktop app; it can be left out for 5 minutes after a confirmation in the same session; an account that confirms at its sign-in provider does so in the web app), and download `.lrbk` files from it; `.db` files are never served. **Without the export passphrase an encrypted backup cannot be restored.** Keep the passphrase apart from the file.

**Restoring an encrypted backup:**

```
lumarack admin restore --data-dir /var/lib/lumarack-restored lumarack.lrbk
lumarack admin restore --data-dir /var/lib/lumarack-restored --key-file /secure/new-vault.key lumarack.lrbk
lumarack admin restore --data-dir /var/lib/lumarack-restored --keep-unseal lumarack.lrbk
```

Restore works offline and never replaces a database. `--data-dir` is required and must be a new directory or an empty one. A new directory is created with mode `0700`, and its parent must exist. A link, a directory of another user, or one that other users can access is refused. Nothing else is opened apart from the backup file. On Windows, modes do not apply: create the directory first with an ACL that only the server's account can read. It asks for the export passphrase, then for a **new unseal passphrase** twice (12 to 1,024 bytes, different from the export passphrase). With `--key-file` it also adds a key slot for that key file, and the passphrase may be left empty to unseal with the key file only. With `--keep-unseal` the backup's own unseal passphrase and key file stay valid. The plaintext is decrypted into a `0600` temporary file in the new directory and used only once the whole file has authenticated. It is then checked: SQLite's integrity check, a schema version no newer than this binary's, and one credential secret decrypting. It gets its new unseal slots, loses all sessions, and gets a `backup.restore` audit event recording the backup's ID, creation time, audit head (`seq:hash`) and file SHA-256. Only then does it get its name, `lumarack.db`. Any failure leaves the directory as it was, including Ctrl+C, a stop or a closed terminal while decrypting. A wrong passphrase and any damage give the same message, "wrong passphrase or damaged file". Failures are not audited, because there is no database yet to record them in.

Then start the server with `--data-dir` set to the new directory (it migrates an older backup to the current schema, taking a pre-migration backup first) and unseal it. `lumarack audit verify` passes and shows `backup.restore`. An audit anchor published by the old server after the backup was taken reports truncation on the restored server. That is expected: the `backup.restore` event records the head the backup ended at. A backup whose own audit chain was already broken is restored as it is, with a warning, and the event records `backup_chain: broken`. Whoever knows an export passphrase can make a backup that restores, so restore only backups from a source you trust.

After such a restore no schedule runs and no alert check is made until somebody turns them on again: the first server may still do both. Owners resume their schedules, and a workspace admin takes over the alerts. If you copy the plain database file to a second server instead, pause them yourself, or both servers run them.

## The vault's recovery key

The recovery key is optional. An instance admin creates it under **Administration**, **Vault**, with the vault unsealed and the current passphrase. It looks like `LRK1-7K2M-…`, 14 groups of four letters and digits, and is shown **once**: print it, or save it and move the file away from this computer.

- **What it does:** it unseals the vault instead of the passphrase, and lets you set a new passphrase. It works on this vault only, beside the passphrase, the system keychain and a key file.
- **Who has it:** whoever holds the key **and** a copy of the database can read every stored credential. Keep it offline, apart from the server and its backups, for example in a safe.
- **Typing it:** upper and lower case, spaces and dashes do not matter, and O and 0 or I, L and 1 count as the same. A typing error is noticed and does not count as a wrong attempt; a wrong key does, as a wrong passphrase would.
- **Replacing or revoking** it needs the current passphrase. The old key stops working at once on this database, but still opens copies and plain backups made while it was valid.

**If you lost the passphrase and have the key:** sign in, choose **Use the recovery key** where Lumarack asks for the passphrase, and set a new passphrase when it offers to. With two-factor login, the second step of the sign-in takes the key as well. If the vault is open, for example through the system keychain, use **Administration**, **Vault**, **I lost the passphrase**.

An encrypted backup that is restored with a new passphrase has no recovery key: create one again. With `--keep-unseal` the old one stays valid.

## A forgotten passphrase of an SSH key

A key stored with **Ask for the passphrase once per start** is still locked with its own passphrase, also in backups and after a new data key. Neither the vault's passphrase nor the recovery key opens it, and Lumarack cannot show or reset it. Install another key on the servers with a login that still works, for example with **Install SSH key…** and a password, and replace the stored key under **Credential profiles**. Five wrong passphrases in a minute make Lumarack wait a minute; nothing is locked for good.

## Changing the unseal passphrase

**Administration**, **Vault** changes it with the current one, or with the recovery key. Hosts, stored credentials and sessions stay as they are, and the system keychain, key files and the recovery key keep working. **Backups made before still need the old passphrase**, so keep it as long as you keep them. If the old passphrase became known to someone, a copy of the database they already have can still be opened with it: change the stored passwords on your devices, too.

## A new data key

Changing the passphrase or revoking the recovery key does not change the key that encrypts the stored passwords. If an old passphrase, recovery key or key file may be in the wrong hands, make a **new data key**: **Administration**, **Vault**, **Make a new data key**. It needs the current passphrase.

- Lumarack first makes a backup, then encrypts everything stored again in one step. If anything fails, nothing has changed.
- If you had a recovery key, it stops working and you get a new one, shown once. With many stored passwords this can take longer than half a minute: leave the page open. If the new key never reached the page, the Vault page says so; make another one there.
- The passphrase stays the same; key file and system keychain go on working. If their key cannot be read, Lumarack asks whether to give it up.
- **What it cannot do:** a copy of the database that somebody made before, and every old backup, still opens with the old secrets and still holds the old passwords. If somebody may have such a copy, change the passwords on your devices, too.
- Delete the backup from before, and older ones, once everything works. Keep the old secrets as long as you keep old backups.

## A lost unseal passphrase without a recovery key cannot be recovered

This is by design. The key that encrypts every stored credential (the DEK) is stored only wrapped, by the unseal passphrase and by the other ways to unseal that you set up. Lumarack keeps no other copy, and nobody, including the Lumarack project, can unwrap it without one of them.

Without the passphrase, a recovery key, a key file or an unlocked system keychain, every stored credential is lost. Resetting a password does not help: it gives access to Lumarack, not to the vault. The only way forward is a new installation, re-entering the credentials.

To avoid this:

- Create a [recovery key](#the-vaults-recovery-key) and keep it offline.
- Keep the unseal passphrase in a password manager or a sealed offline record, separate from the server and from database backups.
- A backup of the database is only useful together with its passphrase. Test that you can unseal a restored copy.
- Lumarack also supports unsealing with a key file. On the server, a key-file slot can today only be added with `lumarack admin restore --key-file` (see [Encrypted backup](#encrypted-backup)). If you add one, store the key file offline, separately from database backups.
