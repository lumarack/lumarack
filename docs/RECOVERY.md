# Recovery

What an operator with shell access to the Lumarack server can recover, and what nobody can.

Both commands below work directly on the database in the data directory (`--data-dir`, default `./data`). They never talk to a running server, so only someone who can read the data directory can use them. Run them as the user the server runs as, so that any files they create keep the right owner. On Linux and macOS both refuse to run when the data directory or the database is accessible to other users; fix that with `chmod go-rwx` on both. On Windows there is no such check: restrict the data directory's ACL to the server's account yourself.

Always give the server's `--data-dir`. With the default `./data`, a command run from another directory works on a different (or new) database. Both commands print the database path they used.

## Completing first-run setup from the shell

Until setup is complete, the server only listens on a loopback address. When the server will listen on a network address, complete setup from the shell instead of the web UI:

```
lumarack admin setup --data-dir /var/lib/lumarack
```

With Docker:

```
docker exec -it lumarack lumarack admin setup --data-dir /data
```

(`/data` stands for the data directory the container's server uses.)

The command asks for the first admin's username, password and the vault unseal passphrase. Passwords are typed twice and not shown. It reads them from a terminal only, so they never end up in a pipe or the shell history; without a terminal (for example `docker exec` without `-it`) it refuses. It creates the data directory and the database if they do not exist yet, and refuses if setup is already complete. The audit log records the new admin as `user.create_first_admin` with the actor `cli`.

If the server is already running while you do this, its setup page closes. The vault stays sealed in the server: open the web UI, unseal it with the passphrase you just chose, and log in.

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

## A lost unseal passphrase cannot be recovered

This is by design. The key that encrypts every stored credential (the DEK) is stored only wrapped with the unseal passphrase. Lumarack keeps no other copy, and nobody, including the Lumarack project, can unwrap it without the passphrase.

Without the passphrase every stored credential is lost. Resetting a password does not help: it gives access to Lumarack, not to the vault. The only way forward is a new installation, re-entering the credentials.

To avoid this:

- Keep the unseal passphrase in a password manager or a sealed offline record, separate from the server and from database backups.
- A backup of the database is only useful together with its passphrase. Test that you can unseal a restored copy.
- Lumarack also supports unsealing with a key file. Setting one up as a second unseal method is not available yet; once it is, enable it as a backup and store the key file offline, separately from database backups.
