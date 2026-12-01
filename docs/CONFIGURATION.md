# Configuration

Lumarack reads its settings from command-line flags, `LUMARACK_` environment variables and an optional YAML file. For each setting the first source that sets it wins: flag, then environment, then file, then the default. At startup the server logs where every non-default setting came from.

## Settings

| File key | Flag | Environment | Default |
| --- | --- | --- | --- |
| `listen` | `--listen` | `LUMARACK_LISTEN` | `127.0.0.1:8443` |
| `data_dir` | `--data-dir` | `LUMARACK_DATA_DIR` | `./data` |
| `allowed_hosts` (list) | `--allowed-hosts` (comma-separated) | `LUMARACK_ALLOWED_HOSTS` (comma-separated) | loopback names for the listen port |
| `log_format` | `--log-format` | `LUMARACK_LOG_FORMAT` | `text` (or `json`) |
| `tls.cert_file` | `--tls-cert-file` | `LUMARACK_TLS_CERT_FILE` | none |
| `tls.key_file` | `--tls-key-file` | `LUMARACK_TLS_KEY_FILE` | none |
| `vault.key_file` | `--vault-key-file` | `LUMARACK_VAULT_KEY_FILE` | none |

The config file is `lumarack.yaml` in the data directory if it exists, or the file named by `--config` / `LUMARACK_CONFIG`, which must exist. Unknown keys are an error. `data_dir` can only be set in a file passed with `--config`.

```yaml
listen: 0.0.0.0:8443
allowed_hosts: [lumarack.example.com:8443]
tls:
  cert_file: /etc/lumarack/cert.pem
  key_file: /etc/lumarack/key.pem
```

The config file holds paths to secrets, never secrets.

## Exposure and TLS

- The server listens on `127.0.0.1` by default. On any other address it refuses to start without `tls.cert_file` and `tls.key_file`, and it needs `allowed_hosts`, the host names (with port) browsers use to reach it.
- With a certificate the server speaks HTTPS only: TLS 1.2 or later, Go's default cipher suites, and `Strict-Transport-Security` for one year. The certificate is read once at startup; restart the server after renewing it.
- The private key file must be readable by the server's user only (`chmod 600`), and the config file must not be writable by other users; otherwise the server refuses to start.
- First-run setup must still happen on a loopback address or with `lumarack admin setup` (see [RECOVERY.md](RECOVERY.md)).

## Unseal key file

`vault.key_file` names a file holding a key-mode unseal key (base64 of 32 bytes). If the vault has a key-mode slot, the server unseals with it at startup and records a `vault.unseal` audit event with the actor `startup`. The server refuses to start if the file is accessible to group or others (`chmod 600`), if the key is wrong, or if the vault has no key-mode slot. Keep the key file off the backup that holds the database.

## Windows crash dumps

On Linux and other Unix systems the server disables core dumps, so a crash cannot write the vault key to disk. On Windows, crash dumps are controlled by Windows Error Reporting, and a `LocalDumps` configuration can write full process memory, including the unsealed vault key. Do not configure `LocalDumps` (under `HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting`) globally or for `lumarack.exe` on a Lumarack host, and keep the dump folder (`%LOCALAPPDATA%\CrashDumps` by default) empty and restricted. The server logs a warning about this at every start on Windows.

On Windows, file modes are not checked; restrict the data directory, the config file and the key files with their ACLs.
