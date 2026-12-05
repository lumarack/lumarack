# Configuration

Lumarack reads its settings from command-line flags, `LUMARACK_` environment variables and an optional YAML file. For each setting the first source that sets it wins: flag, then environment, then file, then the default. At startup the server logs where every non-default setting came from.

To install with Docker Compose, start with [INSTALL.md](INSTALL.md); its compose files set these as `LUMARACK_` variables.

## Settings

| File key | Flag | Environment | Default |
| --- | --- | --- | --- |
| `listen` | `--listen` | `LUMARACK_LISTEN` | `127.0.0.1:8443` |
| `data_dir` | `--data-dir` | `LUMARACK_DATA_DIR` | `./data` |
| `allowed_hosts` (list) | `--allowed-hosts` (comma-separated) | `LUMARACK_ALLOWED_HOSTS` (comma-separated) | loopback names for the listen port |
| `trusted_proxies` (list) | `--trusted-proxies` (comma-separated) | `LUMARACK_TRUSTED_PROXIES` (comma-separated) | none |
| `log_format` | `--log-format` | `LUMARACK_LOG_FORMAT` | `text` (or `json`) |
| `tls.cert_file` | `--tls-cert-file` | `LUMARACK_TLS_CERT_FILE` | none |
| `tls.key_file` | `--tls-key-file` | `LUMARACK_TLS_KEY_FILE` | none |
| `vault.key_file` | `--vault-key-file` | `LUMARACK_VAULT_KEY_FILE` | none |
| `bmc.domain` | `--bmc-domain` | `LUMARACK_BMC_DOMAIN` | none (BMC proxy off) |
| `bmc.tls.cert_file` | `--bmc-tls-cert-file` | `LUMARACK_BMC_TLS_CERT_FILE` | none |
| `bmc.tls.key_file` | `--bmc-tls-key-file` | `LUMARACK_BMC_TLS_KEY_FILE` | none |
| `redfish.interval` | `--redfish-interval` | `LUMARACK_REDFISH_INTERVAL` | `5m` |

The config file is `lumarack.yaml` in the data directory if it exists, or the file named by `--config` / `LUMARACK_CONFIG`, which must exist. Unknown keys are an error. `data_dir` can only be set in a file passed with `--config`.

```yaml
listen: 0.0.0.0:8443
allowed_hosts: [lumarack.example.com:8443]
# trusted_proxies: [10.0.0.2]   # instead of tls, behind a TLS-terminating proxy
tls:
  cert_file: /etc/lumarack/cert.pem
  key_file: /etc/lumarack/key.pem
```

The config file holds paths to secrets, never secrets.

## Exposure and TLS

- The server listens on `127.0.0.1` by default. On any other address it refuses to start unless it serves TLS itself (`tls.cert_file` and `tls.key_file`) or sits behind a reverse proxy listed in `trusted_proxies`. It also needs `allowed_hosts`, the host names browsers use to reach it.
- With a certificate the server speaks HTTPS only: TLS 1.2 or later, Go's default cipher suites, and `Strict-Transport-Security` for one year. The certificate is read once at startup; restart the server after renewing it.
- The private key file must be readable by the server's user only (`chmod 600`) and owned by that user or root, and the config file must not be writable by other users and must be owned by the server's user or root; otherwise the server refuses to start. The same owner rule applies to `vault.key_file` and to key files given to `lumarack admin` (Unix).
- First-run setup in the browser works on a loopback address, or on any address with TLS or a trusted proxy; the setup token printed on the server console is always required. `lumarack admin setup` works everywhere (see [RECOVERY.md](RECOVERY.md)).

### Origins and host names

State-changing requests must carry an `Origin` that matches an allowed host exactly: scheme, host and port. With TLS or a trusted proxy the scheme is `https`; plain `http` is accepted only on a loopback listen address without either. An `allowed_hosts` entry without a port means the scheme's default port (443 for `https`), so `lumarack.example.com` matches `https://lumarack.example.com`, and `lumarack.example.com:8443` matches only port 8443. The same entries decide which `Host` header values the server answers for.

## Reverse proxies

`trusted_proxies` lists the IP addresses or CIDR ranges of reverse proxies in front of Lumarack, for example `[127.0.0.1, 10.0.0.0/24]`. List the proxies only, never client networks. A range covering every address (`0.0.0.0/0`, `::/0`) is refused, and the server warns at startup about IPv4 ranges wider than `/8` and IPv6 ranges wider than `/32`.

Setting it allows plain HTTP on a non-loopback address, on the assumption that the proxy terminates TLS; the browser must reach the proxy over `https`. Without its own TLS, the server then answers only connections from the listed proxies and from loopback; anyone else gets `403` and no page. The hop from the proxy to Lumarack is still plain HTTP, so keep it on loopback or a network only the proxy can reach, and bind `listen` to that interface.

Only requests whose connection comes from a listed address may set:

- the client address, with `X-Forwarded-For`: the server reads the list from the right, skips trusted proxies and takes the first other address. If an entry it reads is not a plain IP address (no ports, brackets or names), the connection's address is used; entries further left were written by the client and are not read. The client address keys login throttling and appears as `ip` in audit events.
- the scheme, with `X-Forwarded-Proto`: exactly one `https` or `http`. When it says `https`, the server sends `Strict-Transport-Security`.

From any other address these headers are ignored. `X-Forwarded-Host` and `Forwarded` are never read: the proxy must pass the original `Host` header (nginx: `proxy_set_header Host $host;`), and that `Host` must be in `allowed_hosts`. The proxy should replace, not append to, any `X-Forwarded-For` it receives from clients, or at least append the client's address last.

A complete nginx example, and the rules any proxy must follow (WebSockets, streaming, cookies), are in [INSTALL.md](INSTALL.md#path-3-behind-an-existing-reverse-proxy).

## BMC proxy

BMC and HTTPS panels open on their own host names, `<endpoint-id>.<bmc.domain>`, never on the app's. Set `bmc.domain` to turn the proxy on:

```yaml
bmc:
  domain: bmc.example.com        # panels at <endpoint-id>.bmc.example.com
  tls:                           # optional: a certificate for *.bmc.example.com
    cert_file: /etc/lumarack/bmc-wildcard.pem
    key_file: /etc/lumarack/bmc-wildcard-key.pem
```

- `bmc.domain` is a DNS name with at least two labels and an optional port (`bmc.example.com:8443`). Without a port it means the scheme's default, as in `allowed_hosts`. It must not equal or contain any of the `allowed_hosts` names; a sibling such as `lumarack.example.com` next to `bmc.example.com` is fine. Do not add BMC names to `allowed_hosts`.
- The proxy hosts are served on the same listener as the app. Create a wildcard DNS record, `*.bmc.example.com`, that points at Lumarack (or at its reverse proxy).
- **Certificate:** with its own TLS, the server serves the `bmc.tls` certificate for names under `bmc.domain` and `tls.cert_file` for the rest. Without `bmc.tls`, `tls.cert_file` must cover `*.bmc.example.com` too. Either way the server refuses to start if the certificate used for BMC names does not cover them. The `bmc.tls` key file has the same permission rules as `tls.key_file`.
- **Behind a reverse proxy:** the proxy must also serve `*.bmc.example.com` with a wildcard certificate and pass the original `Host` header for those names. It must never set a cookie whose `Domain` covers the BMC names ([why](INSTALL.md#why-bmc-names-must-not-share-cookies-with-the-app)).
- **Getting the certificate:** a private CA, ACME DNS-01 or an existing reverse proxy; see [INSTALL.md](INSTALL.md#choose-a-certificate-path).
- **Development:** on a loopback listener without TLS or a trusted proxy, `bmc.domain` must end in `.localhost` (for example `bmc.localhost`), which browsers resolve to loopback.

Without `bmc.domain`, opening a panel answers that the BMC proxy is not configured.

## Redfish collector

The server reads power state, health, temperatures, fans and alerts from every BMC endpoint through Redfish, in the background, and keeps them in memory. The web UI reads only that cache and never makes a BMC query happen.

```yaml
redfish:
  interval: 5m   # 1m to 24h; 0 turns the collector off
```

- `redfish.interval` is a Go duration (`90s`, `5m`, `1h30m`) from `1m` to `24h`, or `0` to turn the collector off. Each endpoint is polled about once per interval, ± 10 %.
- An endpoint is polled only when its certificate pin is confirmed, with no changed certificate pending, and its host resolves a BMC credential profile. The collector never confirms a first certificate.
- It polls only while the vault is unsealed. After a start or an unseal, the first polls are spread over the first minute, and every status reads `unknown` until then. Sealing, or stopping the server, clears the cache.
- Each poll uses HTTP Basic over the pinned connection, at most 32 requests, and opens no Redfish session. A BMC that refuses the credential (`auth_failed`) is retried once an hour, or once per interval if longer, until it succeeds or the profile, its secret or the endpoint changes, which starts the schedule afresh. That is at most 24 failed logins a day per BMC; set the BMC's lockout policy accordingly, or fix the profile. Other failures back off to at most an hour, and a BMC without Redfish is retried every 6 hours.
- When the server stops, it waits up to a minute for polls in flight.
- At most 16 endpoints are polled at once. A changed collection state of an endpoint writes a `redfish.collect` audit event; single polls write none.

## Unseal key file

`vault.key_file` names a file holding a key-mode unseal key (base64 of 32 bytes). If the vault has a key-mode slot, the server unseals with it at startup and records a `vault.unseal` audit event with the actor `startup`. The server refuses to start if the file is accessible to group or others (`chmod 600`), if the key is wrong, or if the vault has no key-mode slot. Keep the key file off the backup that holds the database.

## Windows crash dumps

On Linux and other Unix systems the server disables core dumps, so a crash cannot write the vault key to disk. On Windows, crash dumps are controlled by Windows Error Reporting, and a `LocalDumps` configuration can write full process memory, including the unsealed vault key. Do not configure `LocalDumps` (under `HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting`) globally or for `lumarack.exe` on a Lumarack host, and keep the dump folder (`%LOCALAPPDATA%\CrashDumps` by default) empty and restricted. The server logs a warning about this at every start on Windows.

On Windows, file modes are not checked; restrict the data directory, the config file and the key files with their ACLs.
