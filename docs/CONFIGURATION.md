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
| `metrics.listen` | `--metrics-listen` | `LUMARACK_METRICS_LISTEN` | none (metrics off) |
| `metrics.token_file` | `--metrics-token-file` | `LUMARACK_METRICS_TOKEN_FILE` | none |
| `audit_export.file` | `--audit-export-file` | `LUMARACK_AUDIT_EXPORT_FILE` | none (`-` is stdout) |
| `audit_export.syslog.address` | `--audit-export-syslog-address` | `LUMARACK_AUDIT_EXPORT_SYSLOG_ADDRESS` | none (syslog off) |
| `audit_export.syslog.transport` | `--audit-export-syslog-transport` | `LUMARACK_AUDIT_EXPORT_SYSLOG_TRANSPORT` | `tls` (or `udp`) |
| `audit_export.syslog.ca_file` | `--audit-export-syslog-ca-file` | `LUMARACK_AUDIT_EXPORT_SYSLOG_CA_FILE` | system roots |
| `audit_export.syslog.server_name` | `--audit-export-syslog-server-name` | `LUMARACK_AUDIT_EXPORT_SYSLOG_SERVER_NAME` | the address's host |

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

## Health and readiness

Both endpoints are unauthenticated, answer `GET` (and `HEAD`) for the app's host names only, never on BMC proxy hosts, and say nothing but this. The vault state is read at most once a second:

| Endpoint | Answer | Use |
| --- | --- | --- |
| `/healthz` | `200 {"status":"ok","vault":"sealed"}` or `"unsealed"`; `503 {"status":"error","vault":"unknown"}` when the database cannot be read | Liveness: restart only on failure. A sealed server is alive, and a restart would not unseal it. |
| `/readyz` | `200 {"status":"ready","vault":"unsealed"}`; `503 {"status":"sealed","vault":"sealed"}` | Readiness: route traffic, or continue a deploy, once an admin has unsealed. |

A vault that has not been set up yet reports `sealed`, so neither endpoint reveals whether setup is complete. `lumarack healthcheck` reads the same settings as the server (flags, environment, config file), asks `/healthz` on the server's own listener (a wildcard address is dialled on loopback) with the first `allowed_hosts` name, verifies TLS against `tls.cert_file`, and exits 0 when healthy, 1 when not. The compose files use it as the container healthcheck.

## Metrics

Off by default. `metrics.listen` turns on a separate plain-HTTP listener that serves only `GET /metrics` in the Prometheus text format. It is never served on the app's listener or on BMC proxy hosts.

```yaml
metrics:
  listen: 0.0.0.0:9464           # a non-loopback address needs a token
  token_file: /run/secrets/metrics_token
```

- Without a token, the address the listener actually binds must be loopback; a name such as `localhost` that resolves elsewhere is refused at startup.
- `metrics.token_file` holds a bearer token of at least 32 printable characters (`openssl rand -hex 32 > metrics_token`). The file must be private to the server's user (mode `0600`). A non-loopback `metrics.listen` without a token is refused at startup; on `127.0.0.1` the token is optional. The listener is plain HTTP: keep it on a private network or a host firewall rule, since the token crosses the wire unencrypted.
- Requests with an `Origin` or `Sec-Fetch-*` header are refused, so a web page cannot read the endpoint; without a token the `Host` must also be a loopback address or `localhost`.
- The metrics: `lumarack_up`, `lumarack_vault_sealed`, `lumarack_audit_head_seq`, per audit export sink `lumarack_audit_export_seq`, `lumarack_audit_export_lag_events`, `lumarack_audit_export_errors_total` and `lumarack_audit_export_last_success_timestamp_seconds`, `lumarack_http_requests_total{side="app"|"bmc"}`, `lumarack_process_start_time_seconds`, `go_goroutines` and `go_memstats_heap_alloc_bytes`. Labels only take the fixed values `sink` = `file`, `stdout`, `syslog` and `side` = `app`, `bmc`: no host name, address, user, workspace or endpoint ever appears.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: lumarack
    authorization:
      credentials_file: /etc/prometheus/lumarack_token
    static_configs:
      - targets: ["lumarack.internal:9464"]
```

Alert on `lumarack_vault_sealed == 1` (an unseal is needed after every restart), on a growing `lumarack_audit_export_lag_events`, and on `rate(lumarack_audit_export_errors_total[15m]) > 0`.

## Audit export

Every audit event can be streamed to a SIEM (Wazuh, Splunk, Elastic, any syslog receiver), to a JSON-lines file, to stdout, or to both a file and syslog. The audit log in the database stays the source of truth: the exporter reads it, so a slow or dead receiver never delays or loses an audit write, and events written while the receiver is down are sent when it is back.

```yaml
audit_export:
  file: /var/log/lumarack/audit.jsonl   # or "-" for stdout
  syslog:
    address: siem.example.com:6514
    transport: tls                      # or udp
    ca_file: /etc/lumarack/siem-ca.pem  # default: system roots
    server_name: siem.example.com       # default: the address's host
```

- **Delivery is at least once, in order.** Each destination has its own cursor (the last exported `seq`) stored in the database after each batch; a new destination starts with the first event, so it receives the whole history. After a crash, the last batch may be sent again: deduplicate on `seq` or `id`. At shutdown each sink gets one last pass of up to 5 s.
- **The file** is created with mode `0600` and opened, appended, synced and closed for every batch (at most once a second), so logrotate's default move-and-create rotation works without a signal (`copytruncate` is not needed). A symbolic link is never followed, and a file that is not a regular file, that group or others can write, that another user owns, or that sits in a directory other users can write (unless sticky and owned by root or the server's user) is refused. On Windows these checks do not apply: restrict the file and its folder with their ACLs. A failed write is cut back, so no half line is left.
- **Syslog** messages are RFC 5424, facility `authpriv`, severity `info` for `success` and `notice` for every other result, `APP-NAME` `lumarack`, `MSGID` `audit`, with the JSON line as the message. Over `tls` they use RFC 5425 octet-counting framing, TLS 1.2 or later, and a verified certificate (there is no option to skip verification); the connection is kept open and redialled after an error. `udp` sends one datagram per event, **in plaintext and without delivery guarantees**: use it only on a trusted segment, for receivers that accept nothing else. TCP has no application acknowledgement either, so a batch accepted by the kernel just before the receiver dies can be lost; where every event must arrive, use the file with an agent.
- **Each line** is one JSON object with exactly these keys: `seq`, `id`, `ts`, `user_id`, `workspace_id`, `target`, `action`, `result`, `details` (an object), `prev_hash`, `hash` and `hash_version` (`lumarack-audit-v1`). Events never hold a password, key, token, cookie or decrypted secret. Usernames typed at a login prompt appear only as keyed hashes; account names, credential profile user names, host and endpoint IDs, and client IP addresses do appear, so treat the export as sensitive (it maps your management network).
- Export settings are operator configuration only, never a web setting, so a compromised admin session cannot redirect or silence the stream. When they change, the next start writes a `server.ops_config` audit event with the new settings (paths and addresses, the SHA-256 of the syslog CA file's contents, never the metrics token).
- **After a restore** (`lumarack admin restore`) the database, its audit chain and its export cursors go back to the backup's state, so new events reuse `seq` numbers that were already exported with other hashes; `verify-export` reports this as `seq exported twice with different hashes`, which is correct. Keep the old export file as evidence and point export at a new file name (or let the SIEM start a new stream): a new destination gets its own cursor and starts from the first event of the restored chain.
- The metrics above show each sink's progress and errors; failures are also logged as `audit export failed; retrying` without event contents.

### Verifying an export

`lumarack audit verify-export [--anchor SEQ:HASH]... FILE` checks an exported file: every hash recomputes, `seq` runs on without gaps from the file's first line, every `prev_hash` is the previous event's `hash`, repeated lines are identical, and each anchor (from an `audit chain head` log line) is in the file with its hash. It keeps one hash per event in memory (about 100 bytes each, so 100 MB for a million events). An off-host export, checked this way, detects an audit log that was truncated or rewritten in the database (T17).

To verify in a SIEM rule instead: `hash` is the lowercase hex SHA-256 of the bytes `lumarack-audit-v1`, followed by each of these fields as an 8-byte big-endian length and its UTF-8 bytes: `seq` (decimal), `id`, `ts`, `user_id`, `workspace_id`, `target`, `action`, `result`, `details`, `prev_hash`. Take `details` as the exact bytes of its value in the line, not re-serialized. The first event has an empty `prev_hash`.

### Wazuh

Point the Wazuh agent on the Lumarack host at the file:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/lumarack/audit.jsonl</location>
</localfile>
```

Rules can then match on `action`, `result` and `user_id` (for example `auth.login` with `result` `failure`, or `vault.unseal`). In a container, mount a host directory for the file (`/var/log/lumarack:/var/log/lumarack`, owned by uid 65532) or use `-` and the Docker logging driver.

## Unseal key file

`vault.key_file` names a file holding a key-mode unseal key (base64 of 32 bytes). If the vault has a key-mode slot, the server unseals with it at startup and records a `vault.unseal` audit event with the actor `startup`. The server refuses to start if the file is accessible to group or others (`chmod 600`), if the key is wrong, or if the vault has no key-mode slot. Keep the key file off the backup that holds the database.

## Terminal recordings

Terminal session recording (T8.D3) is off in every workspace until a workspace admin turns it on in **Recordings**: for terminals on `prod` hosts, or for all terminals in the workspace. Recorded terminals show a **Recording** label. Only output and resizes are recorded, never input. The setting has no config key; it is part of each workspace, and every change is audited as `recording.policy`.

- **Where:** `<data-dir>/recordings/<id>.lrrec`, created `0700`. Each file is encrypted under its own key, which the vault keeps; without the unseal secret, the files reveal nothing.
- **Bounds (fixed):** 32 MiB of recording and 24 hours per terminal, 16 GiB for all recordings, and at least 1 GiB free on the disk. A terminal that must be recorded is refused when recording cannot start, and ends when its recording fails or reaches a limit. It never continues unrecorded.
- **Retention:** per workspace, 1 to 3650 days (default 90). Expired recordings are deleted hourly while the vault is unsealed, audited as `recording.purge`. Recordings are never deleted for space: when the 16 GiB is reached, lower the retention.
- **Who reads them:** workspace admins can read every recording in the workspace, and every user can read their own. Each playback and download is audited as `ssh.recording.read`. The SHA-256 of each file is in its `ssh.recording` end event, and a file that no longer matches is refused as changed.
- **Backups:** database backups hold the recordings' rows and keys but not the files. To keep recordings across a restore, copy `recordings/` along with the database.

## Telnet

Telnet (T9.7) is off in every workspace until a workspace admin turns it on in **Recordings**; only workspace admins add Telnet targets. Telnet is unencrypted, and Lumarack never sends a stored credential over it. The setting has no config key; every change is audited as `telnet.policy`.

A Telnet target is refused when its address, or any address its name resolves to, belongs to Lumarack itself, so that a target cannot reach Lumarack's own listeners from the server's position:

- the server's interface addresses;
- the `listen` and `metrics.listen` addresses (an unspecified address such as `0.0.0.0` adds nothing);
- every `allowed_hosts` entry, the `bmc.domain` and a name under it (panel hosts are usually a wildcard record), resolved on each check, each within 2 s; a name keeps every address it resolved to before, and one that never resolved adds nothing and is logged once as a warning;
- every `trusted_proxies` range, whole;
- in a Docker or Podman container or a Kubernetes pod, the default gateways (the container host). In a host-network container that is the LAN router, which then cannot be a Telnet target.

A wide `trusted_proxies` range (such as `10.0.0.0/8`) refuses every Telnet target in it.

Lumarack cannot learn other addresses that reach it: the container host's LAN address, its other bridge gateways (such as `172.17.0.1` when Lumarack runs on another compose network) and VPN addresses, which all answer on published ports, or a NAT'd public address. List the names clients use in `allowed_hosts`, or keep Lumarack's published ports off the networks Telnet targets live on.

## Windows crash dumps

On Linux and other Unix systems the server disables core dumps, so a crash cannot write the vault key to disk. On Windows, crash dumps are controlled by Windows Error Reporting, and a `LocalDumps` configuration can write full process memory, including the unsealed vault key. Do not configure `LocalDumps` (under `HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting`) globally or for `lumarack.exe` on a Lumarack host, and keep the dump folder (`%LOCALAPPDATA%\CrashDumps` by default) empty and restricted. The server logs a warning about this at every start on Windows.

On Windows, file modes are not checked; restrict the data directory, the config file and the key files with their ACLs.
