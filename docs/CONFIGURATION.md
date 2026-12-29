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
| `virtual_media.listen` | `--virtual-media-listen` | `LUMARACK_VIRTUAL_MEDIA_LISTEN` | none (built-in image serving off) |
| `virtual_media.dirs` (list) | `--virtual-media-dirs` (comma-separated) | `LUMARACK_VIRTUAL_MEDIA_DIRS` (comma-separated) | none |
| `virtual_media.public_host` | `--virtual-media-public-host` | `LUMARACK_VIRTUAL_MEDIA_PUBLIC_HOST` | none |
| `virtual_media.tls_cert_file` | `--virtual-media-tls-cert-file` | `LUMARACK_VIRTUAL_MEDIA_TLS_CERT_FILE` | none |
| `virtual_media.tls_key_file` | `--virtual-media-tls-key-file` | `LUMARACK_VIRTUAL_MEDIA_TLS_KEY_FILE` | none |
| `virtual_media.allow_http` | `--virtual-media-allow-http` | `LUMARACK_VIRTUAL_MEDIA_ALLOW_HTTP` | `false` |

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
- The metrics: `lumarack_up`, `lumarack_vault_sealed`, `lumarack_audit_head_seq`, per audit export sink `lumarack_audit_export_seq`, `lumarack_audit_export_lag_events`, `lumarack_audit_export_errors_total` and `lumarack_audit_export_last_success_timestamp_seconds`, `lumarack_http_requests_total{side="app"|"bmc"}`, `lumarack_process_start_time_seconds`, `go_goroutines`, `go_memstats_heap_alloc_bytes` and, when the virtual media listener is on, `lumarack_vmedia_refused_total{reason=...}` (requests the image listener refused). Labels only take the fixed values `sink` = `file`, `stdout`, `syslog`, `side` = `app`, `bmc` and `reason` = `method`, `path`, `source`, `token`, `expired`, `range`, `gone`, `busy`: no host name, address, user, workspace or endpoint ever appears.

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

A JSON file downloaded from the audit page holds one workspace, or what a filter matched, so its `seq` has gaps. Check it with `lumarack audit verify-export --partial FILE`: every event's hash, their order and the links between neighbours are checked, and the events left out in between are counted. It cannot tell an event that was left out from one that was deleted; only a check of the whole log can. An anchor whose event is not in the file is named, and not checked.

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

Terminal session recording (T8.D3) is off in every workspace until a workspace admin turns it on in **Workspace settings**: for terminals on `prod` hosts, or for all terminals in the workspace. Recorded terminals show a **Recording** label. Only output and resizes are recorded, never input. The setting has no config key; it is part of each workspace, and every change is audited as `recording.policy`.

- **Where:** `<data-dir>/recordings/<id>.lrrec`, created `0700`. Each file is encrypted under its own key, which the vault keeps; without the unseal secret, the files reveal nothing.
- **Bounds (fixed):** 32 MiB of recording and 24 hours per terminal, 16 GiB for all recordings, and at least 1 GiB free on the disk. A terminal that must be recorded is refused when recording cannot start, and ends when its recording fails or reaches a limit. It never continues unrecorded.
- **Retention:** per workspace, 1 to 3650 days (default 90). Expired recordings are deleted hourly while the vault is unsealed, audited as `recording.purge`. Recordings are never deleted for space: when the 16 GiB is reached, lower the retention.
- **What is in them:** what appeared on the screen, which includes commands as you typed them, but not a password typed at a hidden prompt.
- **As text:** **Download as text** gives the output without colours and control sequences; **Download** gives the original for a player. Instance admins see the folder on the page, and the desktop app can open it.
- **Who reads them:** workspace admins can read every recording in the workspace, and every user can read their own. Each playback and download is audited as `ssh.recording.read`. The SHA-256 of each file is in its `ssh.recording` end event, and a file that no longer matches is refused as changed.
- **Backups:** database backups hold the recordings' rows and keys but not the files. To keep recordings across a restore, copy `recordings/` along with the database.

## Server tools

A **host page** holds everything about one host in the full window: Overview, Terminal, Files, Docker, Services, Logs, Cron, Updates, Security check and BMC. Open it from the host's menu (**Open host page**), its details, the **Tools** menu, the toolbar of its terminal, or the command palette. Several can be open at once, and the **+** after the last one opens another. Terminals and files opened there are ordinary tabs of the window: they stay connected when you change the section, the host or go back to **All hosts**. The smaller **Server tools** pane beside a terminal is still there. A double click on a host opens its terminal, as before.

- **Off until a workspace admin turns it on** in **Workspace settings**, for viewing only or also for changes. Admins and operators may use it, folder members on the hosts they may connect to; viewers may not, because logs and cron jobs can hold secrets. What you may not do is shown, switched off, with the reason.
- **It uses the host's saved login.** If the login is root, or `sudo` works without a password for every command, everything works at once. Otherwise see [Sudo](#sudo). Lumarack finds out with `sudo -n true`; for a user without any sudo rights this leaves a line in the host's log.
- **Overview:** processor, memory, disks, running time and the busiest processes, read once when the page opens and once for each **Refresh**. **Needs attention** lists failed services, failed cron jobs, disks from 85 % on, waiting security updates and a needed restart, and names what it could not check. Hardware comes from the last known Redfish state, with its age. This is separate from **host statistics**, the bar under a terminal that asks the host every 5 seconds: turning one on or off does not change the other.
- **Docker:** containers with their state, image and ports, their logs, and start, stop and restart. The login needs to be in the `docker` group, root, or to have sudo. Nothing is deleted or created, and environment variables are not shown. Rootless Docker and Podman are not supported yet.
- **Services:** state, search, failed ones, and start, stop, restart, enable and disable. Before you stop something your connection may depend on, such as SSH or the network, Lumarack warns you.
- **Logs:** the systemd journal (all of it, the kernel, SSH logins, cron, or one service) by level, time and text; plain text files below `/var/log`; and the logs of containers. Compressed and binary files are not shown; links, and files with a second name, are not followed. Of a file the last megabyte is read, and a search looks through the last 20. **Follow** asks every 3 seconds, and stops after 30 minutes or when nobody used the page for 10; nothing stays running on the host.
- **Cron:** your login's own jobs, each with a sentence that says when it runs, the next five times in the server's time zone, and warnings about common mistakes. A job can have a name, which is kept in the crontab as a line `# Name: …` above it. **Last run** comes from the journal. Cron records that a job started, but on most systems not how it ended; Lumarack then says so. (On Debian and Ubuntu, `EXTRA_OPTS="-L 5"` in `/etc/default/cron` makes cron record failures.) You see the old and the new line before saving. If the crontab was changed elsewhere meanwhile, nothing is written. The content before the last change is kept on the host in `~/.lumarack-crontab.previous`, so you can also bring it back without Lumarack: `crontab ~/.lumarack-crontab.previous`. The system's jobs in `/etc/crontab` and `/etc/cron.d` are shown only.
- **On prod hosts** every change asks you to type the host's name. Each change is in the audit log twice, before and after it runs; opened logs are recorded by name, never with their content.

- **Side by side:** two hosts next to each other in the same section, for example Services or Logs; a change of the section changes both. Each keeps its own sudo, its own dialogs and its own confirmations, and every question names its host. Terminal and Files can open one tab with a pane for each host. It needs a window at least 1090 pixels wide; a narrower one shows one of them.
- **Tables** sort by a column when you click its name; a second click turns the order around.
- **Power** (at the top of the page, also under a narrow window's menu) restarts the server or shuts it down. It is always there; if you may not use it, it says why. Both need root and the usual confirmation. Before a shutdown Lumarack warns you when it knows no BMC for the host, because then nobody can switch the server on again from here.

### Sudo

Some things need root: changing services, installing updates, reading protected logs. For a login whose `sudo` wants a password, **Lumarack always asks you for it**. It never stores the password, neither in the vault nor on disk, and never tries the host's saved login instead.

- **Off for every host** until a workspace admin allows it, on the host's page or under **Workspace settings**. Allow it only where everyone who may connect is meant to work as root.
- **For five minutes:** the server keeps the password in memory for you, this sign-in and this host only. The page shows the time that is left. It is forgotten before that when you choose **Turn off**, close the host page or go to another view, sign out or lock, when the vault is sealed, and when the host's address, key or login, or your rights change. Moving between open host pages keeps it; an open lock marks the hosts where sudo is on.
- **Only for the fixed actions of the host page.** Terminals, runbooks, Run command and schedules never get it.
- **Wrong passwords:** after two for one host, Lumarack tries no other for 15 minutes, so that the host does not lock the account. Where the host counts failures itself (`pam_faillock`), it stops after the first, since sudo counts one wrong entry twice. `sudo` in a terminal still works.
- **What it needs on the host:** `sudo` for all commands. A rule for single commands is not enough, and with `Defaults requiretty` it does not work. The host's own log shows each command that ran through sudo.
- Turning it on and off, refused passwords and every change as root are in the audit log.

### Updates

| System | Tool | What you choose |
| --- | --- | --- |
| Debian, Ubuntu | apt | single updates; security updates are marked |
| Fedora, Red Hat, Rocky, Alma and others with dnf | dnf 4 or 5 | single updates; security updates are marked where the distribution names them |
| openSUSE Leap, SUSE | zypper | patches; security patches are marked |
| openSUSE Tumbleweed | zypper dup | everything or nothing |
| Arch and its relatives | pacman | everything or nothing; Arch does not say which updates are for security |

Other package managers, and the old `yum` of version 7 systems, are named as not supported.

- Looking needs no root, except the plan with pacman and zypper. **Look for new updates**, installing and restarting do. On Arch, looking never touches the system's own package list, since a new list without the update can break the system.
- Before an installation you see every package it updates, adds or removes. Removing one needs a tick of its own. The host works the list out again and starts only if it is the same.
- The installation runs on the host as the systemd unit `lumarack-update.service`, so it goes on when you close the page or Lumarack, or lose the connection. Open the page again to see how it ended. The package manager's own log stays, nothing of Lumarack does; dnf 4 may leave an almost empty folder in `/var/tmp`.
- Configuration files you changed stay as they are, and the new version lies beside the file as `.dpkg-dist`, `.rpmnew` or `.pacnew`. Some rpm packages replace a file all the same and keep yours as `.rpmsave`. The page lists these files for dnf, zypper and pacman.
- dnf accepts a new signing key when the configuration of a repository names it. zypper and apt refuse unknown keys.
- Services of updated packages may restart. Others go on with the old version until they restart: **needrestart** only lists them.
- **Restart server** is a separate step and is refused while the package manager is at work.

### Security check

The section **Security check** asks one server 16 common questions, when you click: SSH logins, waiting and automatic updates, a needed restart, the end of support, the firewall, risky open ports, accounts without a password or with the rights of root, sudo without a password, files everybody may change, Docker, the clock and memory protection.

- Each answer is **Passed**, **Problem** or **Could not be checked** with the reason. A problem comes with what it means and how to fix it. Lumarack changes nothing.
- Some answers need root. Turn on sudo first, or they stay "Could not be checked".
- It is a list of common mistakes, not a proof that a server is safe. A firewall in front of the server and paid extended support are not visible to it.
- **Save as CSV** and **Print** keep the result; Lumarack itself does not store it. That someone ran the check is in the audit log.

## Finding hosts

The field above the host tree, the command palette (Ctrl+K) and every place that asks for hosts (Run command, runbooks, schedules, alerts, sudo, side by side) search in the same way: by a part of the **name**, of any **address** or host name, of a **tag** or of a **folder**. Several words must all match, such as `berlin web`. Upper and lower case do not matter. You find only hosts you may see.

Where several hosts can be chosen, the list is there at once, 100 hosts at a time. Down and Up move, Enter takes the marked host, and **Select all shown** takes what is listed.

## Host status

**Host status** in the top bar (called Overview in 0.17) shows every host you may see in one table: its state, what is wrong, when it was last checked, and the hardware state from its BMC. Filter by state, name and environment, or sort by a column.

States: **Problems**, **Could not be checked**, **Not sure** (the last answer is old, there is none yet, or something bad was seen only once), **OK**, and **Not checked** for hosts that nobody chose for [alerts](#alerts). Opening the page asks no host anything: it shows what the alerts found.

## Alerts

Lumarack can look at hosts by itself and send a message when something is wrong. A workspace admin sets it up under **More**, **Alerts**.

- **Off until you turn it on, and only on the hosts and folders you choose.** A chosen folder counts for hosts that are added to it later.
- **Every 5 minutes** Lumarack logs in with the host's saved login and runs one of two fixed checks that only read and never use sudo. (If the saved login is root, they read as root.) The host's own log shows each login.
- **It works only while Lumarack runs and the vault is open.** The desktop app checks nothing while it is closed or locked. After a pause the page and, with the first round, a message to the channels say how long nothing was checked. If Lumarack itself is down, nobody is told: watch `/readyz` with another tool if that matters to you.
- **In whose name:** the checks run with the rights of the admin who last turned them on or took them over; the page names them. If that person leaves or loses the right, the checks pause until another admin takes them over. An account from a directory or single sign-on also counts as gone when it was not used for 30 days.
- **What is watched:** the host does not answer, disk (from 90 %), memory (95 %), processor (95 % between two checks), failed services, failed cron jobs, waiting security updates, needed restart, hardware problems from the BMC, and the certificate on port 443 (14 days). Each can be switched off, and the levels changed. Cron jobs, security updates and certificates are looked at every 6 hours, and every hour while one of them is a problem.
- **Messages:** one when a problem was seen twice in a row, one when it is over. Problems of the same minute come in one message. In quiet hours nothing is sent; what still counts is sent afterwards.
- **"Could not be checked" is its own state**, never OK, and says why.
- **A refused login is not tried again** until the login changes or an admin chooses **Try again**, so that Lumarack does not lock the account. A saved login that two hosts refused is not used for checks any more. A changed host key also stops the checks of that host.
- At most 1000 hosts for each workspace. Ended problems are kept for 90 days.

### Channels

| Channel | What you need |
| --- | --- |
| Email | An SMTP server with TLS (port 587 or 465), a sender, up to 10 recipients, and a user name and password if the server wants them |
| Slack | The address of an incoming webhook |
| Teams | The address of a workflow that posts to a channel when it gets a webhook request |
| Webhook | Any `https` address that takes JSON |

- **Send a test** says in words what went wrong. Set up a channel first, then turn on the alerts.
- The password and the webhook's address are secrets in the vault and are never shown again. When you change the server, you enter them again.
- The connection is always encrypted and the certificate checked. For a server of your own you can add its certificate authority. For an address inside your network tick **internal**. The Lumarack server itself, and addresses such as `169.254.169.254`, are always refused.
- A message names the host and the problem in Lumarack's own words, never log text or a command. You can also leave the host's details out.
- A message that fails is tried again for some time and then given up; both are on the page and in the audit log.

A webhook gets a `POST` with a JSON body. Use the **test** button to see its form.

## Schedules

**More**, **Schedules** runs a command or a runbook at a set time, for example every night at 4, or **once** at a date and time.

- **An admin allows the hosts first**, one by one, at the bottom of the page. Nothing is scheduled anywhere else.
- **Preview first:** open **Run command** or a runbook, preview it, and choose **Schedule…**. What you confirmed is what runs: the same command on the same hosts and addresses. If anything of that changes, the runbook included, the schedule stops until someone looks at it and confirms again.
- **It runs with your rights and stops when you lose them.** Nobody else can change what it does; admins can pause or delete it.
- **It has no sudo password.** Commands that need root work only where the login is root or `sudo` asks for no password.
- Times use the time zone you choose. The dialog says the time in words and shows the next runs. At most every 15 minutes.
- **Once:** choose **Once** with a date, a time and a time zone. The past is refused, and so is a time that the change of the clock leaves out. Afterwards the schedule is **Done**: it stays in the list with its result until you delete it, and a new time turns it on again.
- **Missed times are not made up**, for example while Lumarack was closed or the vault sealed; up to 3 minutes late still counts as on time. The page says that a time was missed. One that was to run once is then **Missed**, with **Run now** and **New time**. A run never starts while the one before still runs.
- Results are kept like those of Run command. Channels of the [alerts](#channels) can get a message when a run fails.
- At most 100 schedules for each workspace and 25 for each user.

## Telnet

Telnet (T9.7) is off in every workspace until a workspace admin turns it on in **Workspace settings**; only workspace admins add Telnet targets. Telnet is unencrypted, and Lumarack never sends a stored credential over it. The setting has no config key; every change is audited as `telnet.policy`.

A Telnet target is refused when its address, or any address its name resolves to, belongs to Lumarack itself, so that a target cannot reach Lumarack's own listeners from the server's position:

- the server's interface addresses;
- the `listen` and `metrics.listen` addresses (an unspecified address such as `0.0.0.0` adds nothing);
- every `allowed_hosts` entry, the `bmc.domain` and a name under it (panel hosts are usually a wildcard record), resolved on each check, each within 2 s; a name keeps every address it resolved to before, and one that never resolved adds nothing and is logged once as a warning;
- every `trusted_proxies` range, whole;
- in a Docker or Podman container or a Kubernetes pod, the default gateways (the container host). In a host-network container that is the LAN router, which then cannot be a Telnet target.

A wide `trusted_proxies` range (such as `10.0.0.0/8`) refuses every Telnet target in it.

Lumarack cannot learn other addresses that reach it: the container host's LAN address, its other bridge gateways (such as `172.17.0.1` when Lumarack runs on another compose network) and VPN addresses, which all answer on published ports, or a NAT'd public address. List the names clients use in `allowed_hosts`, or keep Lumarack's published ports off the networks Telnet targets live on.

## VNC and Remote Desktop

A host can have VNC and RDP targets (default ports 5900 and 3389). Operators and admins open them; nothing connects until you click.

- **VNC** is shown inside Lumarack. The server relays between your browser and the target. It is often unencrypted, so prefer **through SSH**: the target is then reached through the host's own SSH connection, and `127.0.0.1` means the host itself. You type the password; Lumarack keeps it in the page's memory only and never stores it. The clipboard is off in both directions until you switch it on for the pane.
- **Remote Desktop** opens inside Lumarack, in a tab like a terminal. Each user can change that under **Settings, Hosts, Open Remote Desktop**.
  - **Certificate:** before anyone can log in, a workspace admin confirms the server's certificate once. Compare the SHA-256 in Lumarack with the one on the server, in PowerShell as administrator: `Get-ChildItem 'Cert:\LocalMachine\Remote Desktop' | ForEach-Object { $_.GetCertHashString('SHA256') }`. Its key must be RSA of 2048 bits or more, ECDSA P-256 or larger, or Ed25519. When the server later shows another one, Lumarack stops before the login and an admin has to compare again. Windows makes a new self-signed certificate about every six months; a certificate from your own authority lasts longer.
  - **Login:** you type the password for each connection. It is not stored. A server with Network Level Authentication, the default of Windows, gets it encrypted for that server alone: Lumarack cannot read it. With a server without it, such as xrdp, the password passes through Lumarack's memory, and the login form says so. Only NTLM logins work, no Kerberos: members of the group *Protected Users*, and servers that refuse NTLM, need the other way.
  - **Shared:** clipboard text of up to 64 KiB, and only when you choose it (the target's setting is the suggestion). Drives, printers and sound are not shared inside Lumarack.
  - **Servers:** TLS 1.2 or newer, so Windows Server 2012 R2 and later. The screen follows the size of the pane.
  - It works through SSH and jump hosts, and in the browser as well as in the desktop app.
- **Remote Desktop in your computer's own client** is the other way: the desktop app on Windows starts Remote Desktop Connection, on Linux Remmina if it is installed; in the browser you download an `.rdp` file. Drives, printers and the clipboard are shared only if the target says so (Remmina cannot share drives). Lumarack never passes or stores the password. A target behind SSH or a jump host can be opened from the desktop app only; the client then connects to a local address and warns about the certificate's name.

The server applies the same address rules as for Telnet (below) to a direct VNC or Remote Desktop target: it may not point at Lumarack itself.

## Files

The **Files** pane transfers files between a host and a second side: another host (the data passes through Lumarack's memory, never its disk) or, in the desktop app, a folder you open in the system's folder dialog. The page sees only folders opened that way, and never Lumarack's own data folder. A whole home folder includes places programs start from, so open the narrowest folder that does the job. Files that arrive on Windows carry the Mark of the Web; nothing is opened or run. A transfer ends at logout or Lock. Limits: 10,000 files and folders and 32 levels per transfer, 2 GiB per file into a host, 64 GiB per transfer.

## Virtual media

**Off by default since 0.19.** A workspace admin turns on **BMC power actions and virtual media** in the settings of the workspace, a folder or a host; those below inherit it. Until then neither power actions through the BMC nor virtual media work, for anybody. Restart and shutdown over SSH are not affected.

Where it is on, members with the `power` permission (operators and admins) can mount an installer or rescue image on a server's BMC from the host detail panel, set a one-time boot from it, and eject it (T9.9). Each System of a BMC endpoint shows a **Virtual media** section under its Redfish status. The slots are read from the BMC with the user's own credential only when the user asks, and every read and action is audited (`vmedia.read`, `vmedia.insert`, `vmedia.eject`, `vmedia.boot`). The BMC fetches the image itself; it is mounted read-only. Virtual media has been tested against a simulated Redfish service only, not on real cards yet (see [SUPPORT.md](SUPPORT.md)).

An image can come from two places:

- **A URL the operator gives** (`http` or `https`, at most 2 KiB, no user name or password). This always works, needs no configuration, and is the only way on the desktop app. Lumarack never fetches the URL. The audit log records the URL's host and the SHA-256 of the whole URL, not its path, which may carry a signed query.
- **Lumarack's own image library**, served by a separate listener. It is off by default, server only, and set up by the operator as below. No setting is available in the web UI.

### The image library and its listener

```yaml
virtual_media:
  listen: 10.20.0.5:8444          # an address on the management network, not the app's
  dirs: [/srv/lumarack/images]    # 1 to 16 absolute directories
  public_host: lumarack-media.mgmt.example.com   # the name or address BMCs reach the listener at
  tls_cert_file: /etc/lumarack/media-cert.pem
  tls_key_file: /etc/lumarack/media-key.pem
  # allow_http: true              # instead of the certificate: see below
```

- **`listen`** is its own listener: it must differ from `listen` and `metrics.listen`. It serves nothing but images, and only to the BMC each image was mounted on. Any setting below without `listen` is refused at startup.
- **`dirs`**: Lumarack lists only regular files directly inside each directory whose names match `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(iso|img)$`, from 1 byte to 64 GiB. Links, subdirectories and other names are skipped; a name in two directories is listed from the first. Each directory must be owned by the server's user or root and must not be writable by group or others (Unix); image files writable by group or others are skipped. In the container, mount them as a read-only volume. There is no upload: copy images in with your own tools. The SHA-256 of each image is computed in the background and shown in the insert dialog, to compare with the image's published checksum. `.iso` images go into CD or DVD slots, `.img` disk images into USB slots.
- **`public_host`** is put in the image URL the BMC is given: `<scheme>://<public_host>:<port>/vm/<token>/<image>`. It must be a DNS name or a routable IP address that every BMC can reach.
- **Links**: each insert makes a link that only that BMC's address can read, for the lifetime chosen in the insert dialog (1, 4, 8 or 24 hours; the API allows 1 minute to 24 hours). Choose one that covers the whole install, since an installer reads the image throughout. The link stops working at eject, at expiry, when the endpoint is deleted or its address changes. Requests from any other address, and every other mistake, get the same empty `404`. Serving continues while the vault is sealed, and links survive a restart. At most 4 reads at a time per link and 16 per server.
- The settings, and the certificate's SHA-256, are recorded in the `server.ops_config` audit event at every start. Restart the server to change them.

### HTTPS, and the plain HTTP opt-in

By default the listener serves **HTTPS**, with `tls_cert_file` and `tls_key_file` (the key file `chmod 600`). Without them the server refuses to start, unless you set `allow_http: true` instead; both together are refused.

- **HTTPS:** many BMCs check the certificate of the server they fetch from, and need its CA uploaded first (on iDRAC9 and iLO 5/6, in the BMC's own certificate settings). Use a certificate for `public_host` from your private CA, and upload that CA to each BMC. Some BMCs do not check the certificate at all.
- **Plain HTTP** (`allow_http: true`) exists because many BMCs cannot fetch virtual media over HTTPS. **Over HTTP, anyone on the management network can replace the image this server boots.** The server logs a warning at every start, and the host detail panel's Virtual media section (once the slots are shown) and every insert dialog show this warning. Compare the SHA-256 the dialog shows with the installed system where you can.

### Firewalling

Let only the BMC network reach `virtual_media.listen`, and only from BMC addresses. The listener checks the source address itself, but the firewall keeps everyone else from even reaching it. Do not publish the port to user networks or the internet. In Docker, publish it only on the management interface's address and with the same port number the container listens on (for example `10.20.0.5:8444:8444`), since the image URL carries the `listen` port. Docker's published ports bypass `ufw`: filter them in the `DOCKER-USER` chain.

The listener and `public_host` are added to the addresses a Telnet target may not point at (see Telnet above).

## Opening hosts

Add hosts, folders or an import with **Add** above the host tree. Click a host to select it and see its details; double-click it, or press Enter on it, to open it: a terminal if it has an SSH endpoint, else its BMC panel. A host with both has a button on its row for the panel. The row menu ("…", right-click or Shift+F10) has the other actions, among them **Duplicate** and the favourite star; Space selects a host without opening it. Under **Settings**, **Hosts**, one click can open the host instead, as it did up to 0.13. Viewers can only look. Hosts are listed by name; those named by an IP address come after them, in the order of the numbers.

To change several hosts at once, choose them with Ctrl or Cmd click (Ctrl+Space by keyboard) and use **Edit**: move, tags, environment, credential profiles (admins) or delete. A preview shows what each host would meet; deleting prod hosts asks you to type `prod`.

## Logins of hosts

An admin of the workspace can type a host's login where it is needed: in **New host**, under **Logins** in the host's details, and in a terminal, files pane, VNC screen or BMC status whose login was refused. It is a user name with a password, an SSH key you paste or load from a file, or a new SSH key made by Lumarack, whose public half is then shown for the server. It is stored in the vault as a credential profile, and no form shows it again. **Use it for the whole folder** makes it the login of every host below that has none of its own.

- **Test login** tries what you typed once, when you click it, and saves nothing. It needs a confirmed host key or certificate; without one, nothing is sent. Tests that the device refuses are limited, because a few wrong passwords lock accounts on many devices. For the same reason, correct a refused BMC login soon: the hourly status check tries the stored one again.
- **One host or all of them:** a shared login can be changed for every host that uses it, after showing which ones, or replaced for this host only.
- **Undo:** for 72 hours after a change, **Undo change** under **Credential profiles** puts the earlier user name and password or key back. It is stored encrypted, cannot be shown, and is deleted after that time, or at once with **Forget the old one now**. After several changes in a row, the last login known to work is the one kept, and its 72 hours are not extended.
- **Same user name:** if a login with that user name is stored already, it is offered, so that a later change is made in one place. Lumarack compares names only and never says whether a password is the same.

- **Install an SSH key:** **Install SSH key…**, in the host's details and its menu, adds the public half of a stored or new key to `~/.ssh/authorized_keys` of the user the host's login belongs to. It uses SFTP and the host's current login, only adds, and refuses links and files that others can write. Then it tries the key on a new connection. Only if the host accepts it can you switch the host to the key; the old login stays saved. For Linux and Unix hosts, one at a time.

- **A password after the key:** some servers take the SSH key and then want the user's password as well. Lumarack asks for it at the first connection and remembers it until you lock or close Lumarack, or log out of a server; it is never stored. In the desktop app it is used for every host with that login whose host key was confirmed before you typed it; a newer host asks again. On a server it is used only for the host you typed it for. Schedules can use it while you are logged in, alerts only in the desktop app.
- **Key files:** Lumarack reads PuTTY's `.ppk` (versions 2 and 3) and OpenSSH private keys, Ed25519 and RSA from 2048 to 8192 bits, and shows type and fingerprint before you save. A file with a passphrase can be kept in two ways. **Ask for the passphrase once per start** stores the file still locked: you may leave the passphrase empty when you save, Lumarack asks for it at the first connection that needs it and then uses the key for every host with that login until you lock or close Lumarack, or log out of a server. **Let the vault protect it** opens it once and stores it like every other login. The passphrase itself is never stored. Not readable: DSA and ECDSA keys, the old PEM form with a passphrase, and `.ppk` files made with Argon2d; save such a key again in PuTTYgen with Argon2id.
- **Alerts, schedules and runs** cannot ask for a passphrase. They say that the key is locked, which does not count as a wrong login. In the desktop app they work as soon as you have opened the key. On a server a schedule can use a key its owner has open at that moment; alerts never do.
- **No stored login:** a terminal or the Files pane asks for a user name and a password or key, after the host key is confirmed. **Only this time** keeps nothing. An admin of the workspace can also choose **Save for this host** or **Save for the folder**; it is saved after the login worked.

## Host keys

A first connection shows the server's host key in the terminal. A workspace admin compares it and confirms it there; others are told to ask one.

For many hosts, **Add**, **Import host keys…** (workspace admins) takes over the keys another program on your computer already trusts: OpenSSH's `known_hosts`, also with hidden names, an export of PuTTY's `HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\SshHostKeys`, or `MobaXterm.ini`, of which only the host keys are read. You see each host with its fingerprint and confirm. A key that differs from the one Lumarack knows is only listed. Every connection still compares the server's own key.

**A new address or port** may lead to another device. The confirmed host key or certificate is removed, open terminals and panels are closed, and the login, which stays assigned, is sent only after an admin confirms the identity at the new address. The host's details then say whether the device offers the same key as at the old address. A stored VNC password has to be chosen again. Recordings and the audit log keep the address that was used.

**A changed host key or certificate** stops every connection until an admin decides. Compare the fingerprint with the one on the device itself before confirming.

## Settings

**Settings**, in the menu under your user name, holds what is yours alone: themes and terminal colours, font, cursor and scrollback, copy and paste, what a click on a host does, the folder and environment of a new host, session recovery, reconnect, the macro bar and statistics. A rule of a workspace or of the instance always wins.

Selecting text in a terminal copies it, and the right mouse button pastes; both can be turned off. A program that uses the mouse itself (vim, tmux) gets the clicks: hold Shift to select and to paste. If your browser does not let a page read the clipboard, paste with Ctrl+Shift+V (Cmd+V on a Mac). A paste with line breaks always asks first.

**Shell prompt** has the option **Keep it, in red, after `sudo -i`, `sudo -s` and `sudo su -`**, off by default. On SSH hosts that show the Lumarack prompt, where you and root use bash, the root shell then has it, too. For this the command that sudo runs gets longer, and sudo's log on the host shows it, with a check before it. Where sudo's rules do not allow the longer command, exactly what you typed runs. If sudo is set to ask every time (`timestamp_timeout=0`), it asks twice.

The search box at the top finds a setting by its name, its explanation or its section. Under **Hosts** you can hide recent hosts and favourites in the host tree and clear the recent hosts. A paste with line breaks shows its text first, and you can change it there.

## Showing a stored password

Revealing a stored password or key asks who you are first: the vault passphrase in the desktop app; on a server your password, with a code if you use two-factor login, your directory password, or a new sign-in at your provider. This holds for 5 minutes in the same session. An account with none of these cannot reveal. Making an encrypted backup asks for the same, because the file holds every stored password.

## A saved password and a new address

A saved password goes only to addresses somebody confirmed for it. When a host gets a new address, port or key, or a saved login is given to another host, Lumarack asks for your own password (or your sign-in) once before it sends the saved password there. Whoever may manage credentials can confirm; for many hosts at once after an import. What was in use before the update to 0.17 counts as confirmed. A login you type yourself, and SSH keys, need no confirmation: a private key is never sent to the host.

Until it is confirmed, background work with that login (hardware state, alerts, schedules) waits, too, and says so.

## Audit log and reports

**Audit log**, in the menu under your user name, shows who did what and when, with filters for time, user, action, host and result. Workspace admins see their workspace; instance admins see every workspace and what belongs to none, such as sign-ins. **Export** saves what the filters show as CSV or JSON lines, up to 100,000 events, and is itself recorded. **Check the log** (instance admins) recomputes the hash chain; to notice a log that was replaced as a whole, compare the anchor outside the server ([Verifying an export](#verifying-an-export)).

**Reports** answers four questions, on screen or as CSV: who connected to which host, which hosts have no saved login, which credentials were not changed for some time and where they are used, and which hosts nobody connected to. The first and the last are for workspace admins, old credentials for those who manage credentials. A connection made before the log began, or outside Lumarack, is not known to it.

## Features to switch on or grant

Some features are off until someone turns them on, or are open only to some roles. Instance admins need a workspace membership like everyone else. In the desktop app the one local user is the admin of its workspaces.

- **Run command** (one command on many hosts, **Run command** in the top bar, or in the **Tools** menu above the host tree): workspace admins may use it. An operator needs the `run_fleet` grant: under **Members**, column **Run commands on many hosts**, a workspace admin ticks the operator's box. Viewers never get it.
- **MultiExec** (type into several open terminals): needs the same permission as Run command. Use **Broadcast to…** on a tab or pane, or **Broadcast to terminals…** in the command palette (Ctrl+K).
- **Macros** (the macro bar above the terminals, or **Macros…** in the command palette): operators and admins keep personal macros; workspace admins write the shared ones. **Record** in the terminal toolbar turns what you type into a macro you review before saving. Macros are plain text, not for passwords or keys.
- **Runbooks** (**Runbooks** in the **Tools** menu, shown with the Run command permission): workspace admins write them. Running one needs that permission. The connecting user on each host needs a POSIX login shell, and steps with `sudo` need passwordless sudo (`sudo -n`).
- **Folder-scoped members**: under **Members**, set **Access scope** to **Folders only** (when adding a member, or with **Access of** the user), then add grants per folder as viewer or operator. A grant's **Run commands** box is the Run command permission for that folder.
- **Scheduled scans** (**Discover devices**, **Scheduled scans**, **Schedule a scan**): only workspace admins create and change them; operators can see them. Add a scan range first. A schedule acts for the admin who last saved it and pauses when that person is no longer a workspace admin.
- **Host statistics**: off unless set. Set **Host statistics** to **On** in a host's or folder's **Settings**. Terminals on those hosts then run a fixed, read-only command every 5 seconds.
- **Server tools** (Docker, services, cron and logs of a Linux host): off until a workspace admin turns them on, for viewing or also for changes. Operators and admins use them. A workspace admin also allows [sudo](#sudo) host by host. See [Server tools](#server-tools).
- **Port forwards** (desktop app only): **Forward a port** under an SSH endpoint of a host. The forward listens on `127.0.0.1` on your computer.
- **Serial console** (desktop app only): the **Serial console…** button above the host tree, for operators and admins. On Linux your user needs access to the device, usually through the `dialout` group (`uucp` on some distributions); sign in again after joining it.
- **Local terminal** (desktop app only): shells of this computer (PowerShell, Command Prompt, WSL distributions, Git Bash; on Linux your login shell) in the same tabs and splits as hosts. Off until you turn it on under **Settings**; the operating system then asks in its own dialog. A shell has your rights on this computer.
- **VNC and Remote Desktop**: add a VNC or RDP target to a host, like any endpoint. See [VNC and Remote Desktop](#vnc-and-remote-desktop).
- **Files**: the **Files** pane of an SSH terminal shows the host beside another host or, in the desktop app, a folder of this computer. See [Files](#files).

### Run command output

The output of Run command and runbook runs is stored encrypted under `<data-dir>/runs/`, and reading it needs the vault unsealed. Bounds: 1 MiB per host, 64 MiB per run, 16 GiB for all runs, and 100 runs per workspace (the oldest are deleted beyond that). A run needs at least 1 GiB of free disk space to start. Runs are deleted after 30 days; a workspace admin can set 1 to 365 days through the API (`PUT /api/workspaces/{workspace}/fleet-policy`), there is no setting for it in the web UI. **Database backups do not include these files**: copy `runs/` along with the database to keep the output.

## Two-factor login

A user with a password can protect it with a TOTP authenticator app (RFC 6238: SHA-1, 6 digits, 30 seconds). There is nothing to configure on the server.

- **Setting up:** **Account**, **Set up two-factor login**: enter the password, scan the QR code (or type the key into the app) and enter the code the app shows. Lumarack then shows 10 recovery codes, once; copy or download them. Turning it on signs out the user's other sessions. The vault must be unsealed, since the key is stored in it.
- **Signing in:** the password, then a code from the app or a recovery code. Each recovery code works once. After five wrong codes, or five minutes, start again with the password.
- **Changing it:** on the account page, new recovery codes and turning it off both ask for the password and a code or recovery code. Linking a single sign-on identity to the account asks for a code too.
- **Requiring it in a workspace:** a workspace admin ticks **Require two-factor login** under **Members**; an instance admin can do it for any workspace under **Administration**. Members who have a password and no two-factor login are then refused everything in that workspace until they set it up. They can still sign in and use other workspaces. Turning it on is refused for an admin whom it would lock out.
- **Single sign-on:** the identity provider handles its own second factor. Accounts without a password pass a workspace's requirement; a linked account that keeps a password needs two-factor login, or an admin makes it single sign-on only.
- **Admins:** the user list under Administration shows who has it, and **Reset 2FA** removes it for a user who lost their device (it ends their sessions). See `RECOVERY.md` for the command line.
- **Sealed vault:** codes from the app cannot be checked. Recovery codes still work, and an instance admin can unseal the vault from the second login step.

The desktop app has one local user with no password, so it has no two-factor login.

## Single sign-on (OpenID Connect)

Users can sign in with your organisation's identity provider (IdP) through OpenID Connect. The IdP says who someone is; roles, workspace memberships and folder grants stay in Lumarack, unless you give roles to the groups it sends (`groups_claim` below). For signing in with LDAP or Active Directory directly, see `DIRECTORY.md`. Single sign-on is for the server only: the desktop app has one local user and no login.

Password login stays. By default everyone may still use a password; an instance admin can set **Password sign-in** to *Instance admins only* under Administration, Users and sign-in, so that other users must use the IdP while admins keep a password as a break-glass path. Do not make every account passwordless: during an IdP outage Lumarack is the tool you need. Give the break-glass admins long passwords and have them turn on two-factor login (below). `lumarack admin reset-password` works for anyone regardless of the policy.

### The `oidc` section

The section is file-only (there is no flag or environment form), and it needs HTTPS: the server's own TLS, or `trusted_proxies` for a proxy that terminates it.

```yaml
oidc:
  redirect_base: https://lumarack.example.com   # https origin; its host must be in allowed_hosts
  providers:                                    # at most 4
    - id: corp                                  # [a-z0-9-]{1,32}; appears in the redirect URI
      name: Corp SSO                            # the button label
      issuer: https://login.example.com/realms/ops
      client_id: lumarack
      client_secret_file: /etc/lumarack/oidc-corp.secret   # a private file (mode 0600), the secret only
      scopes: [email, profile]                  # "openid" is always sent
      username_claim: preferred_username        # used only when provision is true
      provision: false                          # create unknown users on first sign-in; needs required_claim
      required_acr: ""                          # optional: the token must carry this acr
      required_amr: ""                          # optional: the token's amr must contain this
      required_claim: ""                        # optional (required with provision): an ID token claim that limits who may sign in
      required_claim_values: []                 # the values it may have, for example [example.com]
      max_provisions_per_hour: 50               # optional: users this provider may create an hour (default 50)
      groups_claim: ""                          # optional: an ID token claim with the user's groups, for "Roles for groups"
      ca_file: ""                               # optional PEM bundle for a private IdP (replaces the system roots for it)
```

- **Redirect URI** to register at the IdP: `<redirect_base>/auth/oidc/<id>/callback`, for example `https://lumarack.example.com/auth/oidc/corp/callback`.
- **Client type:** confidential (a client secret), authorization code flow with PKCE (S256). Only the ID token is used; access and refresh tokens are discarded.
- **Issuer:** exactly the `issuer` string in the IdP's `/.well-known/openid-configuration`, with no trailing slash unless the IdP has one. A different value makes the provider unavailable.
- **Signing algorithms:** `RS256` and `ES256`. Set the IdP's ID token signature algorithm to one of them.
- **`required_claim`** limits who may sign in at all, not only who may be created: the ID token must carry a claim of that name whose value (a string, or an array of strings with at least one match) is one of `required_claim_values`. Examples: `hd` with your Google Workspace domain, `tid` with your Entra tenant ID, `groups` with a group that holds the people who may use Lumarack. Only claims in the ID token count (not the userinfo endpoint), so make sure the IdP puts the claim there. A token without the claim, or with another value, is refused as `token_invalid`.
- **`groups_claim`** names an ID token claim with a list of group names. An instance admin gives these groups roles under Administration, *Roles for groups* (see `DIRECTORY.md`). They are applied at each sign-in and hold until the session ends. A token without the claim counts as no groups.
- **`provision: true` needs `required_claim`.** Without it, anyone with an account at a public IdP could create a user here; the server refuses to start with `provision` and no `required_claim` (`required_acr` and `required_amr` say how someone signed in, not who they are). Provisioning is also capped at `max_provisions_per_hour` new users per provider (default 50); above it, new sign-ins are refused as `throttled` until the hour moves on. Raise it before onboarding a large group at once.
- The server logs the redirect base and each provider's ID, issuer, `provision`, `required_acr`, `required_amr`, `required_claim`, its values and the provisioning cap at start. It never logs a secret or its path.
- **Sign-in start limits.** `GET /auth/oidc/<id>/start` needs no session, so it is limited to 5 starts a minute per client (IPv4 address or IPv6 /64), 30 per IPv6 /48 and 600 overall; above that it answers 429. At most 10,000 sign-ins (5,000 per provider) wait at once: when the store is full, the oldest *login* attempts, which live 5 minutes, give way to new ones, so a flood of starts can at worst make people begin their sign-in again. Link-mode attempts (a signed-in user linking their account, 10 minutes) are never evicted. A start from another site (or a same-site host such as a BMC proxy) is refused with 409 while this browser has a sign-in or link in progress.

### How accounts are matched

An identity is the pair *(issuer, `sub`)*. Email addresses, usernames and names are **never** used to find an existing user, because anyone who can set them at the IdP could otherwise take over an account. Link an account in one of three ways:

1. An instance admin links it: Administration, Users and sign-in, *Link*, with the provider and the user's `sub` (copy it from the IdP's admin console). *Remove the Lumarack password* also removes the password.
2. The user links it: Account, *Linked sign-in*. Lumarack asks for the password, sends the user to the IdP (which must sign them in again), shows the verified identifier, and links only after the user confirms. A user whose account is already linked cannot replace the link; ask an admin.
3. With `provision: true` (and `required_claim`), an unknown identity creates a new user with no memberships, no admin rights and no password, named from `username_claim`. A name that is already taken is refused, never linked. A workspace admin must then add the user to a workspace, unless a group gives them a role.

**Provisioned usernames are chosen at the IdP.** Many IdPs let users edit `preferred_username`, so someone could create the account `alice` before the real Alice signs in, and a workspace admin who then types `alice` would add the wrong person. Pick a `username_claim` that users cannot edit, and check the provider before adding a member: the admin users list shows each SSO account's provider and subject, and the workspace member list carries a `provider` field for linked and provisioned users.

Users who sign in with the IdP are shown with their provider and subject in the admin users list, so a username that someone claimed at the IdP is visibly an SSO account. **Disable** a user there to end their sessions at once: Lumarack learns of a leaver at the IdP only when they next sign in, and a live session lasts up to 12 hours.

When a sign-in is refused, the page names a constant reason (`state_mismatch`, `expired`, `idp_error`, `token_invalid`, `issuer_changed`, `unknown_identity`, `disabled`, `username_taken`, `throttled`) and the server writes an `auth.oidc_login` audit event with the same reason.

### Keycloak

Only Keycloak has been tested (26.0.7, with an automated harness and an imported realm, a login with a second factor and roles for groups included). The Microsoft Entra ID, Google Workspace and Authentik steps below have **not** been tested against those services.

1. In the realm, create a client: *Client type* OpenID Connect, *Client authentication* on, *Standard flow* on, other flows off. Set *Valid redirect URIs* to the redirect URI above and *Web origins* empty. Under *Advanced*, set *Proof Key for Code Exchange Code Challenge Method* to `S256`.
2. Copy the secret from the client's *Credentials* tab into the secret file.
3. The issuer is `https://<keycloak>/realms/<realm>`. The `sub` is the user's ID shown on the user's page.
4. For MFA, require the second factor in the realm's authentication flow and set `required_acr` to the level your flow maps (for example `2`). Lumarack asks for this level when a sign-in starts (`acr_values`), so a flow with *Condition - Level of Authentication* steps asks for the second factor only here. You can also use `required_amr: otp` if the realm adds `amr`. Test it: a login without the second factor must be refused.

### Microsoft Entra ID

1. App registrations, *New registration*, platform *Web*, with the redirect URI above. Under *Certificates & secrets* create a client secret and write its **value** (not its ID) to the secret file; it expires, so note the date.
2. Use the v2.0 endpoint: `issuer: https://login.microsoftonline.com/<tenant-id>/v2.0`. Under the app's manifest, set `requestedAccessTokenVersion` to `2`.
3. Use a single-tenant registration. The `sub` in an Entra ID token is specific to the application (pairwise), so use link mode (the user links their own account and sees the exact identifier) rather than copying an object ID from the portal; the `oid` claim is not what Lumarack matches. To limit who may sign in or be provisioned, set `required_claim: tid` with your tenant ID (or `groups` with a group's object ID; Entra omits `groups` from tokens of users in too many groups).
4. `preferred_username` is the user principal name and may not be a valid Lumarack username (it contains `@`); with `provision: true` that user is refused as `unknown_identity`. Set `username_claim` to a claim that matches `[A-Za-z0-9._-]{1,64}`, or create users first and link them.

### Google Workspace

1. In the Google Cloud console, *APIs & Services*, *Credentials*, create an *OAuth client ID* of type *Web application* with the redirect URI above. Put the client secret in the secret file.
2. `issuer: https://accounts.google.com`. Google's `sub` is a stable numeric ID; copy it from link mode or the admin console's user ID.
3. Restrict who can sign in by making the OAuth consent screen *Internal* to your Workspace. For provisioning, also set `required_claim: hd` and `required_claim_values: [your-domain.com]`: Lumarack never matches on email, and without that claim a consent screen open to any Google account would let any Google user create a user. Without `provision` they are only refused as `unknown_identity`.
4. Google does not offer `required_acr` or `required_amr`.

### Authentik

1. Create an *OAuth2/OpenID Provider*: client type *Confidential*, the redirect URI above as a strict redirect, signing key set to an RSA or EC key (not HMAC), and the `openid`, `email` and `profile` scope mappings.
2. Create an *Application* for the provider. The issuer is shown on the provider page, `https://<authentik>/application/o/<application-slug>/`, **with the trailing slash**.
3. Authentik's default subject mode is a hash of the user ID; choose the subject mode before linking users, because changing it later changes every `sub`.

### Checking a setup

After configuring a provider, check these; a failure in any is a configuration error to fix before relying on it:

1. Link a test user by subject (admin) and another by link mode (self); sign in with each, and confirm an `auth.oidc_login` event with `success` in the audit log.
2. Replace the client secret file with a wrong value and restart: sign-in fails with `token_invalid` or `idp_error`, and nothing but that reason is logged.
3. Disable the user in Lumarack: their sessions end and every sign-in is refused as `disabled`.
4. With `required_acr` or `required_amr` set, a sign-in without the second factor is refused as `token_invalid`.
5. With `provision: true`, a new IdP user lands with no memberships, one whose username is taken is refused as `username_taken`, and one outside `required_claim` is refused as `token_invalid`.
6. With *Password sign-in* set to *Instance admins only*, a password login by a non-admin is refused and a break-glass admin can still sign in.

## Windows crash dumps

On Linux and other Unix systems the server disables core dumps, so a crash cannot write the vault key to disk. On Windows, crash dumps are controlled by Windows Error Reporting, and a `LocalDumps` configuration can write full process memory, including the unsealed vault key. Do not configure `LocalDumps` (under `HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting`) globally or for `lumarack.exe` on a Lumarack host, and keep the dump folder (`%LOCALAPPDATA%\CrashDumps` by default) empty and restricted. The server logs a warning about this at every start on Windows.

On Windows, file modes are not checked; restrict the data directory, the config file and the key files with their ACLs.
