# Installing Lumarack

Lumarack runs as one container with one data volume. This guide installs it with Docker Compose on a Linux host and makes it reachable over HTTPS, with BMC panels on their own host names.

> **Status: release candidate.** Nothing has passed the hardware acceptance test yet. See [SUPPORT.md](SUPPORT.md) for what works and what is untested. Do not store production credentials in it yet.

## Requirements

- A Linux host with Docker Engine 24 or later and the Compose plugin (`docker compose`, v2.24 or later). Docker Desktop on Windows or macOS works for a look around, but it does not keep Unix file modes on bind mounts, so the key-file permission checks below cannot hold there.
- Network reach from that host to your BMCs (HTTPS, usually 443) and SSH hosts (22). Lumarack makes no other outbound connection unless you configure it: to your identity provider (single sign-on), a syslog receiver (audit export) or Telnet targets.
- Real client addresses on the published port. Docker's userland proxy (`docker-proxy`) answers IPv6 connections when `ip6tables` is off, and hairpin connections; Lumarack (or the reverse proxy) then sees the bridge gateway as every client's address, so login throttling becomes one shared bucket and the audit log records the wrong address. Enable `ip6tables` in `/etc/docker/daemon.json` or publish on an IPv4 address only, and check after the first logins that the audit log records real client addresses. The web UI has no audit viewer: read the events through [audit export](CONFIGURATION.md#audit-export) (the `ip` in each event's `details`).
- Two DNS names: one for the app, and one for the BMC proxy with a wildcard record under it:

  | Record | Example | Points at |
  | --- | --- | --- |
  | App | `lumarack.example.com` | the Docker host (or the reverse proxy) |
  | BMC wildcard | `*.bmc.example.com` | the same address |

  BMC panels open on `<endpoint-id>.bmc.example.com`. The app name must not equal the BMC name or sit under it (`lumarack.bmc.example.com` is refused); siblings such as the example are the recommended layout. Use it for Lumarack only: no other service should live under `bmc.example.com`.

- One certificate whose subject alternative names cover **both** `lumarack.example.com` and `*.bmc.example.com`. A wildcard for `*.example.com` does not cover `x.bmc.example.com`. Pick one of the three paths below to get it.

## Choose a certificate path

| Path | Who serves TLS | Certificate from | Renewal restarts Lumarack | Pick it when |
| --- | --- | --- | --- | --- |
| [1. Private CA](#path-1-private-ca) | Lumarack | your own CA | yes, about once a year | an internal network where you can install a root certificate on every operator's machine |
| [2. ACME DNS-01](#path-2-acme-dns-01) | Lumarack | a public CA (Let's Encrypt and others), through certbot or lego | yes, about every 60 days | public DNS for the zone and an API token for it, and no reverse proxy |
| [3. Reverse proxy](#path-3-behind-an-existing-reverse-proxy) | your proxy (the example uses nginx) | any of the above | no | you already run a proxy, or you want renewals without restarts |

**Every restart seals the vault.** Lumarack reads its certificate once at startup, so a new certificate needs a restart, and after a restart an admin has to unseal the vault in the web UI before anyone can open a BMC panel or an SSH session. Plan renewals for paths 1 and 2, or use path 3.

Paths 1 and 2 use [`docker-compose.yml`](../docker-compose.yml) at the root of the repository. Path 3 uses [`deploy/reverse-proxy/docker-compose.yml`](../deploy/reverse-proxy/docker-compose.yml).

## Get the code and settings

The compose files, the reverse-proxy example and the ACME deploy hook come from the repository; Lumarack itself runs from the signed release image. Check out the release you install, so the files match it:

```sh
sudo git clone https://github.com/lumarack/lumarack.git /opt/lumarack
cd /opt/lumarack
sudo git checkout v0.19.0-rc.1   # the release you verify below
sudo cp .env.example .env
sudo nano .env   # set LUMARACK_IMAGE, LUMARACK_HOST and LUMARACK_BMC_DOMAIN
```

`LUMARACK_IMAGE` is the release image by version **and digest**, for example `ghcr.io/lumarack/lumarack:0.19.0-rc.1@sha256:…`, with the digest printed when you verify its signature ([Verifying a release](#verifying-a-release)). Compose then runs exactly the bytes you verified, even if the tag were moved later. To build the image from the checkout instead, see [Building from source](#building-from-source).

`.env` holds settings, never secrets: no passphrase, password, key or token belongs in it or in the compose file. The settings are the `LUMARACK_` variables from [CONFIGURATION.md](CONFIGURATION.md).

To publish on one interface only, set `LUMARACK_HTTPS_PORT=10.0.0.5:443` (address and port). Docker's published ports bypass host firewalls such as `ufw`; restrict who can reach the port with the `DOCKER-USER` chain or by binding to one address.

## Path 1: Private CA

Run the CA part on a machine other than the Lumarack host if you can, and keep `ca/ca-key.pem` offline: whoever holds it can issue certificates your operators' browsers trust. The key is encrypted with a passphrase you choose when it is created and type each time it signs.

Give Lumarack **a zone of its own**, such as `lr.example.com`, with the app at `lumarack.lr.example.com` and the panels under `bmc.lr.example.com`. The root's name constraint then covers only Lumarack's names, not your organisation's whole domain, so a stolen CA key cannot be used against your other services (mail, SSO) in clients that honour name constraints; IP addresses are excluded entirely.

```sh
ZONE=lr.example.com           # a zone used only for Lumarack
APP=lumarack.lr.example.com
BMC=bmc.lr.example.com
umask 077
mkdir -p ca certs

# The root CA, once. Its certificates are valid only for names under $ZONE
# and for no IP address, in clients that honour name constraints.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes256 -out ca/ca-key.pem
openssl req -x509 -new -key ca/ca-key.pem -sha256 -days 3650 \
  -subj "/CN=Lumarack private CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "nameConstraints=critical,permitted;DNS:$ZONE,excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0" \
  -out ca/ca.pem

# The server certificate for both names, valid 397 days.
openssl ecparam -name prime256v1 -genkey -noout -out certs/key.pem
openssl req -new -key certs/key.pem -subj "/CN=$APP" -out certs/server.csr
printf '%s\n' \
  "basicConstraints=critical,CA:FALSE" \
  "keyUsage=critical,digitalSignature" \
  "extendedKeyUsage=serverAuth" \
  "subjectAltName=DNS:$APP,DNS:*.$BMC" > certs/server.ext
openssl x509 -req -in certs/server.csr -CA ca/ca.pem -CAkey ca/ca-key.pem \
  -set_serial "0x$(openssl rand -hex 16)" -days 397 -sha256 \
  -extfile certs/server.ext -out certs/cert.pem
rm certs/server.csr certs/server.ext

openssl verify -CAfile ca/ca.pem certs/cert.pem
```

Copy `certs/cert.pem` and `certs/key.pem` to `/opt/lumarack/certs/` on the Lumarack host, then give the key to the container's user (uid 65532) and nobody else:

```sh
cd /opt/lumarack
sudo chmod 755 certs
sudo chmod 644 certs/cert.pem
sudo chown 65532:65532 certs/key.pem
sudo chmod 600 certs/key.pem
```

Lumarack refuses to start if the key is readable by group or others, or if the certificate does not cover `*.<bmc domain>`.

**Trust the root on operators' machines** (`ca/ca.pem` only, never the key):

- Debian and Ubuntu: `sudo cp ca.pem /usr/local/share/ca-certificates/lumarack-ca.crt && sudo update-ca-certificates`
- Windows (PowerShell as administrator): `Import-Certificate -FilePath ca.pem -CertStoreLocation Cert:\LocalMachine\Root`
- macOS: `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.pem`
- Firefox keeps its own store: import it under Settings → Certificates, or set the `security.enterprise_roots.enabled` policy.

To renew, repeat the server-certificate commands, copy and fix the modes as above, and `docker compose restart lumarack`. Tools such as `step-ca` can automate this; they are not covered here.

Then [start Lumarack](#first-start).

## Path 2: ACME DNS-01

A public certificate for a wildcard name needs the ACME DNS-01 challenge: the client proves control of the zone by writing a TXT record through your DNS provider's API. Lumarack has no ACME client built in; use certbot or lego on the Docker host, with the deploy hook in [`deploy/acme/lumarack-deploy-hook.sh`](../deploy/acme/lumarack-deploy-hook.sh), which checks that the new certificate matches its key, installs it with the right owner and modes (keeping the previous files as `*.old`), and restarts the container. It runs as root, so it refuses a compose or certificate directory that is a link, is not owned by root, or is writable by group or others: clone the repository with `sudo` as shown above.

**Limit the DNS credential.** It can change your zone. Give it edit rights on this zone only (for example a Cloudflare API token scoped to `Zone.DNS:Edit` on one zone), keep it in a root-only file (`chmod 600`), never in `.env` or a compose file. Better still, delegate only the challenge names with CNAME records (`_acme-challenge.lumarack.example.com` and `_acme-challenge.bmc.example.com`) to a separate zone or an [acme-dns](https://github.com/joohoi/acme-dns) server, so the credential cannot touch the rest of your DNS.

The hook's defaults assume the repository at `/opt/lumarack`; set `LUMARACK_COMPOSE_DIR` or `LUMARACK_CERT_DIR` otherwise (see the comments at the top of the hook). Get the first certificate before the first start: the hook's restart fails if the container does not exist yet, which leaves the certificate in place.

With **certbot** and its Cloudflare plugin (other providers have their own `certbot-dns-*` plugin):

```sh
sudo certbot certonly --dns-cloudflare \
  --dns-cloudflare-credentials /root/.secrets/certbot-cloudflare.ini \
  -d lumarack.example.com -d '*.bmc.example.com' \
  --deploy-hook /opt/lumarack/deploy/acme/lumarack-deploy-hook.sh
```

certbot saves the hook with the certificate, and its timer runs it after every renewal.

With **lego** (`/root/.secrets/lego.env` holds the provider's variables, here `CLOUDFLARE_DNS_API_TOKEN=…`):

```sh
sudo sh -c 'set -a; . /root/.secrets/lego.env; set +a; exec lego --accept-tos \
  --email ops@example.com --dns cloudflare --path /etc/lego \
  --domains lumarack.example.com --domains "*.bmc.example.com" \
  run --run-hook /opt/lumarack/deploy/acme/lumarack-deploy-hook.sh'
```

For renewals run the same command with `renew --days 30 --renew-hook /opt/lumarack/deploy/acme/lumarack-deploy-hook.sh` in place of `run --run-hook …`, from a daily cron job or systemd timer.

**Each renewal restarts Lumarack and seals the vault** until an admin unseals it. With certbot, `--deploy-hook` runs only when a certificate was actually renewed (roughly every 60 days). If that is not acceptable, terminate TLS in a reverse proxy instead (path 3). There the hook reloads nginx and leaves Lumarack running; since certbot and lego run hooks without your shell's variables, point them at a small wrapper, `/usr/local/sbin/lumarack-proxy-hook` (mode `0755`, owned by root):

```sh
#!/bin/sh
export LUMARACK_TARGET=proxy LUMARACK_COMPOSE_DIR=/opt/lumarack/deploy/reverse-proxy
exec /opt/lumarack/deploy/acme/lumarack-deploy-hook.sh
```

Then [start Lumarack](#first-start).

## Path 3: Behind an existing reverse proxy

The proxy terminates TLS for the app name and every `*.bmc.example.com` name, and passes plain HTTP to Lumarack over a network only the proxy can reach. Lumarack trusts the proxy's address, and nothing else, to tell it the client's address and that the browser used HTTPS.

The example in [`deploy/reverse-proxy/`](../deploy/reverse-proxy/) runs nginx (the unprivileged official image) in front of Lumarack:

- Lumarack listens on `0.0.0.0:8080` without TLS on an internal network (`backend`, `172.31.255.0/29`) shared only with nginx, plus an outbound network for BMCs and SSH hosts. Nothing of Lumarack is published on the host.
- `LUMARACK_TRUSTED_PROXIES` is nginx's fixed address on that network, `172.31.255.2`, not the whole subnet. Requests from any other address get `403` and no page.
- nginx publishes port 443 and serves one certificate for both names from `deploy/reverse-proxy/certs/` (from path 1 or 2; owner uid 101, the nginx user, mode `0600` for the key). It refuses TLS handshakes for any other name.

```sh
cd /opt/lumarack/deploy/reverse-proxy
sudo cp ../../.env.example .env   # set LUMARACK_IMAGE, LUMARACK_HOST and LUMARACK_BMC_DOMAIN (no ports)
sudo mkdir -p certs               # copy cert.pem and key.pem into it
sudo chmod 755 certs && sudo chmod 644 certs/cert.pem
sudo chown 101:101 certs/key.pem && sudo chmod 600 certs/key.pem
sudo docker compose up -d
```

Run every `docker compose` command for this stack from `deploy/reverse-proxy`. Renewing the certificate needs only `docker compose exec proxy nginx -s reload`; Lumarack keeps running and the vault stays unsealed.

### Rules for any reverse proxy

If you use another proxy (Caddy, HAProxy, Traefik, a load balancer), it must do what [`lumarack.conf.template`](../deploy/reverse-proxy/lumarack.conf.template) does:

1. **Serve both names with TLS 1.2 or later**, by SNI: the app name and `*.<bmc domain>`, with a certificate covering both. Browsers must reach Lumarack only over `https`.
2. **Pass the original `Host` header** unchanged (nginx `proxy_set_header Host $host;`). The host name decides whether a request reaches the app or a BMC panel, and it must be in `allowed_hosts` or under `bmc.domain`. Lumarack never reads `X-Forwarded-Host` or `Forwarded`.
3. **Set `X-Forwarded-For` to the client's address**, replacing what the client sent (or at least appending the client's address last), and **`X-Forwarded-Proto: https`**. Lumarack uses the client address for login throttling and in the audit log.
4. **Forward WebSocket upgrades** (`Upgrade` and `Connection` headers, HTTP/1.1 to Lumarack) with long idle timeouts (an hour): the SSH terminal, SFTP and BMC consoles use them.
5. **Stream, do not buffer**, request and response bodies (SFTP uploads and downloads, backups), and set no body size limit of its own; Lumarack bounds requests itself.
6. **Leave cookies, caching and headers alone:** set or rewrite no cookies, cache nothing, add no CORS headers, and add no `Strict-Transport-Security` with `includeSubDomains` for a domain Lumarack does not own. Lumarack sends its own security headers.
7. **Keep the hop to Lumarack private:** plain HTTP from proxy to Lumarack only on loopback or a network nothing else can reach, and set `trusted_proxies` to the proxy's address only. Never list client networks.
8. **Do not log request headers or bodies.** A login typed on a BMC's own page passes through the proxy. If you must log headers for `*.<bmc domain>`, mask `Authorization`, `X-Lumarack-Authorization`, `Password`, `X-Auth-Token` and `XSRF-TOKEN`.

### Why BMC names must not share cookies with the app

The app (`lumarack.example.com`) and the BMC panels (`<endpoint-id>.bmc.example.com`) are **same-site**: they share the registrable domain `example.com`. Each BMC panel runs its vendor's JavaScript, which Lumarack treats as untrusted. Lumarack keeps the two apart: the app's cookies use the `__Host-` prefix (exact host, no `Domain`), each panel's proxy cookie is bound to its own endpoint host, the app's API refuses requests from other origins, and panels get no CORS access. A proxy can undo this:

- A cookie set with `Domain=example.com` (or `Domain=bmc.example.com`) is sent to every BMC panel's host, and if it is not `HttpOnly`, vendor JavaScript on any panel can read it.
- A BMC origin can set such a parent-domain cookie itself ("cookie tossing"), which then reaches your other services under `example.com`.

So: never configure the proxy, or any single sign-on layer in front of it (oauth2-proxy, Authelia, Authentik forward-auth), to set cookies on a domain that covers `bmc.example.com`, and do not run other web services under `bmc.example.com`. If your SSO layer sets a parent-domain cookie, keep Lumarack's names out of its cookie domain, or give Lumarack a zone of its own.

## First start

From the directory of the compose file you use:

```sh
sudo docker compose up -d
sudo docker compose logs lumarack
```

Until setup is complete, anyone who reaches the port and holds the setup token can create the first admin. **Complete setup from the host's shell first**; it needs no token and never sends the passphrase over the network:

```sh
sudo docker exec -it lumarack lumarack admin setup --data-dir /data
```

Then open `https://lumarack.example.com`, log in, and unseal the vault with the passphrase you chose. To keep the web UI unreachable until then, start with `LUMARACK_HTTPS_PORT=127.0.0.1:443` in `.env` and remove it after setup (then `docker compose up -d` again).

Alternatively, the log shows a **first-run setup** block with a one-time setup token, valid for an hour and usable once: open the web UI, enter it, and create the first admin and the unseal passphrase there.

Admin commands read `LUMARACK_DATA_DIR` (set to `/data` in the image) and `LUMARACK_CONFIG`, like the server; the examples still pass `--data-dir /data`. They need `-it` when they ask for a password or passphrase. See [RECOVERY.md](RECOVERY.md).

**Keep the unseal passphrase** in a password manager or a sealed offline record. Lumarack cannot recover it. Create a [recovery key](RECOVERY.md#the-vaults-recovery-key) after the first unseal: without the passphrase and without that key every stored credential is lost.

### Your first workspace

Hosts live in workspaces, and a new install has none. Under **Administration**, **Workspaces**, create one; you join it as its admin. A workspace can be renamed there, and deleted once its folders, hosts, credentials and recordings are gone. Then open **Hosts** to add folders and hosts. To give others access, add their accounts under **Administration**, **Users and sign-in** (each gets a one-time password, shown once), then add them to the workspace under **Members**.

Being an instance admin gives no access to a workspace's hosts by itself: join it first (**Join as admin**, which is audited).

### Optional: single sign-on

Users can sign in through an OpenID Connect identity provider (Keycloak, Microsoft Entra ID, Google Workspace, Authentik). It is set up in the config file's `oidc` section and needs HTTPS; see [Single sign-on](CONFIGURATION.md#single-sign-on-openid-connect). Local password login stays as the break-glass path.

## Unsealing after a restart

The vault starts sealed after every start of the container: an upgrade, a certificate renewal, a host reboot or `restart: unless-stopped` after a crash. Until an admin unseals it in the web UI, Lumarack opens no BMC panel or SSH session and polls no BMC. This is deliberate; the passphrase is never stored on the server.

### Optional: an unseal key file

A vault with a key-mode unseal slot can unseal itself at startup from a key file (base64 of 32 random bytes). A key slot is created only when restoring an encrypted backup with `lumarack admin restore --key-file` ([RECOVERY.md](RECOVERY.md)); it cannot be added to a running install. A key file next to the server trades the "sealed after restart" protection for availability: anyone who can read it and a copy of the database can decrypt every credential.

If you use one:

```sh
sudo mkdir -p /opt/lumarack/secrets && sudo chmod 700 /opt/lumarack/secrets
sudo install -m 600 -o 65532 -g 65532 /path/to/vault.key /opt/lumarack/secrets/vault.key
```

Uncomment the `secrets:` blocks and `LUMARACK_VAULT_KEY_FILE` in `docker-compose.yml`. Compose mounts the file at `/run/secrets/vault_key` with its host owner and mode; Lumarack refuses to start if group or others can read it. Never put the key in `.env`, an environment variable or the data volume, and keep it out of the backups that hold the database.

## Checking health

Both compose files define a container healthcheck that runs `lumarack healthcheck` inside the container (the image has no shell or curl): it asks `/healthz` on the server's own listener with the same settings and exits non-zero when the server does not answer. `docker compose ps` shows the result.

`GET /healthz` answers `{"status":"ok","vault":"sealed"}` (or `"unsealed"`) while the server runs, sealed or not: a sealed server is alive, and restarting it would only seal it again. `GET /readyz` answers 200 only once the vault is unsealed, and 503 before; use it in a load balancer or a deploy script that should wait for the unseal. Both answer only for the app's host name, so probe them by name:

```sh
curl -fsS https://lumarack.example.com/healthz
# from the Docker host itself, without DNS:
curl -fsS --resolve lumarack.example.com:443:127.0.0.1 https://lumarack.example.com/readyz
```

Add `--cacert ca.pem` for a private CA. See `docs/CONFIGURATION.md` ("Health and readiness").

### Metrics and SIEM export

Prometheus metrics are off by default; turn them on with `LUMARACK_METRICS_LISTEN` on a port that is not published to the world, and a token file mounted as a compose secret (`LUMARACK_METRICS_TOKEN_FILE`, owner 65532, mode `0600`). Audit events can stream to a SIEM: `LUMARACK_AUDIT_EXPORT_FILE: "-"` sends them as JSON lines to the container's stdout, a path in a mounted directory writes a file for an agent such as Wazuh's, and `LUMARACK_AUDIT_EXPORT_SYSLOG_ADDRESS` sends RFC 5424 syslog over TLS. Mount a CA file read-only for a private SIEM CA. Details, the line format and how to verify an export: `docs/CONFIGURATION.md` ("Metrics" and "Audit export").

### Virtual media images

Operators can always mount an image on a BMC by URL. To serve images from Lumarack itself, turn on the separate image listener (off by default):

- Mount the image directory read-only, owned by root or user 65532 and not writable by group or others, for example `/srv/lumarack/images:/images:ro`, and set `LUMARACK_VIRTUAL_MEDIA_DIRS: /images`.
- Set `LUMARACK_VIRTUAL_MEDIA_LISTEN` (for example `0.0.0.0:8444`) and publish that port **only on the management network's address** (`10.20.0.5:8444:8444`), never to user networks, and with the same port number on both sides: the image URL carries the container's listen port. Firewall it so that only BMC addresses reach it, in the `DOCKER-USER` chain: `ufw` rules do not apply to published ports.
- Set `LUMARACK_VIRTUAL_MEDIA_PUBLIC_HOST` to the name or address BMCs reach that port at.
- HTTPS is the default: mount a certificate for that name and its key (owner 65532, mode `0600`) and set `LUMARACK_VIRTUAL_MEDIA_TLS_CERT_FILE` and `LUMARACK_VIRTUAL_MEDIA_TLS_KEY_FILE`. Upload the certificate's CA to each BMC that checks it. Only if your BMCs cannot fetch over HTTPS, set `LUMARACK_VIRTUAL_MEDIA_ALLOW_HTTP: "true"` instead: then anyone on the management network can replace the image a server boots, and Lumarack warns about it at every start and in every insert dialog.

Details: `docs/CONFIGURATION.md` ("Virtual media"). The desktop app has no image listener; it mounts by URL only.

### Disk space

Watch the free space of the data volume with your host monitoring. Lumarack never prunes the audit log. Each backup is a full copy of the database: manual and encrypted backups are kept until you delete them, up to three pre-migration copies are kept automatically, and an upgrade needs room for one more. Unauthenticated and refused requests are rate-limited before they reach the audit log; other events are bounded by per-user limits. So the log grows slowly, but it keeps growing.

Run command output lives in `runs/` in the data volume ([CONFIGURATION.md](CONFIGURATION.md) has its limits). Database backups include neither it nor the recordings.

Terminal recordings, when a workspace turns them on, live in `recordings/` in the data volume. They take at most 16 GiB in all and need 1 GiB free: below that, recorded terminals are refused (`docs/CONFIGURATION.md`, "Terminal recordings").

On a full disk, changes to Lumarack's own data (inventory, credentials, users, roles, settings) are refused, because they write their audit event in the same transaction. Logins and setup are undone when their event cannot be written. Actions on devices (power actions, SSH and BMC connections) can still reach the device before their event fails to write; the request then answers with an error and the server log has a `writing audit event` line. Treat any such line as a gap in the audit log. Free space (for example by moving old backups off the volume) and everything works again. There is no audit retention setting.

## Logs

Lumarack logs to the container's standard error (`docker compose logs`). The log holds the setup token until setup is complete, and an `audit chain head` line with an `anchor=SEQ:HASH` value at startup, hourly and at shutdown. Those anchors let `lumarack audit verify --anchor` detect a truncated or rewritten audit log, so ship the log somewhere the database's writers cannot reach (a `journald` or `syslog` logging driver feeding a central log host). Set `LUMARACK_LOG_FORMAT=json` in the compose file for structured logs. Apart from the one-time setup token, shown until setup completes, no log line holds a password, key, cookie or session token.

## Upgrading

Verify the new release first ([Verifying a release](#verifying-a-release)) and back up (below), then:

```sh
cd /opt/lumarack
sudo git fetch --tags
sudo git checkout v<new>   # the release you verified
sudo nano .env             # LUMARACK_IMAGE=ghcr.io/lumarack/lumarack:<new>@sha256:<verified digest>
sudo docker compose up -d
```

Read the release notes first: they say when `.env` or the compose files gained a setting. The signatures cover the image, not the checkout, so review what changed in the files compose reads before starting the new version, for example `git diff v<old> v<new> -- docker-compose.yml deploy/ .env.example`.

When the new version migrates the database, it first writes `backups/pre-migrate-v<from>-to-v<to>-<time>.db` in the data volume and refuses to migrate if that fails (for example on a full disk). Unseal the vault after the upgrade.

### Going back to the previous version

An older version refuses a database that a newer one has migrated (`database has a migration this binary does not know`), so changing `LUMARACK_IMAGE` back is not enough once the upgrade migrated. Restore the copy taken before the migration.

**Everything done since the upgrade is lost**, and that includes security changes: users disabled or removed from a workspace since then have their access again, reset passwords, second factors and certificate pins are back to their old state, and sessions from the copy work until they expire. Redo those changes afterwards. Audit sequence numbers are used again, so point [audit export](CONFIGURATION.md#audit-export) at a new file or stream and keep the old one as the record.

From the directory of the compose file you use, stop the stack and find the copy this upgrade made. The volume is `lumarack-data` unless `LUMARACK_DATA_VOLUME` in `.env` says otherwise; use that name everywhere below.

```sh
sudo docker compose down
sudo ls -l "$(sudo docker volume inspect lumarack-data --format '{{.Mountpoint}}')/backups"
```

Then restore it, with the file's name in place of the one on the first line. Run it as one block: it stops at the first problem, refuses links (the container's user can write in the volume), and moves the newer database into a new directory under `/root` instead of deleting it.

```sh
sudo sh -eu -s -- pre-migrate-v<from>-to-v<to>-<time>.db <<'EOF'
DATA=$(docker volume inspect lumarack-data --format '{{.Mountpoint}}')
test -n "$DATA"
# Nothing may still be using the volume.
RUNNING=$(docker ps -q --filter volume=lumarack-data)
test -z "$RUNNING"
test ! -L "$DATA/backups"
test ! -L "$DATA/backups/$1"
test -f "$DATA/backups/$1"
KEEP=$(mktemp -d /root/lumarack-newer.XXXXXX)
for f in "$DATA"/lumarack.db*; do mv -n "$f" "$KEEP"/; done
for f in "$DATA"/lumarack.db*; do
  test ! -e "$f"
  test ! -L "$f"
done
install -m 600 -o 65532 -g 65532 "$DATA/backups/$1" "$DATA/lumarack.db"
echo "restored; the newer database is in $KEEP"
EOF
```

Only if it printed `restored`, check out the previous release, set its image in `.env` and start:

```sh
sudo git -C /opt/lumarack checkout v<previous>
sudo nano .env
sudo docker compose up -d
```

Unseal with the passphrase that was in use before the upgrade.

## Backups in a container

Backups are written to `/data/backups` inside the data volume ([RECOVERY.md](RECOVERY.md) has the details):

```sh
# A plain database backup (the server can keep running):
sudo docker exec lumarack lumarack admin backup --data-dir /data
# A portable encrypted backup, protected by a separate export passphrase:
sudo docker exec -it lumarack lumarack admin backup --encrypted --data-dir /data
# Copy one off the host's Docker volume (names are printed by the commands):
sudo docker cp lumarack:/data/backups/<name> /secure/place/
```

Instance admins can also create them in the web UI, under **Administration**, **Backups**. A backup inside the same volume does not survive the loss of that volume or host: copy backups elsewhere, keep them private (`chmod 600`), and keep the unseal passphrase, key file and export passphrase apart from them.

### Restoring an encrypted backup

Restore into a new volume; the old one is never touched:

```sh
sudo docker volume create lumarack-restored
sudo chown 65532:65532 lumarack.lrbk   # the container's user must read it
sudo docker run --rm -it --read-only --user 65532:65532 \
  --network none --cap-drop ALL --security-opt no-new-privileges:true \
  -v lumarack-restored:/data \
  -v "$PWD/lumarack.lrbk:/restore/lumarack.lrbk:ro" \
  ghcr.io/lumarack/lumarack:0.19.0-rc.1@sha256:<verified digest> \
  admin restore --data-dir /data /restore/lumarack.lrbk
```

Use the image from `LUMARACK_IMAGE` (or `lumarack:local` when you build from source), at the version the backup was made with or later.

To add a key slot, give the key file to the container's user first (`sudo install -m 600 -o 65532 -g 65532 /path/to/vault.key /opt/lumarack/secrets/vault.key`; restore refuses a key file others can read), then add `-v /opt/lumarack/secrets/vault.key:/restore/vault.key:ro` and `--key-file /restore/vault.key` (before the backup file). Then set `LUMARACK_DATA_VOLUME=lumarack-restored` in `.env` and run `sudo docker compose up -d`. Compose warns that the volume was not created by Compose; that is expected. Unseal with the new passphrase.

## Verifying a release

Every release is built by the [release workflow](../.github/workflows/release.yml) in GitHub Actions from the tagged commit and signed there with [cosign](https://docs.sigstore.dev/) keyless signing: the signature's certificate names that workflow at that tag, it is issued through GitHub's OIDC provider and recorded in the public Rekor transparency log, and no signing key exists that could be stolen. Each release has:

| File | What it is |
| --- | --- |
| `lumarack_<version>_linux_amd64.tar.gz`, `…_linux_arm64.tar.gz`, `…_windows_amd64.zip` | the server binary (frontend embedded), `LICENSE`, `README.md`, `SECURITY.md` |
| `<archive>.sbom.json` | an SPDX software bill of materials for each archive |
| `lumarack-desktop_<version>_windows_amd64_setup.exe` | the desktop app's installer ([Desktop app](#desktop-app-windows)) |
| `lumarack-desktop_<version>_windows_amd64.exe`, `….exe.sbom.json` | the desktop app itself, to run without installing, and its SPDX SBOM |
| `lumarack-desktop_<version>_linux_amd64.deb`, `….rpm`, `….tar.gz`, `….tar.gz.sbom.json` | the Linux desktop app for Ubuntu and Debian, for Fedora, and as a tarball for other distributions, with the SPDX SBOM of its binary ([Desktop app](#desktop-app-linux)) |
| `checksums.txt` | SHA-256 of every archive, desktop file and SBOM |
| `checksums.txt.sigstore.json` | the cosign signature bundle for `checksums.txt` |
| `ghcr.io/lumarack/lumarack:<version>` | the image for `linux/amd64` and `linux/arm64`, running the same binaries, signed, with an SBOM and build provenance attached |

A pre-release such as `0.19.0-rc.1` is marked **Pre-release** on GitHub, and its image has only its exact version tag: `latest` and `0.19` do not move to it.

Install only versions listed as published releases on the [releases page](https://github.com/lumarack/lumarack/releases). The workflow pushes and signs the image before the maintainer reviews and publishes the draft release, so the image of an abandoned draft would still verify.

You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3 or later and `jq`; the [GitHub CLI](https://cli.github.com/) is optional, for attestations. Set the version and the exact identity every signature must carry; a pattern could also accept a branch or another workflow.

```sh
VERSION=0.19.0-rc.1
IDENTITY="https://github.com/lumarack/lumarack/.github/workflows/release.yml@refs/tags/v$VERSION"
ISSUER="https://token.actions.githubusercontent.com"
```

### The image

```sh
cosign verify --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  "ghcr.io/lumarack/lumarack:$VERSION" > verified.json
DIGEST=$(jq -r '.[0].critical.image."docker-manifest-digest"' verified.json)
echo "LUMARACK_IMAGE=ghcr.io/lumarack/lumarack:$VERSION@$DIGEST"
```

`cosign verify` fails unless a signature with that identity and issuer covers the image's digest. Put the printed `LUMARACK_IMAGE` line in `.env`. Never use `latest` or `1.0` there: they move to each new release. The image's SBOM and build provenance can be read with `docker buildx imagetools inspect "ghcr.io/lumarack/lumarack:$VERSION@$DIGEST" --format '{{ json .SBOM }}'` (or `.Provenance`).

### A downloaded binary

```sh
BASE="https://github.com/lumarack/lumarack/releases/download/v$VERSION"
FILE="lumarack_${VERSION}_linux_amd64.tar.gz"
curl -fsSLO "$BASE/checksums.txt" -O "$BASE/checksums.txt.sigstore.json" -O "$BASE/$FILE"
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" checksums.txt
sha256sum --ignore-missing -c checksums.txt
```

Both must succeed, and `sha256sum` must print `lumarack_…: OK` for your file: the signature proves that `checksums.txt` came from the release workflow at that tag, and the checksum that your file is the one it lists. On Windows, after `cosign verify-blob`, compare `(Get-FileHash lumarack_<version>_windows_amd64.zip).Hash` with the line in `checksums.txt`. `winget install sigstore.cosign` installs cosign under the name `cosign-windows-amd64`: open a new terminal and run `Set-Alias cosign cosign-windows-amd64` first.

The archives also carry GitHub build-provenance attestations, which name the workflow run, commit and runner:

```sh
gh attestation verify "$FILE" --repo lumarack/lumarack \
  --signer-workflow lumarack/lumarack/.github/workflows/release.yml \
  --source-ref "refs/tags/v$VERSION" --deny-self-hosted-runners
```

A signature proves where and from which commit a release was built, not that the code is free of bugs. Report a release that fails verification as a security issue ([SECURITY.md](../SECURITY.md)).

## Building from source

To build the image from the checkout instead of running the release image, set `LUMARACK_IMAGE=lumarack:local` in `.env` and add the build override to the `docker compose` commands that start the stack:

```sh
sudo docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
```

For path 3, run the same from `deploy/reverse-proxy`, which has its own `docker-compose.build.yml`. The source build uses the [`Dockerfile`](../Dockerfile): the same runtime image and hardening as the release image, but a binary compiled on your host, which nothing signs. Upgrade by checking out a reviewed tag (not the tip of `main`) and building again.

## What the container does for you

`docker-compose.yml` runs Lumarack as uid and gid 65532 on a distroless image (no shell, no package manager), with a read-only root filesystem, every Linux capability dropped, `no-new-privileges`, core dumps off, and a small private `tmpfs` at `/tmp`. Everything it writes goes to the `/data` volume, which the image creates owned by 65532 with mode `0700`. Keep these settings; Lumarack needs none of the dropped privileges. The image holds no secret and no configuration beyond `LUMARACK_DATA_DIR=/data`.

Lumarack makes no outbound connection you did not configure: only to the BMCs, SSH hosts and Telnet targets in its inventory, the networks you allow discovery to scan (on demand, or daily or weekly on a schedule a workspace admin sets), your identity provider, your syslog receiver, and the mail servers and webhooks a workspace admin sets up for alerts. Hosts that an admin chose for alerts are checked in the background every 5 minutes, and schedules run at their times. It sends no telemetry.

## Windows hosts

The container is the supported way to run Lumarack. For the bare binary on Windows, read the crash-dump note in [CONFIGURATION.md](CONFIGURATION.md#windows-crash-dumps) and restrict the data directory with ACLs; a verified way to keep Windows Error Reporting from writing full dumps is still to be confirmed (T6.3).

## Desktop app (Windows)

The Lumarack desktop app runs Lumarack for one person on one Windows 10 or 11 computer (64-bit), with no server. It listens only on `127.0.0.1`, on a random port, and serves that port only to programs of your own Windows account. The design is in [T8.D1](tasks/T8.D1-desktop-shell.md), [T8.D2](tasks/T8.D2-desktop-proxy.md), [T8.D5](tasks/T8.D5-installer.md), [T8.D6](tasks/T8.D6-update-notify.md) and [cmd/desktop/README.md](../cmd/desktop/README.md).

### Verifying the desktop app

**The installer and the app are not Authenticode-signed yet.** When you start the installer, Windows SmartScreen shows "Windows protected your PC" and "Unknown publisher". That means only that Windows cannot tell who made the file. It is not a malware finding, and it is not proof that the file is genuine either. Until releases are signed, the check below is what tells you the file came from this repository's release workflow and was not changed. Do it before you click **More info → Run anyway**, and never run an installer that fails it.

In PowerShell, with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3 or later on your `PATH`. `winget install sigstore.cosign` installs cosign under the name `cosign-windows-amd64`: open a new terminal and run `Set-Alias cosign cosign-windows-amd64` first.

```powershell
$Version = '0.19.0-rc.1'
$File = "lumarack-desktop_${Version}_windows_amd64_setup.exe"
$Identity = "https://github.com/lumarack/lumarack/.github/workflows/release.yml@refs/tags/v$Version"
$Issuer = 'https://token.actions.githubusercontent.com'
$Base = "https://github.com/lumarack/lumarack/releases/download/v$Version"
foreach ($f in 'checksums.txt', 'checksums.txt.sigstore.json', $File) { Invoke-WebRequest -UseBasicParsing "$Base/$f" -OutFile $f }
```

```powershell
cosign verify-blob --bundle checksums.txt.sigstore.json --certificate-identity $Identity --certificate-oidc-issuer $Issuer checksums.txt
```

```powershell
$line = Get-Content checksums.txt | Where-Object { $_ -match "^[0-9a-f]{64}  $([regex]::Escape($File))$" }
if ($line -and ($line -split '  ')[0] -eq (Get-FileHash $File -Algorithm SHA256).Hash.ToLower()) { "OK: $File" } else { "FAILED: do not run $File" }
```

`cosign verify-blob` must print `Verified OK`, and the last command must print `OK`. The signature proves that `checksums.txt` came from the release workflow at that tag, and the hash proves that your file is the one it lists. Use the same steps for `lumarack-desktop_<version>_windows_amd64.exe` if you want the app without installing. With the [GitHub CLI](https://cli.github.com/) you can also check the build-provenance attestation, which names the workflow run, commit and runner:

```powershell
gh attestation verify $File --repo lumarack/lumarack --signer-workflow lumarack/lumarack/.github/workflows/release.yml --source-ref "refs/tags/v$Version" --deny-self-hosted-runners
```

### Installing

Run the verified installer. It installs for your Windows account only, without admin rights, into `%LOCALAPPDATA%\Programs\Lumarack`, and adds **Lumarack** to the Start menu and to **Settings → Apps → Installed apps**. It adds no service and nothing that starts with Windows, and it downloads nothing.

- **WebView2:** the app needs the Microsoft Edge WebView2 Runtime, which Windows 11 and current Windows 10 already have. If it is missing, the installer says so and stops. Install the Evergreen runtime from [Microsoft](https://developer.microsoft.com/microsoft-edge/webview2/), then run the installer again.
- **Unattended:** `lumarack-desktop_<version>_windows_amd64_setup.exe /S` installs silently, and `/D=<folder>`, given last and without quotes, chooses another folder inside your user profile. Exit codes: `0` installed, `2` Lumarack is running (close it), `3` not 64-bit Windows 10 or later, `4` no WebView2 runtime, `5` the folder is outside your profile (other users of the computer could change the program there) or inside `%LOCALAPPDATA%\Lumarack`.
- **Upgrading:** close Lumarack and run the newer installer. It replaces the program in place and keeps your data, which the new version migrates at its first start (after a backup, as on the server). Going back to an older version is not supported.
- **Without installing:** the verified `lumarack-desktop_<version>_windows_amd64.exe` runs from any folder and uses the same data directory.
- **From source:** `make desktop` (Go and Node, as for the server) writes `bin/lumarack-desktop.exe`. `make desktop-installer` builds the installer too, on Windows, with NSIS 3.13 (see the [Makefile](../Makefile)).

### Using it

- **First start:** choose the vault passphrase (12 characters or more; it cannot be recovered without a recovery key, which you can create later under **Administration**, **Vault**). If you tick **Unlock with the system keychain**, the Windows Credential Manager keeps an unseal key for your account, so the vault opens at start. Any program running as you can then open it too. Leave it off to type the passphrase at every start. You can change it later under **Administration**.
- **Data:** everything is in `%LOCALAPPDATA%\Lumarack`, which only your account and SYSTEM can open: the database, `backups\`, `recordings\`, the WebView profile and `desktop.log`. Back it up like any folder, and use encrypted backups (**Administration**, **Backups**) for copies that leave the computer. The Credential Manager key is not in the folder, so a restored copy needs the passphrase.
- **BMC panels** open in your default web browser, each on its own address `http://<endpoint-id>.lumarack.localhost:<port>`, through the same pinned proxy as the server. Use Edge, Chrome or Firefox: they resolve `*.localhost` to this computer. A panel stops working when you lock the app or close it.
- **Serial console:** **Serial console…** (in the **Tools** menu above the host tree) opens a COM port of this computer, for switches, firewalls and server serial ports. Not yet tried with a real adapter.
- **Port forwards** (in an SSH endpoint's detail) open `127.0.0.1:<local port>` on this computer to a destination as the SSH host sees it, like `ssh -L`. Any program you run can use an open forward, and so can any web page open in your browser, BMC panels included; other Windows accounts cannot. Stop a forward when you are done with it, above all one to a plain-HTTP or WebSocket service. Lock stops every forward. There are no remote or SOCKS forwards.

- **Updates:** after setup, Lumarack asks once whether to check for updates. Until you answer, and whenever the check is off, it makes no call. When it is on, it asks GitHub's API for this repository's latest releases at start and then once a day, and tells you when a newer version exists. The request carries no account, token, install ID or version: only what any HTTPS request shows (your address and the time) and the User-Agent `lumarack-desktop`. Lumarack never downloads or installs anything itself: **Open release page** opens the release in your browser, and you verify and install it as above. Change it, or include prereleases, under **Administration → Updates**. A build from source never checks.

### Uninstalling

Close Lumarack, then uninstall it from **Settings → Apps → Installed apps**. The uninstaller removes the program, its Start-menu entry and its Installed-apps entry, and **keeps your data** in `%LOCALAPPDATA%\Lumarack`, so a later install finds your vault again.

To delete your data as well, tick **Delete my data** in the uninstaller and confirm. That deletes `%LOCALAPPDATA%\Lumarack` (vault, hosts, backups and recordings on this computer) and the Lumarack key in Credential Manager, for good. Encrypted backups you copied elsewhere are not touched. A silent uninstall (`"%LOCALAPPDATA%\Programs\Lumarack\Uninstall Lumarack.exe" /S`) never deletes data.

If the data could not be deleted (the uninstaller says so, usually because Lumarack or its WebView was still running), delete it by hand: close Lumarack, delete the `%LOCALAPPDATA%\Lumarack` folder and any `%LOCALAPPDATA%\Lumarack.removing-…` folder (what a stopped removal left behind), and in **Credential Manager → Windows Credentials** remove the generic credentials whose names start with `Lumarack/vault-key/`.

## Desktop app (Linux)

The Lumarack desktop app runs Lumarack for one person on one Linux computer (x86-64, a GNOME or KDE class desktop), with no server. It listens only on `127.0.0.1`, on a random port, and serves that port only to programs of your own account (it checks the owner of each connection). The window is WebKitGTK, the browser engine your distribution already ships, so it gets the distribution's security updates; no remote page ever loads in it. The design is in [T10.4](tasks/T10.4-desktop-macos-linux.md) and [cmd/desktop/README.md](../cmd/desktop/README.md).

| Your system | File |
| --- | --- |
| Ubuntu 22.04 or later, Debian 12 or later | `lumarack-desktop_<version>_linux_amd64.deb` |
| Fedora 40 or later | `lumarack-desktop_<version>_linux_amd64.rpm` |
| anything else with GTK 3 and WebKitGTK 4.1 (`libwebkit2gtk-4.1`) | `lumarack-desktop_<version>_linux_amd64.tar.gz` |

Only x86-64 is built. There is no AppImage, Flatpak or Snap (they would bundle a WebKitGTK that no longer gets security fixes), and no apt or yum repository: you download a file from the release and verify it first.

### Verifying the desktop app (Linux)

**The packages are not GPG-signed.** `apt` and `dnf` will say the file is not from a repository, which is true. What ties the file to this project is the release's cosign signature over `checksums.txt`, checked below; do it before you install anything as root. With [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3 or later and `sha256sum`:

```sh
VERSION=0.19.0-rc.1
FILE="lumarack-desktop_${VERSION}_linux_amd64.deb"   # or .rpm, or .tar.gz
IDENTITY="https://github.com/lumarack/lumarack/.github/workflows/release.yml@refs/tags/v$VERSION"
ISSUER="https://token.actions.githubusercontent.com"
BASE="https://github.com/lumarack/lumarack/releases/download/v$VERSION"
curl -fsSLO "$BASE/checksums.txt" -O "$BASE/checksums.txt.sigstore.json" -O "$BASE/$FILE"
```

```sh
cosign verify-blob --bundle checksums.txt.sigstore.json --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" checksums.txt
```

```sh
grep "  $FILE\$" checksums.txt | sha256sum -c -
```

`cosign verify-blob` must print `Verified OK`, and the last command must print `<file>: OK`. With the [GitHub CLI](https://cli.github.com/) you can also check the build-provenance attestation:

```sh
gh attestation verify "$FILE" --repo lumarack/lumarack --signer-workflow lumarack/lumarack/.github/workflows/release.yml --source-ref "refs/tags/v$VERSION" --deny-self-hosted-runners
```

### Installing (Linux)

- **Ubuntu, Debian:** `sudo apt install ./lumarack-desktop_<version>_linux_amd64.deb` (the `./` matters; it pulls `libwebkit2gtk-4.1-0` and `libgtk-3-0`).
- **Fedora:** `sudo dnf install ./lumarack-desktop_<version>_linux_amd64.rpm` (dnf says it skipped OpenPGP checks for a local file; that is expected, and it is why the cosign and checksum steps above come first. Never add `--nogpgcheck` to get past an error: there is no signature for dnf to check, so a failure is something else.)
- **Other distributions:** install GTK 3 and WebKitGTK 4.1 from your package manager, unpack the tarball and run `lumarack-desktop` from it. To get a menu entry, copy `io.github.lumarack.Desktop.desktop` to `~/.local/share/applications/` (change `Exec=` to the full path of the binary) and `io.github.lumarack.Desktop.svg` to `~/.local/share/icons/hicolor/scalable/apps/`.
- **From source:** `make desktop-linux` (Go, Node, `libgtk-3-dev`, `libwebkit2gtk-4.1-dev`, `pkg-config`) writes `bin/lumarack-desktop`; `make desktop-linux-packages` builds the three files (see the [Makefile](../Makefile)). Both replace `web/build` with the desktop's frontend, so run `make web` before `make build` afterwards.

The packages install `/usr/bin/lumarack-desktop`, a menu entry and an icon, and nothing else: no service, no autostart entry, no udev rule, no setuid file, and no install or removal script. Check the version with `lumarack-desktop --version`.

### Using it (Linux)

- **First start:** choose the vault passphrase (12 characters or more; it cannot be recovered without a recovery key, which you can create later under **Administration**, **Vault**). If your desktop has a Secret Service (GNOME Keyring, KWallet), the keychain unlock option keeps an unseal key there; without one only the passphrase is offered.
- **Data:** everything is in `$XDG_DATA_HOME/lumarack` (`~/.local/share/lumarack`), mode `0700`, checked at every start: the database, `backups/`, `recordings/`, the WebView's files in `webview/` and `desktop.log`. Back it up like any folder and use encrypted backups (**Administration**, **Backups**) for copies that leave the computer. The keychain item is not in the folder, so a restored copy needs the passphrase. Other users of the computer cannot open the folder or the app's port.
- **Saving files:** every download (exports, files of a host, recordings, run output, encrypted backups) opens your desktop's file dialog. The file is written beside the one you pick under a hidden temporary name and renamed when complete, so a cancelled or failed download leaves your file alone. If the app is killed or the computer loses power in the middle, a hidden `.lumarack-save-*` file can stay in the folder you chose; it holds part of the download, so find it with `ls -a` and delete it.
- **Browser panels and release notes** open in your default browser through `/usr/bin/xdg-open` (from `xdg-utils`); without it, Lumarack shows the address to copy.
- **Updates:** as on Windows (see [above](#using-it)): one question after setup, then a daily check of GitHub's API when on, and **Open release page** to open the release; Lumarack installs nothing itself. Update with the same `apt` or `dnf` command on the next release's verified file.
- **Serial console:** **Serial console…** (in the **Tools** menu) opens a port of this computer. Your account needs access to the device, on most distributions through the `dialout` group. Not yet tried with a real adapter.
- **Two launches:** a second launch focuses the first. Both Wayland and X11 sessions are supported; X11 was tried on a virtual screen only.

### Uninstalling (Linux)

`sudo apt remove lumarack-desktop` or `sudo dnf remove lumarack-desktop` removes the program and **keeps your data**, because it lives in each user's home, not in the package. To delete it as well, quit Lumarack and run `lumarack-desktop --remove-data` **before** removing the package (it deletes the data directory and the keychain item, and refuses while the app runs), or delete `~/.local/share/lumarack` and Lumarack's entry in your keyring by hand.
