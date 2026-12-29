# Lumarack — Architecture and v1 Implementation Plan

## Summary and scope principles

Lumarack is a self-hosted platform that gives one place to reach every layer of a server, from its hardware to its shell. Its distinguishing value is on the BMC side: one-click login to iDRAC, iLO and Supermicro panels without revealing the password, fleet-wide hardware status via Redfish, and network discovery. The SSH terminal and file transfer complement that value.

The plan rests on five principles:

- **One core, two shells.** All business logic lives in a single core written in Go. Web (teams) and desktop (personal) are thin shells.
- **Risky features stay off the web.** Port forwarding, serial console, local shell and a scripting engine are desktop-only or not built at all. X11 and Cygwin-style tooling are out of scope.
- **v1 stays small and solid.** Each release targets one shell and a narrow support matrix. The goal is flawless behavior on supported hardware, not breadth.
- **The UI is a first-class feature.** A fast, well-designed interface is the second pillar of differentiation. The design system is built in the first sprint, not deferred.
- **Organization and separation sit at the center of the data model.** Workspaces, folders and environments define the real boundaries for permissions, credential inheritance and visibility.

## Release plan

v1.0 ships the server mode (web) only. Desktop arrives in v1.1, terminal power features in v1.2, team sync and plugins in v2.

| Release | Shell | Scope | Exit criteria |
| --- | --- | --- | --- |
| v1.0 | Web | Organization model, vault (two unseal modes), users + 3 roles, discovery, inventory, BMC proxy + auto-login, Redfish status and power actions, SSH terminal with tabs and split panes, SFTP, jump hosts, audit log, CSV/JSON/ssh_config import | Auto-login and KVM work on every card in the support matrix; single-command install |
| v1.1 | Desktop (Windows) | Wails shell, local single-user vault, OS keychain, localhost BMC proxy, port forwarding, session recording (.cast); server: Prometheus `/metrics`, `/healthz` reporting sealed or unsealed, audit export to syslog or JSON (for SIEMs such as Wazuh) | Same inventory file can be imported/exported between web and desktop |
| v1.2 | Both | Host statistics bar, multi-screen (pop-out and native windows, saved layouts), Run Command on selected hosts, MultiExec (audited), macros and command snippets, keyword highlighting, Telnet, scheduled scans, virtual media with built-in ISO serving (server only) | Every T9.x task merged; virtual media checked on at least one real BMC |
| v1.3 | Both | YAML runbooks, OIDC/SSO, folder-level permissions, serial console on desktop, macOS and Linux desktop packages | Every T10.x task merged; a folder-scoped member reaches nothing outside their grants (every route called as a scoped member); OIDC sign-in checked against Keycloak and the hosted IdPs chosen; a runbook run with rolling batches on real hosts; the macOS and Linux packages install from a release and pass the T59 isolation checklist on real machines; the serial console checked with a real adapter and console device on Windows and at least one other platform |
| v2 | Both | Desktop as a client of a team server, plugin/driver architecture, scripting engine (desktop only), RDP/VNC (native client on desktop), AI assistant (natural language to a proposed command or runbook, never auto-executed) | — |

### v1.0 hardware support matrix

| Vendor | Card | Auto-login | HTML5 KVM | Redfish |
| --- | --- | --- | --- | --- |
| Dell | iDRAC9 | Yes | Yes | Yes |
| Dell | iDRAC8 | Yes | Limited | Partial |
| HPE | iLO 5 / iLO 6 | Yes | Yes | Yes |
| Supermicro | X11 / X12 / X13 | Yes | Yes | Yes |
| Generic | Any HTTPS panel | No (proxy only) | — | If available |

Cards that rely on a Java-based KVM (iDRAC7, older iLO 4, X9/X10) are not supported in v1. For those, only panel proxying and Redfish/IPMI status are offered.

## Architecture

A Go core, embedded SQLite (cgo-free, modernc) and a single frontend embedded in the binary. The web shell runs the core as an HTTP server; the desktop shell runs the same core and the same frontend inside a Wails window.

Layering rule: packages under `internal/core` know nothing about HTTP, Wails, or each other's database tables. Each package exposes its own repository and service interface. Shells call only those interfaces.

```
cmd/
  server/            # web shell: main, config, HTTP server
  desktop/           # desktop shell: Wails (v1.1)
internal/
  core/
    org/             # folder tree, environments, tags, inheritance resolution
    inventory/       # hosts, endpoints (SSH, BMC, HTTPS)
    vault/           # DEK, unseal, secret encryption
    auth/            # users, sessions, TOTP
    rbac/            # roles and permission checks (single entry point)
    audit/           # hash-chained event log
    discovery/       # CIDR scan, fingerprinting (Redfish, IPMI 623, HTTP)
    redfish/         # status collection, power actions
    sshx/            # SSH client, jump hosts, SFTP
    importexport/    # CSV, JSON, ssh_config, encrypted backup
  bmc/
    proxy/           # subdomain-based reverse proxy, WebSocket
    session/         # BMC session pool and limit handling
    drivers/         # idrac9, idrac8, ilo5, ilo6, supermicro: login flows
    tlslegacy/       # separate TLS client config for legacy cards
  api/               # HTTP handlers, JSON schemas, WebSocket endpoints
  store/             # SQLite connection, migrations
web/                 # frontend (SvelteKit, static build), embedded via go:embed
design/              # design system: tokens, component styles, fonts, brand book
```

BMC drivers implement one interface: `Detect`, `Login`, `KeepAlive`, `Logout`, `RewriteResponse`. Supporting a new card means adding one driver file. The v2 plugin architecture is this interface opened to the outside.

## Organization model

Separation uses four distinct concepts, each with one job: **workspace** for isolation, **folder** for placement and inheritance, **environment** for risk level, **tag** for filtering. Collapsing these into a single "folder" concept is the main source of clutter in competing tools.

| Concept | Purpose | Example | Rule |
| --- | --- | --- | --- |
| Workspace | Hard isolation boundary | Client A, Client B, Our infrastructure | Credentials, jump hosts, audit and user roles belong to a workspace; nothing is shared across workspaces |
| Folder | Tree placement and inheritance | Frankfurt / DC1 / Rack A12 | Unlimited depth; settings inherit downward |
| Environment | Risk level and behavior | prod, staging, lab | Inherited from the folder, overridable per host; drives UI color and confirmation behavior |
| Tag | Free-form filtering | role:db, os:ubuntu24, cluster:percona-1 | key:value form; the basis for smart folders |

### Inheritance

These settings defined on a folder flow down to subfolders and hosts: credential profile (SSH and BMC separately), jump host, SSH username and port, environment, default tags. Each can be overridden at host level.

The UI shows where every setting comes from ("from Frankfurt / DC1"). Invisible inheritance leads to "why is this host connecting with this password?"

### Credential profiles

Passwords are never embedded in hosts. A profile (e.g. "DC1 iDRAC root") is assigned to many hosts or folders. When a BMC password changes, one record is updated. Users can use profiles but cannot view their contents unless their role allows it.

### Smart folders

Saved filters that appear in the tree like folders: "All prod iDRAC9s", "Hosts with alerts", "Discovered in the last 30 days". Bulk power status and MultiExec operate on these views.

### Permission boundaries

In v1.0, roles (admin, operator, viewer) are assigned per workspace. A user can be operator in Client A and viewer in Client B. Folder-level permissions come in v1.3, but the data model supports them from the start.

## User interface

The UI is built around a single three-pane workspace: the organization tree on the left, tabs in the middle (terminal, BMC panel, KVM, SFTP), and the selected host's detail panel on the right. Separate pages exist only for administration (users, vault, discovery).

The visual language, tokens and component styles live in `design/` (see `design/README.md`). Every UI task uses them; no hard-coded colors, sizes or spacing.

### Principles

- **Keyboard first.** A Ctrl+K command palette reaches any host, action or setting in two keystrokes. Tab and split shortcuts follow terminal conventions.
- **One click opens a host.** A click or Enter on a host opens its terminal, or its BMC panel when it has no SSH endpoint. Confirmations, pin checks and permissions are the same as from the detail panel; Telnet is never opened this way.
- **Environment is always visible.** prod tabs and hosts carry a red top edge. Power off and reboot on prod require typing the host name to confirm.
- **Status at a glance.** Each host in the tree shows a small indicator for power state and hardware alerts, collected from Redfish in the background.
- **Dense but calm.** Infrastructure users see hundreds of hosts. Rows are compact, but typography and spacing follow a strict scale.
- **Light and dark themes at equal quality.** Terminal color schemes are selectable independently of the theme.

### Main screens

| Screen | Contents |
| --- | --- |
| Workspace | Tree, tabs, detail panel; tabs split via drag and drop |
| Host detail | Endpoints, inherited settings with their sources, Redfish summary (power, temperatures, fans, alerts), quick actions, recent audit events |
| Fleet status | Table for the selected folder or smart folder: power, health, temperature; multi-select for bulk actions |
| Discovery | CIDR input, live scan progress, results with vendor and type, pick a target folder and add in one click |
| Vault and credentials | Profiles, which hosts use them, last used time |
| Audit | Filterable event stream, session recording player (v1.1) |
| Administration | Workspaces, users, roles, unseal status |

Frontend: SvelteKit with static output. xterm.js for the terminal, Lucide for icons.

## Vault, authentication and RBAC

The vault uses envelope encryption and is fully separate from user login. Users never decrypt the vault; the DEK of an unsealed vault lives only in server memory.

### Vault

- Every secret (password, SSH key, API token) is encrypted with a single data encryption key (DEK, 256-bit) using AES-256-GCM. Each record carries its own nonce and uses its record ID as associated data.
- The DEK is stored as two separate wrapped copies. **Passphrase mode:** wrapped with a key derived from the unseal passphrase via Argon2id. **Key mode:** wrapped with a 256-bit key read from a file or environment variable. The admin enables one or both.
- The service starts sealed. If key mode is enabled it unseals automatically; otherwise an admin unseals it from the web UI with the passphrase. While sealed, users can log in but connections and BMC actions are disabled. A user with TOTP cannot be asked for a code while sealed: they use a recovery code, or an instance admin unseals from the second login step (T1.8).
- Changing the unseal passphrase only rewraps the DEK; secrets are not re-encrypted. DEK rotation is a separate, explicit admin operation (**New data key**, 0.17): every secret is encrypted again in one transaction, after a backup.
- Vault backups wrap the DEK with a separate export passphrase, so a backup is portable independently of the server's unseal key.

### User login

User passwords are hashed with Argon2id. TOTP (RFC 6238, T1.8) is optional; an admin can make it mandatory per workspace for accounts that have a password, and single sign-on leaves the second factor to the identity provider. Sessions use HttpOnly, SameSite=Strict cookies. The users table includes external identity fields (provider, subject) from day one; OIDC fills them in v1.3.

### Roles

| Permission | Admin | Operator | Viewer |
| --- | --- | --- | --- |
| View inventory, Redfish status | Yes | Yes | Yes |
| Connect via SSH, SFTP, BMC panel, KVM | Yes | Yes | No |
| Power actions, virtual media | Yes | Yes | No |
| Edit hosts and folders, run discovery | Yes | Yes | No |
| Server tools: see and change containers, services, cron jobs and logs (when the workspace's policy allows it) | Yes | Yes | No |
| Use a sudo password for the server tools (on hosts where a workspace admin allows it) | Yes | Yes | No |
| View or export credential contents | Yes | No | No |
| View every terminal recording (members see their own) | Yes | No | No |
| Run one command on many hosts (Run Command, MultiExec) | Yes | By grant | No |
| Read and export the workspace's audit log and connection reports | Yes | No | No |
| Manage users, roles, vault, workspaces | Yes | No | No |

All permission checks go through a single function in the `rbac` package. Handlers never implement their own checks.

### Audit

Each event records time, user, workspace, target, action and result. Each record includes the hash of the previous record, so deletion or tampering is detectable. Viewing a credential's contents is itself an audited event.

## BMC proxy, Redfish and discovery

The BMC proxy is subdomain-based and keeps the BMC session server-side. The user's browser only ever sees the application's own cookie; the BMC password and BMC session cookie never reach the browser.

### Request flow

1. The user opens a host's BMC panel. The app issues a short-lived, single-use access ticket and redirects to `<endpoint-id>.bmc.<domain>`.
2. The proxy validates the ticket, runs the RBAC check and writes an audit record.
3. If the session pool holds a valid session for that BMC, it is reused; otherwise the driver's `Login` step authenticates with the credential from the vault.
4. Requests are forwarded to the BMC. Host, Origin and Referer headers are rewritten to the values the BMC expects. The BMC's Set-Cookie headers are kept server-side and not passed to the browser.
5. KVM WebSocket connections are relayed bidirectionally the same way.

### Session pool

BMCs limit concurrent web sessions. The pool shares one session per BMC across multiple users and keeps it alive with `KeepAlive`. Idle sessions are closed with `Logout` after a timeout. For single-user consoles such as KVM, a second user sees "console currently in use by X".

### TLS

The proxy connects to BMCs with a separate TLS configuration from the `tlslegacy` package. It enables legacy protocols and ciphers only on the BMC client; the app's own HTTPS server stays on modern settings. Self-signed BMC certificates are pinned by fingerprint on first connection (TOFU), and later changes raise a warning.

The user-facing side needs a wildcard DNS record and a wildcard certificate. The install docs cover three paths: a private CA, ACME DNS-01 validation, or running behind an existing reverse proxy.

### Redfish

A background collector polls each BMC at a configurable interval (default 5 minutes) and caches power state, overall health, temperatures, fans and active alerts. The UI reads status from this cache and never queries BMCs directly. Power actions (`On`, `GracefulShutdown`, `ForceOff`, `GracefulRestart`) go through Redfish `ComputerSystem.Reset` and are audited.

### Discovery

The scanner sweeps a CIDR range with bounded concurrency. Fingerprinting checks, in order: the unauthenticated `/redfish/v1` service root on 443 (vendor and model), the IPMI Get Channel Authentication Capabilities query on 623/UDP, HTTP header and page title signatures, and the SSH banner on 22. Discovered devices are added to a chosen folder with a suggested credential profile.

## Fleet operations

Fleet operations come in five layers, from interactive to automated: split panes, MultiExec, Run Command, macros, and YAML runbooks. An AI assistant sits on top in a later release. All of them resolve targets through the organization model (folders, environments, tags, smart folders), so "web servers in staging" is a filter, not a hand-picked list.

| Feature | What it does | Release |
| --- | --- | --- |
| Split panes | Several terminals side by side in one tab, drag to split horizontally or vertically | v1.0 |
| MultiExec | Keystrokes typed in one pane are broadcast live to all panes in a group; interactive | v1.2 |
| Run Command | One command runs non-interactively on the selected hosts in parallel; results grid with exit code, duration and output per host | v1.2 |
| Macros | Parameterized, reusable commands (`systemctl restart {{service}}`), personal or shared per workspace, bound to a shortcut or button bar; sendable to the current pane, a MultiExec group or Run Command | v1.2 |
| YAML runbooks | Multi-step jobs (commands, file copy, sudo) run on a target set with rolling batches | v1.3 |
| AI assistant | A question in plain language becomes a proposed command or runbook plus a target filter, shown for review | v2+ |

### Run Command

The user picks hosts in the tree, a smart folder, or a tag filter, types a command, and sees the resolved host list before running. Execution uses non-interactive SSH sessions with bounded concurrency. The results grid shows each host's exit code, duration and the first lines of output; the full output is stored and downloadable. Failed hosts can be re-run with one click.

### YAML runbooks

Runbooks cover simple, repeatable jobs; they do not replace Ansible. A minimal format keeps them readable and the engine small:

```yaml
name: install-nginx
targets:
  tags: [role:web]
  environment: [staging]
strategy:
  batch_size: 5          # hosts per wave
  max_fail_percent: 10   # stop the run above this
steps:
  - name: Install nginx
    run: apt-get install -y nginx
    sudo: true
  - name: Push config
    copy: { src: files/nginx.conf, dest: /etc/nginx/nginx.conf, mode: "0644" }
  - name: Reload
    run: systemctl reload nginx
    sudo: true
```

Runbooks are stored per workspace and versioned. Every run supports a dry run that shows the target list and steps without executing.

### Safety rules

- A separate permission, "run commands on multiple hosts", sits apart from "connect". Admins grant it per workspace.
- Runs that touch prod require typing the environment name to confirm.
- Commands matching destructive patterns (`rm -rf`, `mkfs`, `dd`, `shutdown`, `DROP`) trigger an extra confirmation. This is a guard against mistakes, not a security boundary.
- Every run is audited with the user, command or runbook version, target list and per-host result.

### AI assistant (v2+)

The user asks in plain language, for example "install nginx on the web servers" or "delete /tmp/old.log on the test servers". The model receives the inventory's structure (tag keys and values, environments, folder names, OS) but never credentials or secrets. It returns a structured proposal: a target filter, a command or runbook, a short explanation and a risk level.

The UI shows the resolved host list and the proposal for editing. Nothing runs without explicit approval, and the approved proposal executes through the normal Run Command or runbook engine with full audit. The provider is pluggable: a local model via Ollama, any OpenAI-compatible endpoint, or Anthropic. Admins can disable the assistant or limit what inventory data it may see.

## Data model

All tables live in one SQLite file in WAL mode. Every workspace-scoped table carries `workspace_id`, and every query filters on it. IDs are UUIDv7 (time-sortable).

| Table | Key columns | Notes |
| --- | --- | --- |
| workspaces | id, name, color | Isolation boundary |
| folders | id, workspace_id, parent_id, name, sort_order, settings (JSON) | Settings: environment, credential profiles, jump host, SSH user/port, default tags |
| hosts | id, workspace_id, folder_id, name, setting_overrides (JSON), notes | Overrides of inherited settings live only here |
| endpoints | id, host_id, kind (ssh, bmc, https), address, port, driver, tls_fingerprint | A host can have multiple endpoints |
| tags | id, workspace_id, key, value | key:value |
| host_tags | host_id, tag_id | — |
| smart_folders | id, workspace_id, name, filter (JSON) | Saved filter |
| credential_profiles | id, workspace_id, name, kind, username, secret_ref | The secret itself lives in secrets |
| secrets | id, ciphertext, nonce, created_at, rotated_at | AES-256-GCM with the DEK |
| vault_keys | id, mode (passphrase, key), wrapped_dek, kdf_params | Unseal copies |
| users | id, username, password_hash, totp_secret_ref, external_provider, external_subject | OIDC columns ready for v1.3 |
| memberships | user_id, workspace_id, role | Per-workspace role |
| sessions | id, user_id, last_seen, ip | — |
| redfish_cache | endpoint_id, power, health, sensors (JSON), alerts (JSON), updated_at | Written by the collector, read by the UI |
| discovery_runs | id, workspace_id, cidr, status, results (JSON) | — |
| audit_events | id, ts, user_id, workspace_id, target, action, result, prev_hash, hash | Append-only |

Inheritance resolution lives in the `org` package: for a host it walks the folder chain from the root down, merges settings, then applies host overrides. The result returns every setting together with its source; the UI shows "inherited from" using this.

## v1.0 task list

Tasks are ordered and each is sized to fit one Claude Code or OpenCode session. Phase 1 runs in the order T1.2c → T1.2d → T1.3 → T1.4 → T1.5a → T1.5b → T1.5c → T1.6a → T1.6b → T1.6c → T1.7a → T1.7b → T1.7c. Every task ships with its own tests; the next task starts only after the previous one's tests pass. Detailed prompts for upcoming tasks live in `docs/tasks/`. Security goals (G), threats (T) and the task that controls each threat are in `docs/THREAT_MODEL.md`; security-relevant briefs cite them.

### 0. Foundation

- [x] T0.1 Repo skeleton: directory layout, Go module, Makefile, golangci-lint, CI (test + lint)
- [x] T0.2 `store`: SQLite connection, WAL, migration framework, initial schema
- [x] T0.3 Design system in code: tokens from `design/tokens.json` to CSS variables, base components (button, input, badge, environment tag, host row) as Svelte components
- [x] T0.4 Frontend skeleton: SvelteKit static build, embedded in the Go binary, empty three-pane workspace
- [x] T0.5 Dependency security: govulncheck in `make check` and CI, Dependabot for Go modules, npm (`web/`) and GitHub Actions, weekly

### 1. Security core

- [x] T1.1 `vault`: DEK generation, wrapping in passphrase and key modes, seal/unseal state machine, secret encrypt/decrypt (tests with known vectors)
- [x] T1.2a `auth` core: users, Argon2id, sessions, first-run admin setup (instance admin, setup token)
- [x] T1.2b `auth` HTTP: setup, login and logout endpoints, session cookies, Host and Origin checks, login throttling
- [x] T1.2c Login hardening: per-username limits, progressive backoff, temporary lockout, every attempt reported (audited from T1.4), session defaults 1 h idle / 12 h absolute
- [x] T1.2d Setup hardening: setup token on stderr with 1 h expiry, web setup only on loopback, atomic completion; core dumps off and secret types redacted
- [x] T1.3 `rbac`: single permission function, role table, workspace memberships, admin endpoint for the session policy, a test that enumerates registered routes and fails if any route lacks an authorization declaration (T13)
- [x] T1.4 `audit`: hash-chained append, chain verification command; wire the auth events from T1.2c; log the latest chain hash periodically and document truncation by someone with database write access as an accepted v1.0 risk (T17)
- [x] T1.5a Unseal endpoint: vault status and passphrase unseal for instance admins, with the T1.2c backoff and lockout and every attempt audited
- [x] T1.5b Login screen and logout: API client, start routing, login, logout
- [x] T1.5c Setup screen, sealed-vault banner and unseal form
- [x] T1.6a Forced password change: "password change required" flag, restricted sessions, self-service `POST /api/password`, audited reset and change in core
- [x] T1.6b Admin recovery CLI: `lumarack admin setup` (local first-run setup, no token), `lumarack admin reset-password <user>` with a one-time password and an audit event; document that a lost unseal passphrase cannot be recovered
- [x] T1.6c Password change screen and the forced-change flow in the frontend
- [x] T1.7a Config file and TLS: YAML config with environment overrides, TLS from cert/key files, secure defaults, unseal key file permission check (T9) and key-file unseal at startup
- [x] T1.7b Trusted proxies and exact origins: plain HTTP behind trusted proxies, forwarded client IP and scheme, exact Origin matching, web setup off loopback with TLS or a proxy, `__Host-` cookies and the Host allowlist kept under TLS and proxies (T20, T22)
- [x] T1.7c CSRF tokens: per-session tokens on state-changing requests (T19), sent by the web client (T1.7 must be done before T4.2)
- [x] T1.8 TOTP two-factor login (`docs/tasks/T1.8-totp.md`): T1.8a server (RFC 6238 secret in the vault, two-step login, recovery codes, admin and CLI reset, per-workspace requirement; enrolment switched off until T1.8b; done); T1.8b UI, which switches enrolment on (done) (G1, G3, G4, T89, T95-T99)

### 2. Organization

- [x] T2.1a Workspaces and folder tree: workspace CRUD for instance admins, folder CRUD and move with cycle and depth bounds, every write audited (T12, T18)
- [x] T2.1b Folder settings and inheritance resolution, each setting with its source
- [x] T2.1c Users and memberships: user management, instance admin changes with session revocation (T4), membership endpoints for instance admins and workspace admins
- [x] T2.2a Hosts and endpoints: host CRUD and move, host setting overrides with reference checks, endpoint CRUD with address checks and fingerprint clearing, jump host delete refusal, inherited changes in move events (T12, T18, T26, T44)
- [x] T2.2b Tags and host listing: host tags, effective tags with inherited defaults, tag list, resolved environment in the host list, paged host list (T12, T18)
- [x] T2.2c1 Filter engine: bounded filter language compiled to parameterized, workspace-scoped SQL, `POST /hosts/filter` preview, injection, fuzz and cross-workspace tests (T12, T13)
- [x] T2.2c2 Smart folders: smart folder CRUD and audit, `/smart-folders` routes (T12, T18)
- [x] T2.3a Credential profiles: vault writes in the caller's transaction, profile CRUD for workspace admins (`manage_credentials`) with secrets encrypted in the same audited transaction, key and password checks, matching-kind references, delete refused while referenced (T12, T15, T18)
- [x] T2.3b Reveal, use and usage: audited admin reveal, `Use` for T3.1 and T4.1, profile names in resolved settings, profile usage (T15)
- [x] T2.3c Assignment control: changing which profile a host resolves needs `manage_credentials` (T45)
- [x] T2.4a Workspace shell and tree: Lucide icons, API client methods, workspace picker, keyboard-navigable tree with environment colours, folder and host create, rename and delete, smart folders listed
- [x] T2.4b Moves: drag and drop and keyboard moves, preview of changed inherited settings, refused profile changes explained (T45)
- [x] T2.4c Detail panel: host and folder detail with endpoints, tags and settings with their sources; editing for operators
- [x] T2.4d Ctrl+K command palette: hosts, folders, smart folders and actions
- [x] T2.4e Credential profiles screen: profiles, usage, admin management and audited reveal (T15)

### 3. SSH

- [x] T3.1a Host keys: pinned and pending SSH host keys per endpoint, cleared on address or port changes, admin-only confirmation (`trust_host_keys`) showing the resolved profile, host key scan with resolved-address checks and bounded dial and handshake (G7, G9, T26, T32, T44, T45)
- [x] T3.1b Connect: authentication with `credential.Use` after the host key check, "last used", jump host chains without loops, `Connect` for T3.2 and T3.3, `ssh.connect` audit (G4, G7, G9, T10, T12, T18, T26, T32, T34)
- [x] T3.1c Host key confirmation API and UI: state, admin-only confirm (compare-and-set on the shown fingerprint and record revision) and reset in the host detail panel, showing address, key type, observer, resolved profile, SSH user and the whole jump chain; rate-limited "Fetch key" through the jump chain (G4, G7, T12, T13, T18, T32, T34, T44, T45)
- [x] T3.2a Terminal endpoint: `sshx` terminals over `Connect`, a WebSocket route with exact Origin, CSRF subprotocol and rbac checks before the upgrade, message and connection bounds, per-user caps, rechecks of session, permission, vault and pins, `ssh.session` start and end linked to `ssh.connect` (G1, G3, G4, G7, G9, T4, T12, T13, T14, T18, T19, T22, T23, T25)
- [x] T3.2b Terminal tabs: xterm.js tabs in the middle pane with the WebGL renderer (CSP unchanged), environment on every tab and pane, activity reports from user events only, connection states, Open terminal from the detail panel and the palette, terminal colour tokens (G4, G9, T4, T19, T21, T23, T43)
- [x] T3.2c Split panes: up to four panes per tab, each with its own terminal, host, environment and prod marker; split, focus, resize and close by button, keyboard or drag (a one-pane tab moves still connected, a tree host with one SSH endpoint opens), pane geometry through the CSSOM (CSP unchanged) (G4, G9, T4, T21)
- [x] T3.3a SFTP backend: `sshx` SFTP over `Connect` with one connection held per login session and endpoint, list, streamed download and upload routes outside the request timeout (`Sec-Fetch-Site: same-origin` on downloads, CSRF on uploads), paths refused rather than cleaned, regular files only, attachment downloads with a fixed content type, size, listing, stall and per-user bounds, rechecks of session, permission, vault and pins, `sftp.*` audit without contents (G1, G3, G4, G7, G9, T4, T13, T14, T18, T19, T21, T25, T37)
- [x] T3.3b SFTP pane: files tab and pane with the environment, navigation, download links, upload with progress, overwrite and prod confirmations, opened from the detail panel and the palette (G3, G4, T19, T21, T25, T37)

### 4. BMC

- [x] T4.1a TLS profiles and pinned client: modern (TLS 1.2–1.3) and quarantined legacy (TLS 1.0–1.3, RSA key exchange AES-GCM and AES-CBC-SHA) client profiles, SPKI SHA-256 pin and key type checks inside the handshake, a bounded HTTP client limited to one pinned endpoint (no redirects, proxy or HTTP/2), and a quarantine test for legacy TLS and GODEBUG settings outside `tlslegacy` (G7, T26, T29, T30)
- [x] T4.1b TLS pins: pinned and pending certificates per BMC and HTTPS endpoint, cleared on address or port changes, scan with modern-first fallback, pin check on every dial, admin-only confirmation (`trust_host_keys`) showing the resolved BMC profile, `tls.pin.*` audit (G3, G4, G7, G9, T12, T18, T26, T29, T31, T44, T45)
- [x] T4.1c TLS pin confirmation API and UI: state, rate-limited fetch, admin-only confirm (compare-and-set on the shown fingerprint and record revision) and reset in the host detail panel, showing address, SPKI and certificate fingerprints, key type, TLS version and suite with legacy marked, observer and the resolved BMC profile; the endpoint JSON drops `tlsFingerprint` (G4, G7, T12, T13, T18, T19, T29, T44, T45)
- [x] T4.2a BMC proxy routing and tickets: `bmc.domain` with an SNI-chosen wildcard certificate, Host dispatch between the app and `<endpoint-id>.<bmc.domain>` (the app never served on a BMC host, nor BMC content on the app's), `/api/` refusing same-site and cross-site fetch metadata, 30 s single-use tickets bound to user, app session and endpoint, redemption by top-level navigation into a host-only `__Host-lumarack_bmc` session bound to its endpoint, rechecks of session, permission, vault and pin, `bmc.proxy` audit (G4, G6, G9, T12, T13, T19, T22, T23, T25, T26, T27, T44)
- [x] T4.2b BMC proxy HTTP and rewriting: upstream seam over the pinned client, request and response header rewriting, `Location` checks, the proxy's CSP, size and time bounds, dial failure audit, "Open panel" in the UI (T25–T28, T30)
- [x] T4.2c BMC proxy WebSocket relay: upgrades through the pinned client, Origin checks, message, idle and count bounds, rechecks, `bmc.proxy.relay` audit (T25, T27, T30)
- [x] T4.3a BMC session pool: driver seam (`Login`, `KeepAlive`, `Logout`, `LogoutRequest`) and fake driver, one login per endpoint, pin and BMC profile shared by the users who open its panel (driver logins from the vault only), singleflight login with per-key backoff, KeepAlive after 60 s without traffic, logout 2 min after the last user and at shutdown, 8 h draining, profile changes log out, pin and endpoint changes drop without a logout, the panel's own logout intercepted, `bmc.session` audit (G1, G4, G5, G7, G9, T14, T29, T46, T47)
- [x] T4.3b1 KVM lock in the proxy: one console per BMC held by one proxy session, console stream and viewer page refused with a 423 page naming nobody, released when the holder's last console relay ends (5 s grace), the session ends, the shared BMC session ends or the server shuts down, per-endpoint relay cap 3, `bmc.console` audit (T47)
- [x] T4.3b2 KVM lock in the app: holder shown in the host detail panel to members with `connect`, admin release (`manage_workspace`) closing the holder's console with 4409 and barring that panel from retaking it, `bmc.console.release` audit; console streams have their own relay allowance beside 2 panel sockets per endpoint
- [x] T4.4a Driver seam: driver families per endpoint driver name, `Detect` behind the pin with no credential, cookie or session (cached 1 h, backoff on failure), no match falls back to proxy only, dropped sessions end the shared session with a 60 s loop guard, the panel's own login answered by the proxy and never forwarded, bounded `RewriteResponse` (exact GET paths, 200, four text types, identity, 1 MiB) that never touches headers or CSP, secret-echo checks on driver answers and rewrites (G5, G6, G7, T30, T31, T46, T47, T48)
- [ ] T4.4b Driver: iDRAC9 (built from published sources in 0.13, experimental and off by default; open until tried with a real card)
- [ ] T4.5 Driver: iLO 5 / iLO 6 (built from published sources in 0.13, experimental and off by default; open until tried with a real card)
- [ ] T4.6 Driver: Supermicro X11–X13 (built from published sources in 0.13, experimental and off by default; open until tried with a real card)
- [ ] T4.7 Driver: iDRAC8 (built from published sources in 0.13, experimental and off by default; open until tried with a real card)

### 5. Redfish and discovery

- [x] T5.1a Redfish wire client: bounded reads over the pinned client (1 MiB per body, JSON depth 16 and 100,000 tokens, 32 requests and 45 s per poll, 10 s per request, no redirects), `@odata.id` and action targets confined under their parent on the BMC itself, Systems, Chassis, Thermal or ThermalSubsystem parsed into a sanitized snapshot, `ComputerSystem.Reset` as the user after a fresh `AllowableValues` read, unattended `CollectorClient` and `credential.UseUnattended` for the collector only, fake Redfish service with hostile cases (G1, G7, G9, T30, T31, T44, T49)
- [x] T5.1b `redfish`: collector and in-memory cache (interval, jitter, backoff, staleness, `redfish.collect` audit): T5.1b1 collector core, T5.1b2 `redfish.interval`, `cmd/server` wiring, end-to-end test and caller allowlist (G9, T30, T49)
- [x] T5.1c `redfish`: read API for T5.2 and power actions (`power`, CSRF, rate limits, `redfish.power` audit, T50): T5.1c1 read API (`view`, cache only, G3, T12), T5.1c2 power actions (`PermPower` in the service, a fresh `AllowableValues` read, one action in flight and one per 10 s per endpoint, 20 per user per minute, follow-up polls at 15 s and 60 s, every attempt audited, G4, T18, T50). T5.1 is done
- [x] T5.2 UI: status indicators in the tree, fleet status table, confirmed power actions: T5.2a status client, tree indicators and the detail panel's Redfish section (done; G3, T21, T30), T5.2b fleet status table (done; G3, T21, T30), T5.2c confirmed power actions (done; buttons only for listed types, typed host name for ForceOff and prod off/restart, no optimistic state, T50). T5.2 is done
- [x] T5.3 `discovery`: CIDR scan, fingerprinting, results screen, one-click add; discovery never sends credentials; the brief cites T31 and T33: T5.3a scanner and probes (done; fixed probe bytes only, unpinned `tlslegacy.ProbeTLS` for discovery only, 1,024 addresses inside an allowed range, refused addresses skipped, 32 workers, 100 attempts a second, 20 s per address, 10 min per scan, cancellation, bounded and cleaned answers, G7, T26, T30, T31, T33, T44, T51), T5.3b service, storage and API (done; admin-managed ranges, one scan per workspace, retention, one-click add with no credential and no pin, audit, T18, T31, T33), T5.3c UI (done; discovery page for `edit` members with admin-only range controls, client-side CIDR checks, 2 s progress polling, cancel, results as cleaned text only, add dialog sending only folder, addresses and names, T21, T33, T51). T5.3 is done

### 6. Portability and release

- [x] T6.1 `importexport`: CSV/JSON import and export, ssh_config import, encrypted vault backup, full SQLite online backup (`VACUUM INTO`), automatic backup before migrations run on upgrade: T6.1a formats (done; CSV and JSON readers and writers with CSV-injection neutralising that round-trips, ssh_config parser reading only Host, HostName, Port, User and ProxyJump with IdentityFile as a reference, Include, Match and command keywords never followed or run, size, row, line, depth and token bounds, no credential profile in any format, fuzzed; T35, T36, T37, T38), T6.1b import and export service and API (done; `Export` for `view`, `Preview` and `Import` for `edit`, all-or-nothing apply in one transaction with per-object events, a plan hash binding file, options and workspace, jump hosts and ProxyJump chains resolved inside the workspace only, no secret, profile, pin or ID in any export, 4 MiB request bound, 5,000 hosts and 1,000 folders per import; G1, T12, T15, T34, T35, T38), T6.1c SQLite backups (done; `VACUUM INTO` into a `0600` file created with `O_EXCL` in a `0700` `backups/` directory covered by the permission check, from `lumarack admin backup` and the admin-only `GET`/`POST /api/admin/backups` with server-chosen names and no `.db` download, a backup before every migration of an existing database that refuses to migrate if it fails, the newest 3 pre-migration backups kept, every backup audited; G2, G4, T53), T6.1d1 encrypted backup format (done; `.lrbk` in `vault`: a bounded strict header, the DEK and a per-file CEK sealed under an Argon2id key from a separate export passphrase of at least 16 bytes that must differ from the unseal passphrase, the body in STREAM chunks of AES-256-GCM, every byte authenticated, KDF parameters checked against the floor and ceiling before any Argon2id run, fuzzed; G2, T7, T11, T52), T6.1d2a encrypted backup creation and download (done; `kind: encrypted` from the admin API and `lumarack admin backup --encrypted` with the unseal passphrase or `--key-file`, a `VACUUM INTO` snapshot without sessions in a `0600` temporary file in `backups/` sealed into a `0600` `.lrbk` and deleted on success and failure, a sealed vault refused with 423, an export passphrase equal to an unseal secret refused and audited as `passphrase_reused`, `GET /api/admin/backups/{name}` for instance admins serving only listed `.lrbk` files as same-origin attachments, every creation and download audited; G2, G4, T7, T53), T6.1d2b offline restore CLI (done; `lumarack admin restore --data-dir NEWDIR [--keep-unseal | --key-file F] FILE` into a new or empty directory only, never touching a live database, plaintext decrypted into a `0600` temporary file there and used only after the last chunk authenticates, then integrity, schema version and one secret checked, new unseal slots, sessions emptied and a `backup.restore` event with the backup's audit head and file SHA-256, linked into place without replacing any file, nothing left behind on failure or Ctrl+C; T6.1d complete; G2, G4, T7, T17, T52), T6.1e UI (done; Export for every member and Import for members who may edit in the workspace toolbar and palette, a preview with counts, errors and warnings rendered only as text before an all-or-nothing confirm bound to `plan_hash`, a new admin page with a Backups section for instance admins: database and encrypted backups, the export passphrase typed twice, 16 characters or more, cleared as it is sent, and downloads of `.lrbk` files only; G1, T19, T21)
- [x] T6.2 docker-compose.yml, the three wildcard certificate install paths, README and support matrix (done; a source-build `Dockerfile` on distroless `nonroot` with base images pinned by digest, `docker-compose.yml` for own TLS and `deploy/reverse-proxy/` with nginx, both running as uid 65532 with a read-only root, no capabilities, `no-new-privileges` and core dumps off, no secret in the image, compose file or environment; `docs/INSTALL.md` with a name-constrained private CA, ACME DNS-01 through certbot or lego and a deploy hook, and the reverse-proxy rules including why BMC names share no cookies with the app; `docs/SUPPORT.md` saying that no card has auto-login or a hardware test yet; README rewritten; G2, G6, G8, T9, T20, T39, T53)
- [ ] T6.3 Acceptance test on real hardware: every card in the support matrix (the steps are in `docs/SUPPORT.md`, "Acceptance test for a card")
- [x] T6.4 Signed releases: GoReleaser for binaries and the GHCR image, checksums, SBOM, cosign signatures (done; a version tag alone triggers `release.yml`, whose one job holds `contents`, `packages`, `id-token` and `attestations` write and nothing else, with every action pinned by SHA, every tool by version and no build cache; reproducible `CGO_ENABLED=0 -trimpath` builds for linux amd64 and arm64 and windows amd64 stamped with `lumarack version`; `checksums.txt` over the archives and their SPDX SBOMs, signed with cosign keyless through GitHub OIDC; a multi-arch GHCR image from the same binaries through `Dockerfile.release`, signed, with SBOM and provenance; build-provenance attestations; a draft release the maintainer publishes; compose runs the verified image by digest; `release-check.yml` dry-runs it read-only; `docs/INSTALL.md` says how to verify; T41, T42)

## v1.1 task list

Server tasks are numbered T7.x and need no hardware. Desktop tasks are numbered T8.Dx. The desktop is Windows only in v1.1 (see Decisions); each task after T8.D1 gets its brief when the one before it is merged.

### 7. Server operations

- [x] T7.1 Server operations (`docs/tasks/T7.1-server-ops.md`, done in PR #100): T7.1a `/healthz` (liveness plus sealed or unsealed, nothing else) and `/readyz` (503 while sealed), never on BMC hosts, and `lumarack healthcheck` for the distroless image with a compose healthcheck (T54); T7.1b Prometheus `/metrics`, off by default, on its own listener with a bearer token required off loopback, hand-written text exposition, fixed label values only (T55); T7.1c audit export as JSON lines (file or stdout) and RFC 5424 syslog (TCP+TLS or UDP), pulled from the database with a persisted per-destination cursor, at least once, never blocking audit writes, with the hash-chain fields and `lumarack audit verify-export`; settings in operator config only, changes audited (T17, T56)

### 8. Desktop (Windows)

- [x] T8.D1 Wails shell and local single-user vault with the OS keychain (`docs/tasks/T8.D1-desktop-shell.md`): T8.D1a desktop mode in the core and API (a key slot that can be added and removed, the local user and its in-memory session, lock, setup, Windows Credential Manager and a per-user ACL on `%LOCALAPPDATA%\Lumarack`, no new dependency); T8.D1b the Wails shell in `cmd/desktop` serving the existing API in process with no listener, no bound Go methods, no remote content, and the desktop screens in the frontend; a Windows build in CI (T57-T62)
- [x] T8.D2 Loopback transport, BMC panels and port forwarding (`docs/tasks/T8.D2-desktop-proxy.md`): `internal/compose` shared by both shells; one `127.0.0.1` listener (random port, `SO_EXCLUSIVEADDRUSE`, same-Windows-user peer check) that answers only ticketed WebSocket upgrades for `wails.localhost` (reached through a WebView host-resolver mapping, so the terminal is back) and the unchanged BMC proxy on `<endpoint-id>.lumarack.localhost`, whose panels open in the default browser; local SSH port forwards (`ssh.forward`), loopback only and bounded; lock ends everything (T61, T63-T65)
- [x] T8.D3 Session recording (`.cast`) and the audit player (`docs/tasks/T8.D3-recording.md`, done in PR #103): on server and desktop, off by default, per workspace `off`, `prod` or `all` set by a workspace admin (`recording.policy`), a visible Recording indicator; output and resizes only (no input) as asciinema v2, encrypted under a per-recording key the DEK wraps (the backup's STREAM framing, no new crypto), bounded (32 MiB, 24 h, 16 GiB in all, 1 GiB free), fail closed, retention per workspace; `ssh.recording` start and end events with the file's SHA-256, checked on every read; playback and download in a read-only xterm.js for workspace admins (`view_recordings`) and the user themself, audited as `ssh.recording.read` (T66, T67)
- [x] T8.D4 Inventory file import and export between web and desktop (`docs/tasks/T8.D4-inventory-exchange.md`, done in PR #104, with follow-up fixes in #105 and #106): the T6.1 routes unchanged on both shells; desktop setup and every launch give the local user a workspace (`Local` when there is none, admin of every workspace it is not a member of, audited as `workspace.create` and `membership.set`); Export on desktop opens Save As (the WebView's `showSaveFilePicker`) and streams the export into the chosen file, never saving a refusal; import keeps the WebView's native Open dialog and the bounded body; a hint after import on re-binding credential profiles; `TestCrossModeExchange` moves a seeded inventory server → desktop → server in JSON and CSV with identical results and no secret, profile, pin or ID (G1, T15, T35, T38, T60)
- [x] T8.D5 Installer and release pipeline for the desktop app, with an Authenticode signing slot (`docs/tasks/T8.D5-installer.md`, done in PR #107): a per-user NSIS 3.13 installer (pinned by SHA-256) into `%LOCALAPPDATA%\Programs\Lumarack` with no admin rights, one Start-menu shortcut and no service or autostart, a WebView2 check that fails clearly instead of downloading anything, an uninstaller that keeps `%LOCALAPPDATA%\Lumarack` unless the user ticks "Delete my data" (the app's `--remove-data`: refuses links and a directory in use, removes the Credential Manager key); built reproducibly on `windows-latest` in `release.yml` and smoke-tested (install, start, uninstall), with the app, installer and app SBOM in `checksums.txt` under the cosign keyless signature and build-provenance attestation; mirrored in `release-check.yml`; unsigned for now, with a separate `desktop-sign.yml` workflow and `windows-signing` environment for Azure Artifact Signing that only `WINDOWS_SIGNING=azure` turns on (T62, T68)
- [x] T8.D6 Update notifications for the desktop app, notify only (`docs/tasks/T8.D6-update-notify.md`, done in PR #109): asked once after setup and off until the user says yes, a setting in Administration whose changes are audited (`instance.update_check`); a check in Go (never in the WebView) of this repository's GitHub Releases API at a URL fixed at build time, modern TLS with system roots, a fixed `lumarack-desktop` User-Agent and nothing identifying, bounded size and time, strict parsing and a dependency-free SemVer compare against the build's version, drafts ignored and prereleases only when opted in; at launch and then once a day, with backoff on failure and a log line without the body; the notice shows the version and opens a release page URL rebuilt from that version in the default browser; it never downloads, verifies or runs an installer, and dev builds never check; not on the web server (T62, T69)

### UX

- [x] U1 One "New host" dialog (`docs/tasks/U1-new-host-dialog.md`, done in PR #108): `POST …/hosts` takes optional `endpoints`, `tags` and `settings` and creates them in one transaction from the import's building blocks, with the same checks, events and T45 rule (a non-admin naming a profile is refused, never stripped); a new inherited setting `terminal_font_size` (8 to 32, default 14) used by the terminal on web and desktop, with a per-pane zoom, exported in JSON; the dialog shows every inherited value with its source, picks profiles by name, parses a pasted `user@host:port` locally and can create another (G3, G4, T12, T13, T18, T34, T44, T45)

## v1.2 task list

Tasks are numbered T9.x, in dependency and value order, and each has a brief in `docs/tasks/`. Parts marked a/b/c are separate sessions unless the brief says one PR. Security goal G11 and threats T70–T80 (`docs/THREAT_MODEL.md` section 6.12) cover them. Only T9.9c's acceptance check needs hardware.

### 9. Terminal power features and fleet operations

- [x] T9.1 Host statistics bar (`docs/tasks/T9.1-host-stats.md`): CPU, memory, disk, load, uptime and network for the focused pane's host from one fixed read-only command over that terminal's own SSH connection (a new exec channel per 5 s sample, 64 KiB and 5 s bounds, strict numeric parser, Linux only), plus a hardware chip from the Redfish cache; only where the new inherited setting `host_stats` is on (default off, forced-command warning); one `ssh.stats` event pair per stats session; top or bottom placement per viewer. T9.1a server, T9.1b UI, one PR. No hardware (G11, T70)
- [x] T9.2 Multi-screen (`docs/tasks/T9.2-multi-screen.md`): T9.2a terminal detach and reattach (30 s single-use ticket bound to user, session and terminal, no buffering while detached; done); T9.2b web pop-out windows (same-origin `/popout`, `postMessage` and `BroadcastChannel`; done); T9.2c desktop native windows through `POST /api/desktop/windows` and one window constructor, at most 8, closed by Lock, tickets through an in-process handoff (done); T9.2d per-user preferences store (`user_prefs`) and saved layouts per user and workspace whose restore never connects (done). No hardware (G10, G11, T71, T72)
- [x] T9.3 Run Command (`docs/tasks/T9.3-run-command.md`): T9.3a the `run_fleet` permission (done; admins by role, operators only by a workspace admin's grant on the membership route, viewers never, the grant cleared by any role but operator and kept off by a `CHECK`, audited as `membership.set`; the members UI checkbox moves to T9.3c, as the web app has no members screen yet); T9.3b a server-stored, single-use preview, server-checked typed prod and destructive confirmations, per-host `sshx.Connect` and exec, bounds and rate limits, output encrypted at rest for the run's user and admins, full command text in the encrypted run row and its SHA-256 and first 1 KiB in `fleet.run` audit (4 KiB event limit) (done: `internal/core/fleet`, `sshx.RunCommand`, routes under `/runs` and `/fleet-policy`; see the brief's "T9.3b as built"); T9.3c target picker, preview and results grid (done: `/runs` with the target picker, command editor, preview, typed prod and destructive confirmations, a live results grid, the output viewer, download, cancel, re-run failed and history; `/members` with the run-commands grant for operators; see the brief's "T9.3c as built"). No hardware (G11, T73)
- [x] T9.4 MultiExec (`docs/tasks/T9.4-multiexec.md`): groups of the user's own panes joined with `run_fleet` and a typed prod confirmation; line mode through one server route, audited with SHA-256 and the first 1 KiB, plus a secret-line field audited by length only; live keystroke mode audited by count only; a broadcast marker on every member. One PR (done: T9.4a the group registry, control messages, tagged input frames and `POST …/multiexec/lines` in `internal/api/multiexec.go`; T9.4b the picker, broadcast bar, secret field with prompt detection, live mode and the `broadcast` marker; see the brief's "as built" sections). No hardware (T74)
- [x] T9.5 Macros and command snippets (`docs/tasks/T9.5-macros.md`): personal and shared per workspace (shared written by admins only, every change audited), `{{param}}` expansion in the client with the final text shown before any fleet send, sent to the pane, a MultiExec group or Run Command. One PR (done: T9.5a migration 0016, `internal/core/macro` and `internal/api/macros.go`, macro IDs and revisions in the `fleet.run` and `ssh.multiexec` line events; T9.5b the Macros panel, send dialog with the change flag, button bar, shortcuts and palette entries in `web/src/lib/macros`; see the brief's "as built" sections). No hardware (T75)
- [x] T9.6 Keyword highlighting (`docs/tasks/T9.6-highlighting.md`): literal terms only, xterm.js decorations that never rewrite output, bounded scanning, rules per user in the T9.2d store. One PR (done: the global `highlight_rules` key and `/api/prefs/highlight-rules`; `web/src/lib/terminal/highlight.ts`, the Highlighting dialog and the pane toggle; see the brief's "as built" section). No hardware (T76)
- [x] T9.7 Telnet (`docs/tasks/T9.7-telnet.md`): T9.7a own `telnet_endpoints` table, `telnet.policy` off by default per workspace, targets created by admins only, a bounded hand-written protocol client, direct or through the pinned SSH jump host (done: migration 0017, `internal/core/telnetx`, `sshx.DialThrough`; see the brief's "T9.7a as built"); T9.7b the terminal route and UI with a cleartext banner and a typed prod confirmation (done: the Telnet WebSocket terminal and admin routes, Lumarack's configured addresses refused as targets, the Telnet pane, badges, targets in the detail panel and the New host dialog, the policy setting; see "T9.7b as built"); never a stored credential. No hardware (T77)
- [x] T9.8 Scheduled discovery scans (`docs/tasks/T9.8-scheduled-scans.md`): schedules owned by workspace admins, daily or weekly at a UTC time with jitter, the range checked at save and at every run, paused when the creator stops being a workspace admin, the T5.3 limits, new devices marked and never added. One PR. No hardware (T80)
- [ ] T9.9 Virtual media with built-in ISO serving (`docs/tasks/T9.9-virtual-media.md`): T9.9a image directories from operator config and a separate listener serving tokenised, time-bound, read-only URLs to the bound BMC address only (server only, off by default, HTTPS by default and plain HTTP an admin opt-in with a warning) (done: migration 0019, `internal/vmedia`, the `virtual_media.*` settings and the listener in `cmd/server`; see the brief's "T9.9a as built"); T9.9b Redfish insert, eject and one-time boot as the user with `power`, limits and audit (done: migration 0020, the wire client in `internal/bmc/redfish`, the service in `internal/core/redfish` and the routes under `…/redfish/virtual-media`; see the brief's "T9.9b as built"); T9.9c UI, docs and **a hardware acceptance check on a real iDRAC9 or iLO 5/6** (T78, T79) (UI and docs done: the Virtual media section in the host detail panel and the `virtual_media.*` operator docs; the hardware check is written as a checklist in the brief's "T9.9c hardware check" and has not run; see the brief's "T9.9c as built")

## v1.3 task list

Tasks are numbered T10.x, in dependency and risk order, and each has a brief in `docs/tasks/`. Parts marked a/b/c are separate sessions and PRs unless the brief says otherwise. Security goal G12, boundaries B12 and B13, assets A11 and A12, adversary X9 and threats T81–T94 (`docs/THREAT_MODEL.md` section 6.13) cover them. Several parts wait on decisions in "Open items" below (dependencies, crypto, accounts, hardware); each brief says which.

### 10. Teams, automation and more desktops

- [x] T10.1 Folder-level permissions (`docs/tasks/T10.1-folder-permissions.md`): memberships scoped to folders with additive viewer or operator grants on subtrees (no deny rules, admin stays workspace-wide); T10.1a (done) the model, `rbac.AuthorizeHost` and `AuthorizeFolder`, `ErrScoped` so that every workspace-wide check refuses scoped members, listings that need a typed visible set, the `scoped()` route declaration and the grant routes (security review); T10.1b1 inventory and organization paths, in two parts: T10.1b1a (done) reads (listings, filter engine, smart folder results and hidden definitions, tags, the `ancestor_only` tree, hidden setting sources and jump hosts; export, import and discovery refused), T10.1b1b (done) writes (edits, create under a granted parent, both-ends moves, the jump-host choice rule, grant audit on folder delete and move); Redfish statuses moved to T10.1b2; T10.1b2 connection and action paths, in three parts: T10.1b2a (done) SSH and Telnet (terminal, attach, SFTP, host statistics, forwards, Telnet, credential use on the target host, jump hosts as transit only, their rechecks), T10.1b2b (done) BMC and Redfish (BMC proxy redeem and recheck, KVM lock, Redfish statuses, power, virtual media, BMC credential use on the host), T10.1b2c (done, see "T10.1b2c as built") fleet, MultiExec and own objects (Run Command, `not_permitted` targets, MultiExec, own runs, recordings, macros and layouts); T10.1b2 is done with it; T10.1c split: T10.1c1 members screen and server (done, see the brief's "T10.1c1 as built"); T10.1c2 tree, lists, palette and workspace picker marker (done, see "T10.1c2 as built"); T10.1 is done with it. No hardware (G12, T81, T82)
- [x] T10.2 YAML runbooks (`docs/tasks/T10.2-runbooks.md`): T10.2a (done) a closed YAML schema on the existing `go.yaml.in/yaml/v3` (no aliases, anchors, merge keys or tags), server-quoted parameters, attached files in the database, shared runbooks written by workspace admins with revisions and audit (security review); T10.2b (done) runs through the Run Command engine: a mandatory dry-run preview bound to revision and hosts, the typed prod and destructive confirmations, rolling batches with `max_fail_percent`, `run` and `copy` steps, `sudo -n` only, `sshx.CopyFile` allowlisted to `fleet`, per-step encrypted output and audit (security review); T10.2c (done) UI. Never started by anything but a user's preview and start. Depends on T10.1. No hardware (T83, T84, T85)
- [x] T10.3 OIDC single sign-on, server only (`docs/tasks/T10.3-oidc.md`): T10.3a (done: migration 0025, `internal/core/auth/lifecycle.go` and the admin user and password-login routes; see the brief's "T10.3a as built") user disable (closes T4's gap), passwordless external users, admin link and unlink, the `password_login` setting with an instance-admin break-glass (security review); T10.3b (done: `internal/core/oidc`, `internal/core/auth/external.go`, the `/auth/oidc/` navigation routes and the `oidc` config section; see the brief's "T10.3b as built") the authorization code flow with PKCE, server-side `state`, `nonce` and verifier, an issuer-pinned ID token check, identity by `(issuer, sub)` only, link mode for signed-in users, provisioning off by default (security review; dependencies approved 2026-12-14); T10.3c UI, docs per IdP and the IdP acceptance checklist (run against Keycloak, which the maintainer accepted alone on 2026-12-23) (T86–T90)
- [ ] T10.4 Desktop on macOS and Linux (`docs/tasks/T10.4-desktop-macos-linux.md`): T10.4a portable desktop core (**partly built**: Linux and macOS data directories, Linux Secret Service keychain, Linux UID peer check, openers, `--remove-data` lock; **left for T10.4a2**: macOS Keychain and libproc peer check (need a Mac), export-dialog API, per-platform `DesktopHost`; see the brief): data directories, macOS Keychain and Linux Secret Service (**needs `godbus/dbus/v5` approved**, else passphrase only), UID peer checks, absolute-path openers, a lock for `--remove-data`, a Go-side Save panel for WebKit (security review); T10.4b Linux shell on WebKitGTK with T59's isolation rebuilt, `.deb`, `.rpm` and `.tar.gz` from `release.yml` (**needs a Linux desktop for the manual checks**; **re-split 2026-12-17** into **T10.4a2-linux** (built: per-platform desktop origin, socket ticket bound to session, route and Origin, direct `ws://127.0.0.1` upgrade, desktop CSP, Save-panel route; see the brief), **T10.4b1** (**built**: `cmd/desktop` runs on Linux with `-tags gtk3`; WebKitGTK isolation (decide-policy, content filter, dead proxy, XDG directories in the data dir) through own cgo in `internal/desktop/webkitguard`, since Wails 3.1.0 has no hooks; the app's origin is `wails://wails`, with the `Origin` WebKitGTK omits added in process; Go-side Save panel; **manual checklist in the brief still to run on a Linux desktop**) and **T10.4b2** (**built**: `.deb`, `.rpm` and `.tar.gz` of the Linux desktop from `release.yml` through pinned nfpm in an unprivileged job, with the desktop's own `LUMARACK_DESKTOP_WS=1` frontend job, exact artifact list, SBOM, checksums and provenance, a clean-container smoke test on Ubuntu 22.04, Debian 12 and Fedora 40, and `release-check.yml` assertions that the server and Windows builds carry no `ws://127.0.0.1`; **first real release run and the manual checklist still to do**)); T10.4c macOS shell on WKWebView, a universal `.app` in a `.dmg`, ad-hoc signed, with a Developer ID and notarization slot off until `MACOS_SIGNING=apple` (**needs a Mac; signing needs an Apple Developer Program membership**) (T91, T92, T93)
- [ ] T10.5 Serial console on desktop (`docs/tasks/T10.5-serial-console.md`): T10.5a ports only from Go's enumeration by opaque id, exclusive open, fixed line settings, BREAK behind a confirmation, audit, on `golang.org/x/sys` (backend decided); **T10.5a built** (`serialx`, Linux and Windows backends, macOS a stub for T10.4c; hardware check outstanding); T10.5b the terminal in the shared registry, tied to a workspace and optionally a host (prod typed), output-only recording, UI; **T10.5b backend and route built** (`internal/api/serial.go`, `recording.PlanSerial`, desktop wiring, Lock and quit; split for size), **T10.5b2 UI built** (port picker, pane, BREAK dialog, prefs key; hardware check outstanding). Windows can start first; macOS and Linux need T10.4a. **Needs a USB-serial adapter and a console device for the acceptance check** (T94)

## Release 0.10: daily use

The maintainer's feedback on `v0.9.0-rc.2` and approved additions, as one branch, one PR and one release (`docs/tasks/R0.10-daily-use.md`, which holds the decisions and the progress table). Security threats T100–T110 (`docs/THREAT_MODEL.md` section 6.15).

- [x] R0.10A Bugs: dialogs that could not be closed; terminals lost on a page change
- [x] R0.10B Terminal area: macro bar and recording, MultiExec entry, 8 panes and layouts, full screen, session recovery, search, copy and paste, links, scrollback, automatic reconnect, statistics visuals
- [x] R0.10C Hosts: "keep both" on import, copies, duplicate, icons, favourites and recent, bulk edit, PuTTY and MobaXterm import, a simpler New host dialog
- [x] R0.10D Keys, settings and design: SSH key generator, resizable side bars, themes and terminal colour schemes, a Settings page, a consistency pass

## Release 0.11: more connection types

A local terminal on the desktop, VNC inside the app, RDP through the computer's own client and a two-sided file view, as one branch, one PR and one release (`docs/tasks/R0.11-connections.md`, which holds the decisions and the progress table). Security threats T111–T131 (`docs/THREAT_MODEL.md` section 6.16).

- [x] R0.11A Local terminal on the desktop (PowerShell, CMD, WSL, Git Bash; the login shell on Linux)
- [x] R0.11B VNC targets and the noVNC viewer, direct, through SSH or through the jump host
- [x] R0.11C RDP targets, opened in Windows' Remote Desktop (Remmina on Linux, an `.rdp` file on the web)
- [x] R0.11D Two-sided file view: this computer and a server (desktop), server to server, a transfer queue, editing
- [x] R0.11E The open findings of 0.10 and the maintainer's feedback on `v0.10.0-rc.1`

## Release 0.12: team server and assistant

The maintainer's feedback on `v0.11.0-rc.1`, saved VNC passwords, the desktop as a client of a team server and the AI assistant, as one branch, one PR and one release (`docs/tasks/R0.12-team-assistant.md`, which holds the decisions and the progress table). Security threats T132–T153 (`docs/THREAT_MODEL.md` section 6.17). Plugins and scripting come after it.

- [x] R0.12A Feedback on 0.11: local terminal confirmation, new tab and duplicate in the tab strip, page layouts, host statistics bar, Lumarack shell prompt
- [x] R0.12B Saved VNC passwords
- [x] R0.12C Desktop as a client of a team server
- [x] R0.12D AI assistant
- [x] R0.12E Open findings and untried items of 0.10 and 0.11

## Release 0.13: logins and directory

The maintainer's feedback on `v0.12.0-rc.1`, logins that are easy to add and change, LDAP and Active Directory sign-in, and the remaining plan tasks as far as they go without hardware, as one branch, one PR and one release (`docs/tasks/R0.13-logins-directory.md`, which holds the decisions and the progress table). Security threats T154–T175 (`docs/THREAT_MODEL.md` section 6.18). Plugins and scripting are planned for after 1.0.

- [x] R0.13A Feedback on 0.12: compact statistics bar, current page in the top bar, theme button, multi-screen view, assistant button and Gemini
- [x] R0.13B Logins with the host, changing passwords and keys, changed and replaced hosts
- [x] R0.13C LDAP and Active Directory sign-in, group mapping for LDAP and OIDC
- [x] R0.13D Experimental BMC drivers where documentation supports them, and the capture kit
- [x] R0.13E Keycloak checklist, Linux desktop checks, hardware checklists, open findings of 0.10 to 0.12

## Release 0.14: daily use, audit page and key install

The maintainer's feedback on `v0.13.0-rc.1`, a page for the audit log, a few fixed reports and the installation of an SSH key on a host, as one branch, one PR and one release (`docs/tasks/R0.14-daily-use-audit.md`, which holds the decisions and the progress table). Security threats T176–T183 (`docs/THREAT_MODEL.md` section 6.19).

- [x] R0.14A Feedback on 0.13: copy and paste with the mouse, double click opens a host, files panel, own tab for a split pane, host menu, About, workspaces renamed and deleted
- [x] R0.14B Audit page: filters, details, export, check of the chain
- [x] R0.14C Reports: connections, hosts without a login, old credentials, hosts not used
- [x] R0.14D Install an SSH key on a host

## Release 0.15: server tools

Docker containers, systemd services, logs and cron jobs of a Linux host in one panel, a recovery key and passphrase change for the vault, and the maintainer's feedback on `v0.14.0-rc.1`, as one branch, one PR and one release (`docs/tasks/R0.15-server-tools.md`, which holds the decisions and the progress table). Security threats T184–T194 (`docs/THREAT_MODEL.md` section 6.20).

- [x] R0.15A Runbooks in the desktop app, and a test that compares what the server and the desktop offer
- [x] R0.15B Server tools: Docker, services, journal, and cron with plain words, next runs and a way back
- [x] R0.15C Feedback on 0.14: editable paste, search in Settings, recent hosts, workspaces on the desktop, runbooks with the assistant, recordings as text
- [x] R0.15D Vault: confirmation before a password is shown, change of the passphrase, recovery key

## Release 0.16: host page

One page for each host with everything about it, actions as root with a sudo password that is asked for and never stored, updates with apt, log files, a page for the workspace's settings and several AI providers, as one branch, one PR and one release (`docs/tasks/R0.16-host-page.md`, which holds the decisions and the progress table). Security threats T195–T201 (`docs/THREAT_MODEL.md` section 6.21).

- [x] R0.16A Host page: overview, terminal, files, Docker, services, logs, cron, updates and BMC in the full window
- [x] R0.16B Sudo: allowed host by host, asked for each time, kept for five minutes in memory
- [x] R0.16C Updates with apt, in a unit of their own on the host, and a restart of the server
- [x] R0.16D Logs by source and files below `/var/log`; names and last runs of cron jobs
- [x] R0.16E Workspace settings page; several AI providers

## Release 0.17: alerts, overview and schedules

Lumarack looks at chosen hosts by itself and sends a message when something is wrong, one page shows all hosts, commands and runbooks run at a set time, updates also with dnf, zypper and pacman, a security check for one host, and the two limits of the vault that 0.15 left open, as one branch, one PR and one release (`docs/tasks/R0.17-alerts-schedules.md`, which holds the decisions and the progress table). Security threats T202–T213 (`docs/THREAT_MODEL.md` section 6.22).

- [x] R0.17A Feedback on 0.16: many tabs, short marks, sortable tables, a Power menu, corrected texts
- [x] R0.17B Updates with dnf, zypper and pacman
- [x] R0.17C Alerts: background checks on chosen hosts, ready-made alerts, email, Slack, Teams and webhooks
- [x] R0.17D Overview of all hosts
- [x] R0.17E Scheduled commands and runbooks
- [x] R0.17F Security check of one host
- [x] R0.17G Fresh proof before a saved password goes to a new address; a new data key for the vault

## Release 0.18: polish

Fixes, simpler screens, measured speed and documentation, no big new feature, as one branch, one PR and one release (`docs/tasks/R0.18-polish.md`, which holds the decisions, the measurements and the progress table). Security threats T214–T216 (`docs/THREAT_MODEL.md` section 6.23).

- [x] R0.18A Feedback on 0.17: empty Terminal and Files, schedules that run once, one host picker with a search by address, tag and folder, a "+" after the open hosts, two hosts side by side
- [x] R0.18B Open points of 0.17
- [x] R0.18C Speed with 1,000 hosts, measured
- [x] R0.18D A shorter top bar, a way in for a new user, contrast in all themes
- [x] R0.18E README with pictures from a demo server

## Release 0.19: BMC logins, SSH keys and Remote Desktop

The findings of the first real BMC cards and of daily use with about 600 hosts, as one branch, one PR and one release (`docs/tasks/R0.19-bmc-logins-keys.md`, which holds the decisions and the progress). Security threats T217–T230 (`docs/THREAT_MODEL.md` sections 6.24 and 6.25).

- [x] R0.19A BMC panels: login by hand and by Lumarack on iDRAC 9, iDRAC 8, Supermicro and iLO, the reason when it fails, Open directly, power actions and virtual media off by default
- [x] R0.19B SSH keys and logins: import of `.ppk` and OpenSSH keys, the passphrase once per start, a login asked for in the terminal, host keys for many hosts, the prompt in a root shell
- [x] R0.19C Host list and desktop app: a renewed session without an error, order of hosts, menu in the search, the strip of open hosts, 1,000 hosts
- [x] R0.19D Remote Desktop inside Lumarack, with a setting for the computer's own client (`docs/tasks/R0.19-rdp-inside.md`, threats T227–T230)

## Release 0.20

- [ ] Own environments with names and colors

### What still blocks 1.0

- [ ] A test on a real BMC card: automatic login and KVM on every card in `docs/SUPPORT.md` (T4.4 to T4.7, T9.9c)
- [ ] The Linux desktop app on a real GNOME desktop with Wayland (T10.4)
- [ ] The serial console with a real adapter and device (T10.5)
- [ ] Signed Windows and Linux packages, or a decision to ship 1.0 without
- [ ] The name secured and the CLA checked by a lawyer (see "Open items")

## Decisions

- Name: Lumarack.
- Releases are large batches (decided 2026-12-22): many commits, one pull request and one release each. 0.10 is daily use, 0.11 more connection types, 0.12 team server and AI assistant, 0.13 logins and directory, 0.14 daily use, audit page and key install, 0.15 server tools and recovery key, 0.16 host page, sudo and updates, 0.17 alerts, overview and schedules, 0.18 fixes and polish, 0.19 BMC logins, SSH keys and Remote Desktop inside Lumarack.
- More 0.19 decisions (maintainer, 2026-12-29): Remote Desktop both ways, inside Lumarack by default; the library `@devolutions/iron-remote-desktop-rdp`, and with it NTLM in the page only, approved after a trial on a real Windows server. This replaces "no embedded RDP" of 0.11. It was first planned as 0.20 and joined 0.19 the same day.
- 0.19 decisions (maintainer, 2026-12-27): BMC power actions and virtual media off by default; a key's passphrase asked once per start; reading `.ppk` and encrypted OpenSSH keys with AES-256-CBC, SHA-1, HMAC-SHA-1, HMAC-SHA-256 and Argon2 approved, never writing them. Own environments with names and colors follow in 0.20.
- 0.18 decisions (maintainer, 2026-12-25): polish only; 1.0 waits for a test on a real BMC card. Ideas for later: temporary access, comparing two servers' packages or files, changing passwords on servers, command suggestions in the terminal, plugins, a macOS app, long-term graphs.
- 0.14 decisions (maintainer, 2026-12-24): a double click opens a host, select copies and right-click pastes by default; Docker, cron and systemd together in 0.15; not planned now: changing passwords on servers. (Alerts by mail or webhook and scheduled commands were left out here, too; 0.17 replaces that.)
- 0.16 decisions (maintainer, 2026-12-24): Lumarack asks for the sudo password every time, never stores it and never takes it from the saved login; a workspace admin allows it host by host. Alerts, scheduled commands, an overview of all hosts and a security check follow in 0.17.
- 0.17 decisions (maintainer, 2026-12-24): Lumarack may log in to a host by itself with the saved login, only on hosts chosen for it, off by default, with commands that only read and never with sudo; commands and runbooks may run at a set time with their owner's rights, on hosts an admin allowed. Not planned now: sudo in the background or on many hosts, stopping processes, deleting containers, editing the system's cron, automatic installation of updates, long-term graphs, command suggestions, Kubernetes, plugins, changing passwords on servers.
- 0.15 decisions (maintainer, 2026-12-24): containers are never deleted, created or entered from Lumarack; no sudo password, ever (replaced in 0.16); cron must explain itself. Not planned now: a process list, ping tools, editing the system's cron.
- 0.13 decisions (maintainer, 2026-12-23): single sign-on accepted with Keycloak alone; LDAP and Active Directory sign-in with one LDAP library; no sign-in with Claude, Gemini or ChatGPT subscriptions; BMC drivers without a capture only as experimental, off by default. BMC hardware checks, the macOS app and serial hardware wait for devices, and 1.0 waits for them.
- Backend: Go (legacy TLS support, single binary, Wails, good fit for code-generation models).
- Frontend: SvelteKit, static build, embedded in the binary.
- License: AGPL-3.0 with a Contributor License Agreement (keeps a future commercial edition possible).
- Desktop v1.1 is Windows only; macOS and Linux desktop packages come in v1.3 (decided 2026-12-06).
- The desktop app and installer ship without Authenticode for now: SmartScreen shows "unknown publisher", and users verify the download with the cosign signature over `checksums.txt` and the build-provenance attestation. The release workflow has a signing slot, off until `WINDOWS_SIGNING=azure`, built for Azure Artifact Signing (formerly Trusted Signing) through OIDC federation (decided 2026-12-06; T8.D5 Decision 4).
- Desktop updates are notify only: the app checks GitHub Releases when the user has said yes, tells them a newer release exists and opens its release page in the default browser. It never downloads, verifies or runs an installer itself. In-app install stays out of scope until Authenticode signing exists (T62); the web server shows no update notice in v1.1 (decided 2026-12-06; T8.D6 Decisions 1 and 7).
- v1.2 decisions (decided 2026-12-06, the plan's recommended answers):
  - T9.1: the host statistics setting `host_stats` is off by default per folder or host, because of forced commands.
  - T9.3 and T9.4: the audit log keeps a command's SHA-256 and its first 1 KiB; the encrypted run record keeps the full text; the UI warns that command lines must not hold secrets.
  - T9.4: the MultiExec line-mode secret-line field (a password field, audited by length only) is enough; live mode is audited by byte count only.
  - T9.7: only workspace admins create Telnet targets.
  - T9.9: built-in image serving defaults to HTTPS; plain HTTP is an admin opt-in with a visible warning, because many BMCs cannot fetch over HTTPS.
- v1.3 decisions (decided 2026-12-14, the plan's recommended answers to all sixteen v1.3 open items; the two about hardware on hand stay open):
  - T10.1: folder grants are additive viewer or operator roles on subtrees; no deny rules; admin stays workspace-wide. A scoped member sees the names of their granted folders' ancestors so the tree keeps its shape.
  - T10.2: only workspace admins write runbooks; `run` steps go through the Run Command engine, never MultiExec, another runbook or a macro; no secrets in runbooks in v1.3 (`sudo -n` only, no vault-backed variables, secret-looking text refused on save).
  - T10.3: Keycloak in a container for the acceptance checklist plus Microsoft Entra ID, with docs for Google Workspace and Authentik and Okta only if a tenant is available; `password_login` defaults to `all` with `admins_only` as an option, never OIDC-only for everyone; just-in-time provisioning off by default, creating users with no memberships, and no group mapping in v1.3.
  - T10.3 dependencies approved: `github.com/coreos/go-oidc/v3` with `golang.org/x/oauth2` (and `github.com/go-jose/go-jose/v4` transitively) for ID token verification.
  - T10.4 dependency approved: `github.com/godbus/dbus/v5` as a direct dependency for the Linux Secret Service keychain.
  - T10.4: Linux packages unsigned beyond the cosign-signed `checksums.txt` and provenance; Linux amd64 only (`.deb`, `.rpm`, `.tar.gz`); macOS 14 or newer. There is no Apple Developer account yet, so T10.4c ships ad-hoc signed with the Developer ID and notarization slot unused; the account is needed before a public macOS release.
  - T10.5: the serial backend is a small one on `golang.org/x/sys`, with no new dependency.

## Open items

- [ ] Secure the name: GitHub org, lumarack.com / lumarack.dev, Docker Hub, trademark check (TMview, classes 9 and 42).
- [ ] Legal review of the CLA draft before accepting the first external contribution.
- [ ] Real hardware available for the v1.0 acceptance test: which iDRAC, iLO and Supermicro models are on hand?
- [x] Should desktop (v1.1) start with Windows only? Yes, Windows only; macOS and Linux in v1.3 (see Decisions).
- [x] v1.2 (T9.1): is the host statistics bar off by default per folder or host (`host_stats`, the plan's choice because of forced commands), or on by default? Decided 2026-12-06: the plan's choice (see Decisions).
- [x] v1.2 (T9.3, T9.4): the audit log keeps a command's SHA-256 and its first 1 KiB, and the run record keeps the full text (the plan's choice, with a UI warning that command lines must not hold secrets). The audit details limit stays at 4 KiB for syslog export. Or should the audit hold only the SHA-256? Decided 2026-12-06: the plan's choice (see Decisions).
- [x] v1.2 (T9.4): MultiExec line mode gets a secret-line field (a password field, audited by length only) so that `sudo` passwords never enter the hash-chained log. Is that enough, or should line mode refuse to send while a member shows a password prompt? Decided 2026-12-06: the plan's choice (see Decisions).
- [x] v1.2 (T9.7): Telnet targets are created only by workspace admins (the plan's choice, since a target is a raw TCP path from the server's network). Or should `edit` members create them inside admin-set address ranges and ports, as discovery does? Decided 2026-12-06: the plan's choice (see Decisions).
- [x] v1.2 (T9.9): built-in image serving over plain HTTP lets a management-network attacker replace the image a BMC boots. Accept HTTP as an option with a warning (the plan's choice), or require HTTPS? Decided 2026-12-06: HTTPS by default, HTTP as an admin opt-in with a visible warning (see Decisions).
- [ ] v1.2 (T9.9c): which real BMC (iDRAC9, or iLO 5 or 6) is available for the virtual media acceptance check?
- [x] v1.3 (T10.1): folder grants are additive viewer or operator roles on subtrees, with no deny rules and admin kept workspace-wide (the plan's choice). Or are deny rules ("operator on the workspace except Rack A12") or folder-level admins needed? Decided 2026-12-14: the plan's choice (see Decisions).
- [x] v1.3 (T10.1): a folder-scoped member sees the names of their granted folders' ancestors so the tree keeps its shape (the plan's choice), or sees each granted folder as a root with no ancestors? Decided 2026-12-14: the plan's choice (see Decisions).
- [x] v1.3 (T10.2): only workspace admins write runbooks, as for shared macros (the plan's choice, against trojan runbooks). Or may members with `edit` and `run_fleet` write them, with the change flag as the only control? Decided 2026-12-14: the plan's choice (see Decisions).
- [x] v1.3 (T10.2): runbook `run` steps are the Run Command primitive and run through its engine, permission, slots and audit; runbooks never drive MultiExec, never start another runbook and have no `macro:` step (the plan's choice). Or should a step reference a shared macro by ID and revision? Decided 2026-12-14: the plan's choice (see Decisions).
- [x] v1.3 (T10.2): no secrets in runbooks in v1.3: `sudo -n` only (hosts need passwordless sudo for the commands used), no vault-backed variables, secret-looking text refused on save (the plan's choice). Or should vault-backed variables be designed now? Decided 2026-12-14: the plan's choice (see Decisions).
- [x] v1.3 (T10.3): which IdPs to target and test? The plan's choice: Keycloak in a container for the acceptance checklist (no account needed) plus Microsoft Entra ID; docs also for Google Workspace and Authentik; Okta only if a tenant is available. Which tenants exist? Decided 2026-12-14: the plan's choice (see Decisions).
- [x] v1.3 (T10.3): OIDC-only login? The plan's choice: `password_login` defaults to `all` and can be set to `admins_only`, so instance admins always keep a password break-glass and the CLI reset works; never OIDC-only for everyone. (Those passwords can have TOTP since T1.8.) Decided 2026-12-14: the plan's choice (see Decisions).
- [x] v1.3 (T10.3, needs approval): ID token verification needs RS256 and ES256, which are outside the vetted crypto list. The plan's choice: `github.com/coreos/go-oidc/v3` with `golang.org/x/oauth2` (and `github.com/go-jose/go-jose/v4` transitively). Alternative: a hand-written verifier for exactly RS256 and ES256 on the standard library, with no new module but more security-critical code to own. Decided 2026-12-14: approved, the plan's choice (see Decisions).
- [x] v1.3 (T10.3): just-in-time provisioning off by default and, when on, creating users with no memberships (the plan's choice); mapping IdP groups to workspace roles or folder grants is left for a later release. Is group mapping needed in v1.3? Decided 2026-12-14: the plan's choice (see Decisions).
- [x] v1.3 (T10.4): signed or unsigned desktop builds? The plan's choice: Linux packages unsigned beyond the cosign-signed `checksums.txt` and provenance (no GPG, no apt or yum repository); macOS ad-hoc signed by default with a Developer ID and notarization slot, and enrolling in the Apple Developer Program before v1.3 ships, because recent macOS makes unsigned downloaded apps hard to open. Enrol, or ship ad-hoc? Decided 2026-12-14: the plan's choice for Linux; macOS ships ad-hoc signed with the notarization slot off, because there is no Apple Developer account yet; enrolling is needed before a public macOS release (see Decisions).
- [x] v1.3 (T10.4, needs approval): `github.com/godbus/dbus/v5` as a direct dependency for the Linux Secret Service keychain (already in the module graph through Wails). The plan's choice: approve; otherwise Linux offers passphrase unlock only. Decided 2026-12-14: approved, the plan's choice (see Decisions).
- [x] v1.3 (T10.4): Linux targets: amd64 only, `.deb` for Ubuntu 22.04+ and Debian 12+, `.rpm` for Fedora 40+, `.tar.gz` for others; no arm64, Flatpak, Snap or AppImage in v1.3 (the plan's choice). Is arm64 needed? Decided 2026-12-14: the plan's choice (see Decisions).
- [x] v1.3 (T10.4): the macOS build needs macOS 14 (Sonoma) or newer, because the WebView's per-view dead proxy (part of the T59 isolation) exists only from macOS 14 (the plan's choice). Or should macOS 12–13 be supported with a weaker, content-rules-only isolation recorded as a residual? Decided 2026-12-14: the plan's choice (see Decisions).
- [ ] v1.3 (T10.4): which machines are available for the manual isolation checks: a Mac (Apple silicon) for T10.4c and a Linux desktop or VM with GNOME for T10.4b? Answered 2026-12-17: a Linux desktop or VM is available, so the T10.4b manual checks run on it (the maintainer runs them); there is no Mac and no serial hardware yet, so T10.4c and the non-Windows acceptance of T10.5 wait for one.
- [x] v1.3 (T10.5): serial backend: a small backend on `golang.org/x/sys` (termios ioctls, Windows comm API), with no new dependency (the plan's choice), or `go.bug.st/serial` (needs approval; cgo IOKit enumeration on macOS)? Decided 2026-12-14: the plan's choice (see Decisions).
- [ ] v1.3 (T10.5): which serial hardware is on hand for the acceptance check: the USB-serial adapter (FTDI, CP210x or PL2303) and the console device (switch, firewall, server COM port), and on which operating systems?
