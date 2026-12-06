# U1 — One "New host" dialog

## Goal

Adding a host takes one dialog instead of three steps (name in the tree, then endpoints one at a time, then settings). The dialog creates the host, its endpoints, its own tags and its own settings in one atomic request, shows what the host inherits and from where, lets the user pick the SSH and BMC credential profiles by name, and sets the terminal font size. Nothing the dialog sends can bypass a check that the separate routes make.

Threat model: G3, G4; T12 (workspace scoping of every reference), T13 (no new route without a declaration), T18 (every part audited, failures too), T34 (jump host is a host of the workspace), T44 and T45 (profile assignment stays admin-only; a first pin still needs an admin's confirmation, outside the dialog), T15 (no secret in the dialog).

## Split

One PR, two commits: **U1a server** (atomic create, `terminal_font_size`, import and export) and **U1b UI** (dialog, settings dialog, terminal font). The server part is a separate review unit (security review covers `internal/api`, `internal/core/{org,inventory,importexport}`); the UI depends on it and is not useful alone, so it is not a separate PR.

## What exists already

- `POST /api/workspaces/{workspace}/hosts` (`edit`): `name`, `folderId`, `notes`.
- `inventory.CreateHostTx`, `CreateEndpointTx`, `SetHostTagsTx` and `SetHostSettingsTx` (T6.1b) run one part inside a caller's transaction with the same checks and audit event as the separate route.
- `org.Settings` is the one schema of folder settings and host overrides, stored as JSON (`folders.settings`, `hosts.setting_overrides`), validated in Go (strict decode, 8 KiB). There is no SQL schema for its keys.
- T45: changing which profile a host resolves needs `manage_credentials` (workspace admins). A host override of a profile key always counts as a change.
- The terminal (T3.2) always uses 14 px.

## Decisions

1. **Extend `POST …/hosts`, no new route.** The body gains optional `endpoints` (at most 16), `tags` and `settings`. *Why:* it is the same resource and the same permission (`edit`); a new route would need its own declaration, tests and CSRF coverage for no gain, and old clients keep working because every new field is optional. *Alternative:* `POST …/hosts/setup`, rejected for that reason. The per-part routes stay for editing.
2. **One transaction, the import's building blocks.** `inventory.CreateHostSetup` runs `createHost`, then `SetHostSettingsTx`, `SetHostTagsTx` and `CreateEndpointTx` in one transaction. Settings go first so that a refused profile assignment is reported before anything else (T45 also keeps "refused before `CheckRefs`"). Each part writes its usual event (`host.create`, `host.settings`, `host.tags`, `endpoint.create`) in order. Any refusal rolls everything back and writes one `host.create` failure whose `error` names the part (`endpoints[1]: …`). *Alternative:* the client calls the four routes and deletes the host on failure, rejected: a crash or a refused delete leaves a half-created host.
3. **Profiles keep T45 exactly.** A non-admin request whose `settings` names a profile is refused (`403`, the T45 message), never stripped. The dialog shows non-admins the inherited profile read-only with "Only workspace admins can change credential profiles." Creating a host still needs no admin when it inherits its profiles (T2.3 item 12).
4. **Terminal font size is a new inherited setting, `terminal_font_size`**, an integer from 8 to 32, absent means inherit, and 14 when nothing sets it. *Why:* it is per host and folder, like the user asked ("prod in large type"), resolves with a visible source, and is validated on the server. No migration: settings are JSON checked in Go, and stored settings without the key stay valid. *Alternatives:* a per-user preference only (needs a new preferences store and does not vary per host), or a browser-only setting (lost on the desktop's WebView data reset, not shared). A **per-pane zoom** (A− / A+ in the pane header) covers a single user's eyes for the session without changing anyone else's setting. A stored per-user default is left for later (see "Deferred").
5. **Import and export.** JSON carries `terminal_font_size` in folder settings and host overrides (no secret, portable). CSV keeps its fixed columns (it carries no folder settings either); ssh_config has no such key. A file with the key does not import into an older version (unknown key), which is the T6.1 rule for any new field.
6. **The terminal reads the host's resolved settings when a pane opens** (`GET …/hosts/{host}/settings`), so every way of opening a terminal (detail panel, palette, drag) gets the size, on web and desktop alike. A failed read falls back to 14.

## Scope

### U1a — Server

1. `org.Settings.TerminalFontSize`, bounds, resolution, `resolved.terminal_font_size` in settings responses.
2. `inventory.CreateHostSetup` and the extended `POST …/hosts` (body limit 64 KiB; strict decoding; settings decoded with `org.DecodeSettings`); response adds `endpoints` and `tags`.
3. Import and export of `terminal_font_size` (JSON).
4. Tests: atomic create with every part; rollback when any part is invalid (bad endpoint, bad setting, unknown profile, other workspace's jump host, bad tag, too many endpoints, name taken) leaves no host, endpoint, tag or settings and writes one failure event; operator with a profile refused `403` with a failure event naming `profile_keys`; admin may; audit order; font-size bounds; export and import round trip.

### U1b — UI

5. `NewHostDialog.svelte` replaces the tree's name-only new-host edit (toolbar button and palette action):
   - **Name and folder**, prefilled from the selection; folder is a select of the workspace's folders shown by path.
   - **Connection:** SSH endpoint (address, port 22) and an optional BMC endpoint (address, port 443, driver), "Add endpoint" for more (SSH, BMC or HTTPS), each removable.
   - **Settings:** environment, SSH user, SSH port, jump host (hosts of the workspace), SSH and BMC credential profiles by name, terminal font size, own tags. Every field shows the value it would inherit from the chosen folder and where it comes from ("prod, from Frankfurt / DC1"). An empty field inherits; inherited values are never copied into the host.
   - **No profile yet:** a link to the credential profiles screen (admins), never secret entry in the dialog.
6. `SettingsDialog` gains `terminal_font_size`.
7. The terminal pane uses the resolved size and has A− / A+ (8 to 32).
8. Web tests: the dialog sends one request with exactly the set fields, inheritance text, non-admin profile display, paste parsing, create another, server error shown.

### Own features (small, no network, no credentials)

- **Paste a target:** `user@host:port`, `host:port`, `[v6]:port` or `ssh://user@host:port` in the address field fills SSH user, address and port (and the name when empty). Parsed locally; nothing is resolved or probed.
- **Create another:** keeps the dialog open with folder and settings kept, for adding a rack's worth of hosts.
- **Inline validation** of name, addresses and ports before sending, and the server's refusal shown at the part it names.
- **Keyboard:** focus starts on the name, Enter creates, Escape closes, Tab order follows the layout; every control is labelled.
- **Next steps** in the detail panel after a create: endpoints still need their SSH host key or TLS certificate confirmed by an admin (T44) before credentials are sent; the dialog never fetches or confirms a key.

## UI sketch

```
┌ New host ───────────────────────────────────────────────┐
│ Name [web-01            ]   Folder [Frankfurt / DC1   ▾]│
│ ── Connection ───────────────────────────────────────── │
│ SSH  [root@10.0.0.5:22  ] port [22 ]                [×] │
│      Paste user@host:port to fill the fields.           │
│ BMC  [10.0.1.5          ] port [443] driver [detect ▾][×]│
│ [+ Add endpoint]                                        │
│ ── Settings (empty inherits) ────────────────────────── │
│ Environment [inherit: prod ▾]  prod, from Frankfurt     │
│ SSH key     [inherit: dc1-root ▾] from Frankfurt / DC1  │
│ BMC login   [inherit ▾]        Not set                  │
│ SSH user [     ] root, from Frankfurt   port [   ] 22    │
│ Jump host [inherit ▾]         Terminal text [inherit 14]│
│ Tags [rack:a12  role:web]                               │
│ ☐ Create another                   [Cancel] [Create host]│
└─────────────────────────────────────────────────────────┘
```

## Deferred

- A stored per-user default terminal font size (needs a user preferences store; the pane zoom covers it for now).
- Duplicating an existing host's setup.

## Security review

No critical, high or medium findings. Lows, all fixed:

- **T45 order:** the profile check now runs before the host row, so an operator naming a profile with a taken name, or another workspace's profile, gets `403` with `profile_keys` in the failure event (tested).
- **T15:** the paste parser split password-like strings such as `Adm1n@prod2024`. It now splits only clear targets (`ssh://`, an explicit port, an IP, or a dotted name), and only on paste.
- **Tests:** added an oversize body (`413`) and an operator naming a foreign profile (`403`). The `audit.ErrInvalidEvent` branch mirrors `write()` and has no test, because no valid input reaches it.

Noted, not changed: more than 16 endpoints answers "This host already has the maximum number of endpoints". On a narrow phone the workspace page is already wider than the screen (860px), so dialogs are centred in that width. This predates U1.
