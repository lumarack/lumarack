# Lumarack Threat Model

Scope: Lumarack v1.0, server mode (web). The desktop app (v1.1) and fleet operations (v1.2+) get their own sections when they are designed.

This document answers four questions: what we protect, from whom, what must always hold, and which control in which task makes it hold. Every security-relevant brief references the goals (G-numbers) and threats (T-numbers) it addresses, and the security-reviewer subagent checks changes against it.

Update this file whenever a feature adds an asset, a trust boundary or an actor.

## 1. Assets

| ID | Asset | Why it matters |
| --- | --- | --- |
| A1 | BMC credentials | Full control of physical servers: power, firmware, virtual media, console. The most valuable asset in the system. |
| A2 | SSH credentials (keys, passwords) | Operating-system access to every managed host. |
| A3 | Vault key material: DEK, unseal passphrase, unseal key file | Whoever holds these can decrypt A1 and A2. |
| A4 | User credentials, sessions, TOTP secrets, setup token | Lead to everything a user's role allows. |
| A5 | BMC sessions held in the session pool | A live BMC session is equivalent to its credential until it expires. |
| A6 | Audit log | Accountability; useless if it can be altered silently. |
| A7 | Inventory | A map of the management network: addresses, models, firmware versions, folder structure. Valuable reconnaissance for an attacker. |
| A8 | Command and terminal output, SFTP transfers | May contain secrets from managed hosts. |
| A9 | The Lumarack binary and container image | A compromised release compromises every installation. |

## 2. Trust boundaries

| ID | Boundary | Notes |
| --- | --- | --- |
| B1 | Browser ↔ Lumarack server | The user's network, possibly an office LAN or VPN. |
| B2 | Lumarack app origin ↔ BMC proxy origins | `app.example.com` and `<endpoint>.bmc.example.com` are **same-site**: cookies and same-site requests cross this boundary unless explicitly prevented. BMC panel JavaScript is vendor code and must be treated as untrusted. |
| B3 | Lumarack server ↔ BMCs | Management network. BMCs often run old firmware, self-signed certificates and legacy TLS. |
| B4 | Lumarack server ↔ SSH hosts | Production and lab networks. |
| B5 | Lumarack process ↔ disk | SQLite database, unseal key file, backups. |
| B6 | Lumarack process ↔ local shell on the server | The admin CLI (`lumarack admin …`). |
| B7 | Upstream ↔ build | Go modules, npm packages, GitHub Actions, release pipeline. |

## 3. Adversaries

| ID | Adversary | Capability |
| --- | --- | --- |
| X1 | Unauthenticated network attacker | Can reach the Lumarack UI and API over HTTP(S). |
| X2 | Malicious or compromised user account | Holds a valid session with role viewer or operator in one or more workspaces. |
| X3 | Malicious website in a user's browser | Can make cross-origin and same-site requests if it controls any subdomain of the Lumarack site. |
| X4 | Compromised or impersonated BMC / SSH host | Returns hostile content (HTML, JavaScript, headers, oversized or malformed data) and may pretend to be a device it is not. |
| X5 | Attacker on the management network | Can intercept, downgrade or redirect traffic between Lumarack and BMCs or hosts. |
| X6 | Attacker with read access to disk or backups | Stolen backup, VM snapshot, disk image, or a backup copied to a less protected place. |
| X7 | Supply-chain attacker | Publishes a malicious dependency version or compromises a CI action. |

## 4. Out of scope and accepted risks

Stated explicitly so nobody assumes otherwise:

- **Root on the Lumarack host while the vault is unsealed.** The DEK is in memory; an attacker with root can read it. Mitigations reduce exposure (no core dumps, minimal lifetime of plaintext) but cannot prevent this.
- **A malicious admin.** Admins can view credentials by design. Their actions are audited, which is the control.
- **A compromised user workstation.** Malware in the operator's browser acts as the operator.
- **Physical attacks and side channels** on the Lumarack host.
- **Denial of service by authenticated admins and operators.** Bounded resources limit accidents, not determined insiders.
- **Truncating or rewriting the audit log with database write access (T17, v1.0).** Whoever can write the database can drop the append-only triggers, delete the newest events, or rebuild the whole chain with valid hashes; the chain alone cannot detect that. The server logs an `audit chain head` line (with an `anchor=SEQ:HASH` value) at startup, hourly when it changed, and on shutdown; keep the server log somewhere the database's writers cannot reach, and run `lumarack audit verify --anchor SEQ:HASH` with an anchor from it to detect truncation or rewriting below that point. Audit export (v1.1) is the full fix.

## 5. Security goals

These are invariants. A change that breaks one is a critical finding.

| ID | Goal |
| --- | --- |
| G1 | Plaintext secrets (A1, A2) never leave the server, except when an admin explicitly views or exports a credential, which is audited. |
| G2 | A copy of the database or a backup, without the unseal passphrase, key file or export passphrase, reveals no secret. |
| G3 | A user never reads or changes anything outside the workspaces they are a member of, and never does more than their role allows there. |
| G4 | Every connection, power action, credential view or export, user, role or vault change is recorded with who, what, where, when and result; deletion or modification of recorded events is detectable. |
| G5 | BMC credentials and BMC session cookies never reach the browser. |
| G6 | Code served through the BMC proxy cannot read or act on the Lumarack app session, API or other endpoints. |
| G7 | Credentials are only ever sent to a device whose identity has been verified (pinned certificate or host key). |
| G8 | A fresh or misconfigured install is not reachable from the network and holds no usable secrets until an admin completes setup. |
| G9 | While the vault is sealed, Lumarack makes no authenticated connection to any BMC or host. |

## 6. Threats and controls

Status: **done** (merged and tested), **planned** (in a task), **gap** (no task yet; must be scheduled).

### 6.1 Authentication and sessions (A4)

| ID | Threat | Control | Task | Status |
| --- | --- | --- | --- | --- |
| T1 | Password guessing against login (X1) | Per-IP and per-username backoff, temporary lockout, audit of failures | T1.2c | done: 20 failures per IP in 15 min, IP+username and username-across-IPs backoff with lockout (`internal/api/auth.go:69-76`, `backoff.go`); failures and lockouts audited (`events.go:78`). Tests `TestLoginThrottling`, `TestUsernameLockoutAcrossIPs`, `TestBackoffDelaysDoubleThenLock`, `TestAuthEventsAreAudited` |
| T2 | Username enumeration via different responses or timing (X1) | Identical response for unknown user and wrong password; run Argon2id against a dummy hash for unknown users | T1.2c | done: one error and response for every bad login (`internal/core/auth/auth.go:317-338`), dummy Argon2id at default cost for unknown and invalid usernames (`auth.go:126-149`). Tests `TestLogin`, `TestLoginSessionLogout` (same status and body), `TestUnknownUserRunsDummyHash` |
| T3 | Session theft from the database (X6) | Store only a hash of the session token; tokens are 256-bit from crypto/rand | T1.2a | done: 32 bytes from crypto/rand, only the SHA-256 stored (`internal/core/auth/auth.go:356-365`). Tests `TestLogin` (stored ID is the hash), `TestSessionTokensAre256Bits` |
| T4 | Abandoned sessions | 1 h idle, 12 h absolute by default; sessions revoked on password change, reset and instance-admin removal; workspace role changes take effect per request (T14); sessions revoked on user disable (planned) | T1.2c, T1.3, T2.1c | done: defaults in `internal/core/auth/policy.go:24`; sessions end on password change, admin and CLI reset (`recovery.go:86`) and instance-admin removal (`users.go:185`). Tests `TestSessionPolicy`, `TestAuthenticate`, `TestLogoutAndPasswordChange`, `TestAdminResetPassword`, `TestResetPassword`, `TestSetInstanceAdmin`. Gap: user disable does not exist and no task adds it; the task that adds it must end the user's sessions |
| T5 | Setup token interception (X1 during first run) | Token printed to the server console only, single use, expires after 1 hour; while setup is incomplete the server refuses a non-loopback listen unless it serves TLS or sits behind configured trusted proxies (T1.7 relaxed loopback-only) | T1.2d, T1.6, T1.7 | done (T1.2d, T1.7): stderr banner only, SHA-256 in memory (`cmd/server/main.go:309`, `internal/core/auth/auth.go:550-568`), 1 h and single use (`auth.go:522`, `:639`), listen check (`cmd/server/main.go:295-303`), `404` after setup. Tests `TestPrepareSetup`, `TestPrepareSetupOffLoopback`, `TestSetup`, `TestSetupTokenExpires`, `TestConcurrentSetup`, `TestSetupFlow`, `TestSetupTokenNotStored`. The section 7 failure (token file, no loopback rule in T1.2a/b) was fixed by T1.2d |
| T6 | Unseal passphrase guessing (X1, X2) | Unseal endpoint admin-only, rate-limited, every attempt audited | T1.2c, T1.5a | done |

### 6.2 Vault (A1, A2, A3)

| ID | Threat | Control | Task | Status |
| --- | --- | --- | --- | --- |
| T7 | Offline decryption of a stolen database or backup (X6) | Envelope encryption; DEK only stored wrapped; Argon2id for the passphrase wrap; backup DEK wrapped with a separate export passphrase | T1.1, T6.1 | done / planned |
| T8 | Ciphertext swapped between records (X6 with write access) | Record ID as GCM associated data; credential secrets also bind their workspace, profile, kind and secret type, so a moved `secret_ref` or changed kind fails to decrypt | T1.1, T2.3b | done: `secretAAD` (`internal/core/vault/vault.go:614`), credential binding (`internal/core/credential/credential.go:133`). Tests `TestTamperedStorage`, `TestBoundSecret`, `TestSecretBoundToProfile`, `TestSecretBoundToWorkspaceAndType` |
| T9 | Key file readable by other local users | Refuse to start if the key file is group- or world-readable | T1.7a | done |
| T10 | Secrets in core dumps or crash output | Disable core dumps at startup; never format secrets with %v; secret types implement String/GoString/LogValue as redacted | T1.2d | done for Unix: `RLIMIT_CORE` 0 and `PR_SET_DUMPABLE` 0 at start (`cmd/server/main.go:73`, `coredump_unix.go:14`, `coredump_linux.go:16`); redacting String, GoString, Format, LogValue and MarshalJSON on secret-holding types (`internal/core/auth/redact.go` and others). Tests `TestDisableCoreDumps`, `TestDisableCoreDumpsClearsDumpable`, `TestSecretTypesRedact`, `TestInitOptionsRedact`, `TestRequestBodiesRedact`, `TestSecretsRedacted`. No linter forbids `%v` on secrets. Windows: startup warning and `docs/CONFIGURATION.md` only (T1.7); a verified way to stop WER dumps is planned (T6.2). The section 7 failure (T1.1 had neither) was fixed by T1.2d |
| T11 | Weakened KDF parameters written to the database | Enforce minimum Argon2id parameters when reading kdf_params | T1.1 | done: floor and ceiling checked on every read (`internal/core/vault/crypto.go:137`, called at `vault.go:358`). Tests `TestParseKDFParamsFloor`, `TestTamperedStorage` |

### 6.3 Authorization and isolation (G3)

| ID | Threat | Control | Task | Status |
| --- | --- | --- | --- | --- |
| T12 | IDOR: accessing another workspace's object by ID (X2) | Every query filters on workspace_id taken from the session's membership; tests for cross-workspace access on every endpoint | T1.3, T2.x | done: the workspace comes only from the checked path value (`internal/api/router.go:422-444`) and core queries filter on it. Cross-workspace tests for every workspace route, e.g. `TestHostRoutesAreWorkspaceScoped`, `TestFolderRoutesAreWorkspaceScoped`, `TestCredentialRoutes`, `TestHostKeyOtherWorkspace`, `TestTLSPinOtherWorkspace`, `TestTerminalOtherWorkspace`, `TestSFTPListAccess`, `TestSFTPStreamAccess` |
| T13 | Missing authorization on a new endpoint | Single `rbac.Authorize` entry point; a test that enumerates registered routes and fails if any route lacks an authorization declaration | T1.3 | done: every route declares its access or registration panics (`internal/api/router.go:164`). Tests `TestEveryRouteDeclaresAccess`, `TestUncheckedRoutesAreReviewed`, `TestHandlersOnlyThroughRouter`, `TestRouterAuthorization`. BMC proxy hosts are outside the router and check `PermConnect` per request (T4.2a, `TestBMCRedeemRefusals`) |
| T14 | Stale permissions after role change | Authorization evaluated per request, not cached in the session | T1.3 | done: `rbac.Authorize` reads user and membership on every call (`internal/core/rbac/rbac.go:113`). Tests `TestChangesTakeEffectAtOnce`, `TestRoleDemotionAppliesToNextRequest`, `TestInstanceAdminMembers`; long-lived terminals and BMC sessions recheck (`TestTerminalEnds`, `TestBMCRedeemRefusals`) |
| T15 | Operator reads a credential through a side channel (API field, export, error message) | Credential profile API never returns secret fields to non-admins; the only route that does is an admin's reveal, which the router opens to members only and the service checks for `view_credentials`, audited on success and on every failure, `no-store`; `Use` returns credentials to core callers only; export is admin-only and audited | T2.3, T6.1 | done for T2.3; planned for T6.1 |

### 6.4 Audit (G4)

| ID | Threat | Control | Task | Status |
| --- | --- | --- | --- | --- |
| T16 | Deleting or editing an event in the middle of the log | Hash chain; verification command | T1.4 | done |
| T17 | Truncating the end of the log, or rewriting the whole chain, by someone with database write access | The chain alone cannot detect this. Periodically publish the latest hash outside the database (log line, syslog); full fix with audit export | T1.4, v1.1 | accepted for v1.0 (§4); head logging and `--anchor` done in T1.4 |
| T18 | Actions that are not audited | Audit write is part of the action's service method, not the handler; tests assert an event for each auditable action, including failures | T1.4 onward | done for auth, session policy, memberships and denials (T1.4), workspaces and folders (T2.1a/b), user management and instance admin (T2.1c), hosts and endpoints (T2.2a), host tags (T2.2b), smart folders (T2.2c2), credential profiles (T2.3a), credential reveal (T2.3b), refused profile assignments (T2.3c), SSH host key scans, confirmations and resets (T3.1a), SFTP connections, listings, downloads and uploads (T3.3a), TLS certificate scans, refused dials, confirmations and resets (T4.1b), BMC proxy sessions and refused ticket redemptions (T4.2a), pooled BMC logins, refused logins and logouts (`bmc.session`, T4.3a), detection misses and dropped sessions (`driver_mismatch`, `detect_failed`, `bmc_dropped`, `dropped_after_login`, T4.4a), console holds and refusals (`bmc.console`, T4.3b1), Redfish collection state changes (`redfish.collect`, no user, IDs and constant states only, T5.1b1: `TestAudit`); planned for later actions |

### 6.5 Web application (B1)

| ID | Threat | Control | Task | Status |
| --- | --- | --- | --- | --- |
| T19 | CSRF (X3) | SameSite alone is not enough because BMC subdomains are same-site: add per-session CSRF tokens on state-changing requests and verify Origin | T1.2b, T1.7 | done |
| T20 | Cookie tossing from a BMC subdomain (X3, X4) | App cookies use the `__Host-` prefix (Secure, Path=/, no Domain), so a subdomain cannot set or overwrite them | T1.7 | done |
| T21 | XSS in the app | Strict Content-Security-Policy (no inline script, no eval), Svelte escaping, no `{@html}` on untrusted data | T0.4 | done (verify CSP) |
| T22 | DNS rebinding and Host header attacks | Allowlist of configured hostnames; reject other Host values | T1.7 | done |
| T23 | Tokens leaking via URLs (Referer, logs, history) | Tickets in URLs are single-use and short-lived; Referrer-Policy: no-referrer; access logs strip query strings on ticket routes | T4.2 | **done** (T4.2, G6): tickets (T4.2a) are 32 random bytes, only the SHA-256 kept in memory, 30 s, used up by the first redemption even when it is refused, redeemed only by a top-level navigation; every app and proxy page sends `no-referrer` and `no-store`; the server writes no access log, and no log line or event holds a ticket, cookie or URL query; `bmc.proxy.relay` events (T4.2c) hold no URL, path, protocol value or content. Tests: `TestRedeemRefusalsUnit`, `TestRelayEcho` |
| T24 | Clickjacking | frame-ancestors 'none' on the app | T0.4 | done (verify) |

### 6.6 BMC proxy (B2, B3)

| ID | Threat | Control | Task | Status |
| --- | --- | --- | --- | --- |
| T25 | BMC panel JavaScript calls the Lumarack API (X4) | App API rejects requests whose Origin or Host is a BMC subdomain; no CORS; app session cookie is host-only and never sent to BMC hosts | T4.2 | **done** (T4.2, G6): Host decides app or proxy before anything else, so no app route, page or header path is reachable on a BMC host; `/api/` refuses `Sec-Fetch-Site` other than `same-origin` or `none` before the session is touched; exact Origin and CSRF (T1.7); host-only `__Host-` cookie; no CORS (tested). T4.2b: proxied pages get the proxy's CSP (`connect-src 'self'`, `form-action 'self'`, `frame-ancestors 'self'`) and no BMC `Access-Control-*` header passes (G6). T4.2c: a WebSocket upgrade on a BMC host needs exactly one `Origin` equal to that proxy origin, `Sec-Fetch-Site: same-origin` when present, and the session cookie of that host, all checked before the BMC is contacted. Tests: `TestRelayRefused` |
| T26 | Proxy used to reach arbitrary hosts (SSRF) | Target resolved server-side from the endpoint ID in the ticket; no client-supplied URL, host or port; ticket bound to user and endpoint | T4.2 | **done** (T4.2, G6): the ticket names the endpoint, workspace and host, is bound to user, app session and purpose, and is redeemed only on its endpoint's own host; the endpoint and its confirmed pin are loaded with `workspace_id` on issue, redemption and every 30 s. T4.2b: every proxied request goes to `https://<address>:<port>` of the session's endpoint through the pinned client; only the path and query come from the browser, and a `Location` or `Refresh` leaving the endpoint answers 502. T4.2c: WebSocket upgrades go to the same endpoint URL through the same pinned client, and `tlslegacy` passes an upgraded connection only for a `101` answering `Upgrade: websocket`; it stays a tracked pool connection that a changed pin closes. Tests: `TestClientUpgrade`, `TestRelayEcho` |
| T27 | One BMC origin reaching another BMC through the proxy | Proxy session cookie is host-only per endpoint subdomain and bound to that endpoint | T4.2 | **done** (T4.2, G6): `__Host-lumarack_bmc` (host-only, Secure, HttpOnly, SameSite=Strict) is bound to its endpoint, and a cookie on another endpoint's host answers like none; another user's ticket planted in a browser neither replaces nor ends its panel. T4.2b: proxied requests need `Sec-Fetch-Site` `same-origin` or `none`, and writes exactly this proxy origin, checked before the session is looked up; browser cookies never reach a BMC, and service worker scripts are refused. T4.2c: WebSocket upgrades need this proxy origin and this host's cookie; a cookie for another endpoint's host, a sibling origin and `same-site` fetch metadata are refused. Tests: `TestRelayRefused`, `TestRelayCookieOtherHost` |
| T28 | Leaking app or user data to the BMC | Proxy strips the app's cookies, Authorization and forwarding headers before contacting the BMC | T4.2 | **done** (T4.2, G5): request headers are rebuilt: `Cookie`, `Authorization`, `Proxy-Authorization`, `Forwarded`, `X-Forwarded-*`, `X-Real-IP` and other client-IP headers, `Via`, `X-CSRF-Token`, `Sec-*` and hop-by-hop headers are dropped, and `Host`, `Origin` and `Referer` are rebuilt from the endpoint; the BMC's cookies stay in a server-side jar per proxy session (G5). T4.2c: the upgrade to the BMC is rebuilt by the same rules, without compression; only the browser's offered protocols pass, and the browser gets only the protocol the BMC chose from them, spelled as offered. Tests: `TestRelayEcho`, `TestRelayRefused` |
| T29 | Downgrade or MITM between Lumarack and the BMC (X5) | TOFU certificate pinning; fingerprint change blocks the connection and requires an admin to accept; legacy TLS only in tlslegacy | T4.1 | done: legacy TLS quarantine (enforced by a test) and SPKI pin checks inside the handshake (T4.1a); pinned and pending certificates, the pin check on every dial with no fallback from a modern pin, and admin confirmation in the service (T4.1b); the confirmation API and UI, which show the TLS version and suite and mark legacy TLS (T4.1c) |
| T46 | A pooled BMC session (A5) outlives its users, or is reused after the conditions it was created under changed: another pin, address, profile or secret (X2, X4, X5) | Sessions keyed by workspace, host, endpoint, address, port, pinned fingerprint and the resolved profile with its secret's dates; logged out 2 min after the last user leaves, drained at 8 h, logged out within 30 s of a profile or secret change and at shutdown; a pin or endpoint change drops it without a logout, because the pool's client checks the session's own pin before sending anything (G7); no runtime seal exists in v1.0, so the vault seals only after shutdown logged out every session (G9); a task that adds a seal route must log out the pool first; an answer the driver reads as a dropped session ends it without a logout, and a drop is confirmed with `KeepAlive` first, and early drops back off with a wait that doubles across logins (T4.4a) | T4.3a, T4.4a | **done** (T4.3a, T4.4a): `internal/bmc/session`, `tlslegacy.SessionClient`. Tests: `TestSessionKeys`, `TestPinChange`, `TestSessionClient`, `TestIdleLogout`, `TestMaxAge`, `TestShutdown`, `TestShutdownDuringLogin`, `TestEndpointGone`, `TestKeepAlive`, `TestDropped` |
| T47 | One user's actions in a shared BMC session affect or reveal another user's, or a user rides a login they could not make (X2) | Only driver logins with the host's vault profile are shared; manual logins stay per proxy session. Each user's requests go through their own pinned client, which checks their permission on every request (T14); browser cookies never reach the shared jar, and the BMC's answers to a user's requests may add cookies but never replace or delete those the login set, so nobody can swap another BMC login in for everyone; the panel's own logout ends only that user's panel, and its own login is answered by the proxy, never forwarded, with its body unread (T4.4a); a single-user console is locked to one proxy session per endpoint, and every other session's console stream and viewer page get a 423 page that names nobody (T4.3b1); the app shows the holder only to workspace members with `connect`, and a workspace admin (`manage_workspace`) can release the console, which closes the holder's console streams with 4409 and bars that proxy session from retaking it (T4.3b2); audit names each user's proxy session and links it to the shared `bmc.session`, `bmc.console` records each hold and refusal, and `bmc.console.release` each admin release with the holder. Accepted: BMC-side state tied to the session (an open wizard, a language) is visible to its next user, as it is to anyone using the same BMC account | T4.3a, T4.3b | **done** (T4.3a, T4.3b1, T4.3b2). Tests: `TestUserLosesAccess`, `TestProxyPanelLogout`, `TestDirect`, `TestSharedLogin`, `TestLoginCookiesProtected`, `TestConsoleLock`, `TestConsoleGrace`, `TestConsoleRelease`, `TestProxyConsole`, `TestConsoleAdminRelease`, `TestConsoleReleaseRace`, `TestConsoleAPI`, `TestProxyPanelLogin` |
| T48 | Driver code parses hostile BMC output, or a BMC steers which driver logs in to it (X4) | `Detect` runs only behind a confirmed pin, before any credential is read, on a client with no jar and no session headers, and chooses only within the family of the endpoint's configured driver (no match: proxy only, audited `driver_mismatch` or `detect_failed`); detected model and firmware are cut to 64 printable ASCII bytes; driver reads are bounded (64 KiB per detect answer); `Dropped` reads only status and headers, a drop is confirmed with `KeepAlive` on the pool's client before it ends the session for everyone, and drops within 60 s of their login back off with a wait that doubles across logins; a driver panic fails its step (`detect_failed`, `bmc_error`) and leaks no pool state; the panel's own login is answered by the proxy from a constant driver answer (2xx, 4 KiB, a fixed set of content types, at most 4 headers, only `X-` names and `XSRF-TOKEN`, none the browser acts on); `RewriteResponse` sees only exact GET paths with a 200, identity encoding, four text content types and 1 MiB, with range and conditional request headers dropped, returns only a body, and the proxy's headers and CSP apply unchanged; any driver answer or rewrite holding a session header value or BMC cookie value is refused (G5) | T4.4 | **done for the seam** (T4.4a): `internal/bmc/session/detect.go`, `internal/bmc/proxy/hooks.go`. Tests: `TestDetect`, `TestDetectMismatch`, `TestDetectFailed`, `TestDetectBehindPin`, `TestDropped`, `TestProxyDropped`, `TestProxyPanelLogin`, `TestProxyRewrite`, `TestDetectionClean`, `TestDroppedEscalates`, `TestDroppedMisread`, `TestDriverPanic`, `TestDetectShared`; the iDRAC9 driver (T4.4b) is planned |
| T30 | Hostile responses from a BMC (X4): huge bodies, slow responses, malformed HTML | Size limits, timeouts and streaming limits on every proxied and Redfish response | T4.2, T5.1 | done for the proxy (T4.2, G6) and the Redfish reader (T5.1a): 1 MiB per body, JSON depth 16 and 100,000 tokens checked before decoding, 32 requests and 45 s per poll, 10 s per request, no redirects, at most 4 Systems, 4 Chassis, 64 members per collection, 128 temperatures, 64 fans and 32 conditions kept, strings cut to printable ASCII, enums and finite numeric ranges only; every `@odata.id` and action target is a path confined under the resource it was read from, so a link never leaves the BMC (`internal/bmc/redfish`). Links out of their chassis or collection from `ThermalSubsystem`, `ThermalMetrics`, `Fans` and fan members are skipped, a redirect on any resource is dropped and never followed, and a 401 or 403 on any resource ends the poll as `auth_failed` (T5.1b2). Tests: `TestHostile`, `TestConfine`, `TestPrescan`, `TestRequestBudget`. HTTP (T4.2b): bodies stream with 64 MiB per response and 256 MiB per upload, 30 s to the headers, a 60 s stall and 10 min per exchange, 32 requests per session and 64 per user in flight, and ending a session aborts its requests. WebSocket relays (T4.2c): 4 MiB per message either way, 15 min idle with pings both ways, 30 s to the BMC's upgrade, 4 relays per session, 8 per user and 2 panel sockets per endpoint, beside which the one console hold takes at most 2 streams of its own (T4.3b2), so an endpoint sees at most 4 + 2 + 2 connections, constant close codes and reasons, and the relay ends with its session (30 s recheck, logout, shutdown) and at once when a changed pin retires the pool. Driver rewrites (T4.4a) buffer at most 1 MiB of a 200 GET answer on the driver's exact paths and return at most 1 MiB + 64 KiB; anything else answers 502, never unrewritten. Tests: `TestRelayBounds`, `TestRelayCaps`, `TestRelayEnds`, `TestConsoleCapStarvation`, `TestProxyRewrite` |

### 6.7 Discovery, SSH and credentials in transit (G7)

| ID | Threat | Control | Task | Status |
| --- | --- | --- | --- | --- |
| T31 | Credential spraying: Lumarack tries stored credentials on every discovered device, sending them to a rogue device (X4, X5) | Discovery never authenticates. Credentials are sent only after an operator assigns a profile to a confirmed endpoint and its identity is pinned | T5.3, T4.1, T5.1 | planned for discovery (T5.3); the Redfish collector (T5.1a) sends a credential only to an endpoint with a confirmed pin, checked on every request, using the profile its host resolves (admin-assigned, T45) (`TestCollectRefusals`); the collector (T5.1b1) polls only endpoints whose pin `PinState` reports confirmed with no pending certificate and whose host resolves a BMC profile, and never scans a first certificate (`TestPinAndEndpointChanges`); drivers' `Detect` (T4.4a) never authenticates: it runs behind a confirmed pin, before the credential is read, with no jar or session (`TestDetect`, `TestDetectBehindPin`) |
| T32 | SSH password sent to an impersonated host (X5) | Host key verified before authentication; first connection requires explicit fingerprint confirmation; changed keys block the connection | T3.1 | done: pin check in the handshake (`internal/core/sshx/dial.go:88`), credentials fetched only after it passed (`connect.go:392`), admin confirmation of the exact fingerprint (`hostkey.go:276`). Tests `TestFirstPin`, `TestChangedKey`, `TestConnectChangedKey` and `TestConnectThroughJumpHosts` (no auth attempt before the key is confirmed) |
| T33 | Discovery used to scan networks the operator should not touch (X2) | Discovery limited to admin and operator; admins configure allowed CIDR ranges per workspace; scans audited | T5.3 | planned |
| T34 | Jump host abuse to reach unintended networks (X2) | Jump hosts are workspace-scoped inventory entries, not free-form addresses | T3.1 | done: `jump_host` must be a host ID (`internal/core/org/settings.go:116`) of the same workspace on write (`settings.go:289`) and on connect (`internal/core/sshx/connect.go:114`); each hop's key is pinned. Tests `TestSettingsValidation` (addresses refused), `TestSettingsReferencesStayInWorkspace`, `TestJumpChainRefused`, `TestConnectThroughJumpHosts` |
| T44 | Operator points an inherited credential profile or jump host at a device they control, so that TOFU pins it and stored credentials, or other users' SSH sessions, go to it (X2) | Before any credential is sent to an endpoint pinned for the first time, a workspace admin confirms its fingerprint; until then the connection is refused. Profile and jump host changes on folders are audited (`folder.settings`) | T3.1, T4.1, T5.3 | done for SSH host keys (T3.1) and BMC and HTTPS certificates (T4.1); discovery planned (T5.3) |
| T45 | Operator assigns a credential profile they may use but not read to a host they control (pinned legitimately), connects, and captures the secret on the device (X2) | Admin-only assignment (decided in T2.3, option A): changing which credential profile any host resolves (folder settings, host overrides, folder and host moves) needs the admin-only `manage_credentials` permission, checked through `rbac.Authorize` in the write's transaction; refusals are audited. Profiles themselves are managed only by admins. New hosts and endpoints are covered by T44's admin confirmation of the first pin, which shows the resolved profiles. Profile changes are audited (`folder.settings`, `host.settings`). A move that keeps the resolved profile needs no admin; a move whose resolved profile cannot be computed (corrupt settings) counts as a change. T3.1 and T4.1 show the resolved profile on the first-pin confirmation | T2.3c, T3.1, T4.1 | done (T2.3c, T3.1, T4.1) |
| T49 | The Redfish collector uses a BMC credential with no user present, so no permission check applies to that use (X2, X4, X5) | Only `internal/bmc/redfish` may call `tlslegacy.CollectorClient` and `credential.UseUnattended` (`TestUnattendedCallers`). The profile is the one the host resolves at the time of the poll, never one a caller or request names, and a poll for a profile the host no longer resolves is refused; profile assignment is admin-only (T45). `CollectorClient` refuses an unconfirmed, other or pending pin before the credential is read, and checks the seal, the endpoint's address and port and the pin again on every request, inside the handshake, before the credential is written (G7, G9, T44). Basic auth is built per request and the credential is cleared when the poll ends; nothing is logged. An answer holding the secret, `user:secret` or its base64 form is dropped, so a BMC echoing the header cannot put it in the snapshot (G5; best effort, since a hostile BMC can re-encode a secret it already holds). Power actions never use this path: they run as the user through `Client` and `credential.Use` | T5.1 | **done for the reader** (T5.1a): `internal/bmc/redfish`. Tests: `TestUnattendedCallers`, `TestUseUnattended`, `TestCollectRefusals`, `TestResetRefusals`, `TestCollect`, `TestNoSecrets`. **Done for the collector** (T5.1b1): `internal/core/redfish`. Each endpoint is polled for a key of workspace, host, endpoint, address, port, pin fingerprint, profile, username and secret time; any change drops the snapshot, schedule and backoff, and a result for an old key is discarded. `auth_failed` waits an hour (or the interval, if longer) between tries until the key changes, so a wrong password costs at most one failed login per hour per BMC. No poll starts while sealed and sealing clears the cache (G9). The cache holds no credential, header, URL or body and answers only for the endpoint's own workspace and host (G3, T12). `PinState` reads a pin with no user but dials nothing and reads no credential. Tests: `TestBackoff`, `TestSealed`, `TestPinAndEndpointChanges`, `TestKeyChangeDuringPoll`, `TestWorkspaceScoping`, `TestAudit`, `TestPinState`. **Done for the wiring** (T5.1b2): `cmd/server` runs the collector at `redfish.interval` (0 turns it off) and stops it, waiting for its polls and audit writes, before the database closes. The no-user, cross-workspace reads are allowlisted by source: `Reader.Collect` and `inventory.BMCEndpoints` only in `internal/core/redfish`, `tlslegacy.PinState` only there and in `internal/bmc/redfish`. `BMCEndpoints` keeps at most 10,000 endpoints per workspace and 100,000 in all. The allowlist also catches the names as strings (`reflect`) and any `go:linkname`. Tests: `TestUnattendedCallers`, `TestEndToEnd` (real reader, pinned client, vault and audit against the fake service; nothing secret in logs or audit), `TestStartCollector`, `TestBMCEndpointsCaps`, `TestReadSetTimeout` |

### 6.8 Import, export and files (B5)

| ID | Threat | Control | Task | Status |
| --- | --- | --- | --- | --- |
| T35 | Spreadsheet formula injection in CSV export | Prefix cells starting with =, +, -, @ | T6.1 | planned |
| T36 | Malicious ssh_config (Include, ProxyCommand, LocalCommand) | Parser reads only Host, HostName, User, Port, IdentityFile path (as a reference, not the key itself); ignores directives that execute commands | T6.1 | planned |
| T37 | Path traversal in SFTP or file handling | SFTP paths must be absolute and are refused, never cleaned, with `..`, `.`, empty components, control or invisible format characters; the check is in `sshx`, so no caller skips it. Lumarack never reads or writes its own disk for transfers (streamed both ways), so nothing can escape a root on the server side. On the remote host the allowed root is the SSH account's own access, the same as its terminal: links are listed as links and followed as the host resolves them, the resolved path is shown, and only regular files download or are replaced (never through a link). Untrusted remote names are flagged and never acted on | T3.3a | done for SFTP; T6.1 for imports |
| T38 | Oversized imports | Size and row limits; streaming parse | T6.1 | planned |

### 6.9 Deployment and supply chain (A9, B7)

| ID | Threat | Control | Task | Status |
| --- | --- | --- | --- | --- |
| T39 | Fresh install exposed to the network | Default listen 127.0.0.1; refuse non-loopback without TLS unless behind a configured trusted proxy | T0.1, T1.7 | done |
| T40 | Vulnerable dependency | govulncheck in CI, Dependabot | T0.5 | done: `make vuln` (pinned govulncheck) in `make check`, run by CI on every push and weekly (`.github/workflows/ci.yml`); Dependabot for gomod, npm and github-actions (`.github/dependabot.yml`). `npm audit` was left out of T0.5 |
| T41 | Compromised GitHub Action | Actions pinned to commit SHAs; minimal workflow permissions; outside contributors' workflows need approval | T0.1 | done (verify permissions) |
| T42 | Tampered release | Signed binaries and images, checksums, SBOM | T6.4 | planned |
| T43 | Outbound data leak through the UI (fonts, analytics, CDNs) | No outbound requests; fonts and assets served from the binary; CSP blocks third-party origins | T0.3, T0.4 | done (verify) |

## 7. Review of merged work

Before T1.2c starts, verify these against the merged code and record the result in the T1.2c pull request:

- T3: session tokens are stored hashed.
- T5: setup token is single-use, expires, is printed only to the console, and the server stays on loopback until setup completes.
- T8, T10, T11: vault uses record ID as AAD, secret types redact themselves in fmt and slog, core dumps are disabled, minimum KDF parameters are enforced.
- T21, T24, T43: the CSP in T0.4 has no 'unsafe-inline' or 'unsafe-eval' for scripts, sets frame-ancestors 'none', and allows no third-party origins.
- T41: workflow files set `permissions:` to the minimum needed.

Any item that fails becomes part of T1.2c. (Result: T5 and T10 failed; their fixes were split into T1.2d, merged in PR #21, and both are now done.)

## 8. Changes to the plan

- **T1.7** gains: key file permission check (T9), `__Host-` cookies (T20), Host allowlist (T22), CSRF tokens and Origin checks if not completed in T1.2b (T19).
- **T1.3** gains: the route-enumeration test (T13).
- **T1.4** documents T17 as an accepted v1.0 risk and logs the latest chain hash periodically.
- **T4.2** briefs must cite T23 and T25–T28 explicitly.
- **T5.3** must cite T31 and T33; discovery never sends credentials.
- **T3.1, T4.1, T5.3** must cite T44: TOFU alone does not stop an operator who controls the first device to answer; a first pin needs an admin's confirmation before credentials are sent (T2.1b review).
- **T2.3** must decide the control for T45 before T3.1 and T4.1 send credentials; T3.1 and T4.1 must cite T45 (T2.2a review). Decided and done: admin-only assignment (T2.3c). T3.1 and T4.1 must show the resolved profile on the first-pin confirmation, since a new host or endpoint gets its profile without an admin.
