# D1: Deferred security follow-ups sweep

Before v1.0, every `## Security review follow-ups`, `### Deferred items this task picks up` and `## Out of scope` section of the briefs in `docs/tasks/` was read. Each item marked deferred, low, accepted or "Missing tests" was checked against the code on `main` at PR #96 (`c92c002`). This brief lists what was still open, how it was fixed, and why the other items were dropped.

The parked vendor driver work (T4.4b, T4.5, T4.6, T4.7 and their fixtures) and T6.3 hardware acceptance are not touched.

Threat model goals and threats: G4 (audit), G7 (pins before credentials), T8 and T10 (secrets at rest and in memory), T18 (audit completeness), T39 (local files), T44 (first pin).

## Open items (fixed in this sweep)

| # | Source | Area | Severity | Fix or test |
| --- | --- | --- | --- | --- |
| A1 | T2.1c | rbac | low | `SetMembership` and `RemoveMembership` audit database errors as a `failure` with `"error": "internal"` (never the error text), like the auth user methods. |
| A2 | T1.6b | admin CLI | low | Ctrl+C, SIGTERM, SIGHUP or Ctrl+ (Unix) at a hidden prompt restores the terminal state (`term.GetState`/`term.Restore`) before exiting with 130, so echo is not left off. |
| A3 | T1.7a | config | low | Private files (TLS keys, the vault key file) and the config file are refused when owned by a user other than the server's effective user or root (Unix). |
| A4 | T1.7a | admin CLI | low | `lumarack admin …` takes its data directory from `--data-dir`, then `LUMARACK_DATA_DIR`, then `data_dir` in a config file named by `LUMARACK_CONFIG`, then `./data`, as the server does. A directory from the environment or config file must be absolute. `restore` still requires `--data-dir`. |
| B1 | T2.3b | credentials API | low (T10) | The reveal body is encoded from the secret's bytes into a buffer that is cleared after writing, never through `string(secret)` or the JSON encoder. |
| B2 | T2.3a | credentials | low (test) | An RSA key above 8,192 bits is refused: fixed 8,200-bit test vector in `testdata`, stored as base64 DER without PEM armour so secret scanners do not flag it. |
| B3 | T3.1a, T4.1b | inventory | low (T18) | `endpoint.update` on a moved endpoint records the pins the triggers remove (`removed_pins`, `removed_pending`) through pin readers that `sshx` and `tlslegacy` provide, and `fingerprint_cleared` is true when a pin was removed. It read the unused `endpoints.tls_fingerprint` column and was always false. |
| B4 | T2.4b | web (move dialog) | low (T19, T45) | Move reads both settings again before sending; if the preview changed, it shows the new preview and asks again instead of moving. |
| C1 | T3.3a | SFTP API | low (test) | Test: the 21st SFTP open by one user in a minute answers 429 with `Retry-After`. |
| C2 | T3.3a | SFTP API | low (test) | Test: a logout cancels a running download, audited with `session_ended`. |
| C3 | T3.2b | web (terminal) | low (test) | Test: xterm is created with `logLevel: 'off'`. |
| D1 | T4.3a | BMC session pool | low (test) | Test: logins beyond the in-flight bound are refused with `ErrBMCSessions` and a `limit` event, both in detection and, with a cached detection, when the login is attached; a finished login frees its place. |
| D2 | T4.3a | BMC session pool | low (test) | Test: a BMC profile holding a private key is refused as `wrong_secret_type` before the driver's `Login`. |
| D3 | T4.3b2 | BMC proxy | low (G4) | A console release refused because nothing is held writes `bmc.console.release` with result `failure` and `outcome: not_held`, through the proxy's refusal gate (one a minute per admin, workspace and endpoint, with a `suppressed` count); an event that cannot be written answers 500. |
| D4 | T4.4a | BMC session pool | low (test) | Test: a `Dropped` answer on the WebSocket dial ends the shared session. |
| D5 | T4.4a | BMC proxy | low (test) | Test: a `direct` panel (no driver) passes the body through unbuffered and unchanged. |
| F1 | T1.4 | docs | low | `docs/INSTALL.md` "Disk space": the audit log is not pruned in v1.0, backups are full copies, and on a full disk data changes are refused, logins and setup undone, while device actions may still reach the device with a logged `writing audit event` gap; monitor the data volume. |

## Batches

Batched along the seams of the code they touch, each with its own security review:

- **A, auth and admin CLI:** `internal/core/rbac`, `cmd/server` (admin CLI, config and secret files).
- **B, org, inventory and credentials:** `internal/api/credentials.go`, `internal/core/credential` tests, `internal/core/inventory`, the pin readers in `internal/core/sshx` and `internal/bmc/tlslegacy`, `cmd/server` wiring, the move dialog.
- **C, sshx, terminal and SFTP:** tests only (`internal/api/sftp_review_test.go`, the fake shell in `internal/api/terminal_test.go`, `web/src/lib/terminal/xterm.test.ts`).
- **D, BMC proxy and session pool:** `internal/bmc/proxy`, `internal/bmc/session`.
- **F, docs:** `docs/INSTALL.md`.

No batch for redfish, discovery or importexport: their open items are deferred below.

## Deferred (still open, with reason)

| Source | Item | Reason |
| --- | --- | --- |
| T1.2d, T1.7a, T6.2 | Verify how to stop Windows Error Reporting dumps of `lumarack.exe` | Needs a forced crash and registry changes on a real Windows host: T6.3. The server warns at every start on Windows. |
| T5.3 | Manual discovery check on a real subnet | Deferred by the maintainer to before T6.3 hardware acceptance. |
| T3.2a | Connect budget sized to the actual chain; a browser that leaves during the connect is noticed only when it opens | Needs the hop count from inside `Connect`; both are bounded (2 min) and audited. |
| T3.1c | Fetch key through slow jump hosts can exceed the 30 s API timeout | Cancellation stops the handshakes and the audit writes still happen; a route budget sized to the chain needs the same hop count. |
| T3.3a | The SFTP stall limit also covers opening the connection | Opening is bounded by the stall limit for transfers and the 30 s API timeout for listings, so a chain slower than that cannot open (the same limit as T3.1c). A fix needs an "opened" hook from `sshx` and a budget sized to the chain. Availability only. |
| T3.2b, T3.3b | Open terminal and files panes keep the environment they opened with | Display only; new tabs, reconnects (SFTP) and reloads show the new value. Needs a host-change notification in the shell. |
| T3.2c | Moving a one-pane tab into another tab has no keyboard path | Every other pane action has one; needs a keyboard design for drop targets. |
| T6.1b | The import planner reads full host records for its snapshot | Memory only; bounded by the 4-prepare cap and the workspace caps. |
| T6.1c | Manual backups have no total size or free-space cap | Needs a platform-specific free-space check; one backup a minute, admins only. |
| T6.1d2a | A backup download refused as `busy` is not audited | Serves nothing, admins only, at most 2 downloads run; auditing it needs a refusal gate. |
| T6.1d2b | No test forces a failure inside restore's final transaction; ownership not tested as another user | The rollback leaves only the temporary file, which cleanup deletes (tested); another user needs root. |
| T6.1e | A plain download link cannot show an error body | Needs a HEAD route; the UI says a small file is an error message. |
| T4.2c, T4.3 | Relays buffer whole messages (4 MiB each way) | Memory only; the caps bound the total. Streaming changes the relay's framing. |
| T1.4 | Audit retention and pruning | Scheduled with audit export (v1.1). F1 documents disk monitoring until then. |
| T1.4, T5.1, T3.1 | A device action (power reset, SSH or BMC connect) whose audit write fails afterwards, for example on a full disk, has reached the device unrecorded | Found by the D1 batch F review. Pre-existing design: the event records the device's answer, so it is written after the call; the request answers `ErrNotAudited` and the server logs it. A pre-write "attempt" event before the call needs its own task. Documented in `docs/INSTALL.md` (Disk space). |

## Dropped

### Already fixed

| Source | Item | Where |
| --- | --- | --- |
| T0.2 | Session token stored as SHA-256, absolute lifetime, empty hash never verifies | T1.2a |
| T0.2 | Audit last hash read and insert in one immediate transaction | T1.4 (`10c051e`) |
| T0.2 | Folder move under a descendant refused, cycle detection | T2.1a |
| T0.2 | Endpoints resolved through `hosts` with `workspace_id` | T3.1b, T4.2 (wrong-workspace tests) |
| T0.2, T1.2a | Warn about a world-readable data directory | T1.2a |
| T0.4 | Host allowlist (421), host-only cookie, exact Origin CSRF | T1.2b, T1.7b, T1.7c |
| T0.4 | Proxy sets its own `frame-ancestors` | T4.2 Decision 4 |
| T0.4 | Side-effect-free `load`, hosts routed by ID | T2.4a (`?host=` by ID) |
| T1.1 | `Use` and `Reveal` split, `Reveal` authorized and audited | T2.3b |
| T1.1 | Unseal attempts rate-limited per client | T1.5a |
| T1.2a | `__Host-` cookie, throttling, body limits, generic 401 | T1.2b, T1.2c |
| T1.2a | Instance-admin checks on `CreateUser` and `SetPassword` | T1.3, T2.1c |
| T1.2a, T1.2c | Audit of setup, login, logout, password changes; refusal-event limit kept | T1.4 |
| T1.2b | Exact origins under TLS and trusted proxies | T1.7b |
| T1.2b | `Content-Type: application/json` on every write | T1.5b |
| T1.2c | Per-install HMAC key for usernames | T1.4 (`newUserHasher(key)` from the audit log's install key) |
| T1.3 | Session revocation on instance-admin removal | T2.1c |
| T1.5b | Session expiry timer | T1.5c (`9942194`) |
| T1.6a | "Password change required" outside `router.handle` | T3.2a (WebSocket upgrade order), T4.2 (proxy entry points) |
| T1.7c | BMC content never on the app's origin | T4.2 |
| T2.1a | Inherited setting source path as a list of names | T2.1b |
| T2.1b | Host overrides reference-checked; deleting a referenced host or profile answers 409 | T2.2a (`inventory.ErrInUse`), T2.3a (`credential.ErrInUse`) |
| T2.1b | Profiles of the matching kind; consumers load references with `workspace_id` | T2.3b, T3.1b |
| T2.1b | `folder.move` records inherited changes | T2.2a (`inherited_changed`) |
| T2.1b, T2.2a | Jump host equal to the target, loops, bounded chains | T3.1b (`ErrJumpChain`) |
| T2.2a | `GET /hosts` paging | T2.2b |
| T2.2a, T4.1a | Pool keyed by endpoint, address, port and fingerprint; one client per endpoint | T4.1b, T4.3a |
| T2.2a | Profile assignment control (T45) | T2.3c |
| T2.2c1 | Canonical stored filter, case and repeated keys | T2.2c2 |
| T2.3a | Secret bound to its owner | T2.3b |
| T3.1a | Whole jump chain returned | T3.1b |
| T3.1b | Fetch key through the jump chain | T3.1c |
| T4.1b | Dial failures without a pending certificate audited | T4.2b (`bmc.proxy.dial`) |
| T4.2a | Fetch metadata, method, Origin and Service-Worker checks before the session lookup | T4.2b (`410d424`, `precheck`) |
| T4.2b | `TestLegacyTLSQuarantine` skips `.claude` | `4b7b898` |
| T4.3a | Dropped-session detection, `LoginRequest` matcher | T4.4a |
| T4.3b1 | Console relay cap starvation; idle wording | T4.3b2 (`TestConsoleCapStarvation`) |
| T5.1b2, T5.1c1 | `Collect` only from `collector.go`; `PermPower` checked and audited; real service behind the router | T5.1c1, T5.1c2 |

### Superseded or no longer applicable

| Source | Item | Reason |
| --- | --- | --- |
| T1.6b | Key-file unseal slot after setup | A feature, not a fix; `docs/RECOVERY.md` says it is not available. Needs its own task. |
| T2.4c, T2.4d | Search-based jump host picker | A feature; the user decided to keep the tree-based picker. |
| T4.1b, T4.3 | Hook that ends streams when the vault is sealed | No runtime seal exists (T4.3 Decision 7); shutdown logs out. |
| T4.3a | Test that a changed address gives a separate session | Covered by the pool key and `TestPinChange`, since an address change clears the pin. |
| T4.4a | `EchoesSecret` and encoded secrets | Belongs to the parked T4.4b driver review. |
| T4.4 (T4.3b2) | Whether viewers send input keep-alives | Recorded from the hardware capture in T4.4b. |

### Accepted, not worth fixing

| Source | Item | Reason |
| --- | --- | --- |
| T1.1 | Callers clear key material; one cached AEAD per unseal | Optional; the vault clears its own copies. |
| T1.2b, T1.5a | Wiping passwords after login or unseal | The decoder and request buffer keep copies anyway. |
| T1.2c | A table full of throttled keys refuses new keys | Accepted in T1.2c; needs thousands of addresses. |
| T1.4 | Denial gate records the first probed workspace per minute; head published hourly; handler-rejected policy values not audited | Accepted in T1.4; suppressed counts show the rest. |
| T1.5a | Login `lockout_started` off by one beside a refunded attempt; success row beside a concurrent unseal | The count is right, so no bypass; login code is not touched in this sweep. |
| T1.6a | `ResetPassword` audits only refusals | Server-side errors change nothing, and the audit write would fail the same way. |
| T1.6b | CLI setup audits only success | Refusals need data-directory access (B6) and change nothing. |
| T2.1b, T2.2a, T2.2c2 | Malformed bodies refused in the handler are not audited | Consistent across the API; refused values that reach the service are audited. |
| T2.1c | Login in flight during an admin reset can create an unusable session | The session is limited to the password change, which needs the one-time password. |
| T2.3b (T10) | The JSON encoder's and timeout handler's buffers | B1 removes the encoder copy; the timeout handler's buffer is out of scope (a memory read on an unsealed host). |
| T3.3b | `XMLHttpRequest` cannot refuse redirects | The API never redirects; such a proxy sees the traffic anyway. |
| T4.3b2 | Streams of a released hold close through their close handshake while a new holder starts | Bounded by the close timeout; the release is audited first. |
| T5.1b1, T5.1b2, T5.1c2 | In-memory `auth_failed` hold, shutdown order by defers, gate counts lost after ten minutes | Accepted in T5.1; persisting the hold needs a migration. |

## Security review

Each batch was reviewed by the `security-reviewer` agent. Findings and their handling are listed per batch below.

No batch had a critical or high finding. Every finding was fixed except one, which is recorded under Deferred.

- **A (auth, admin CLI):** three lows, all fixed. Ctrl+\ (SIGQUIT) at a prompt also restores the terminal (`promptSignals`). A relative data directory from `LUMARACK_DATA_DIR` or the config file is refused, since it would resolve against the shell's directory, not the server's. Both readers share `refuseForeignOwner`, which `TestRefuseForeignOwner` covers.
- **B (org, inventory, credentials):** four lows, all fixed.
  - The reveal buffer is allocated for the worst case (6 bytes per secret byte), so `append` never leaves an uncleared copy (`TestSecretJSONCap`).
  - The removed pins are recorded only after the endpoint update succeeds, so a failed move does not name pins that are still in place.
  - `TestEndpointMoveRealPinReaders` runs the real `sshx` and `tlslegacy` readers through a move and checks that both rows are gone.
  - The brief's field name was corrected to `removed_pins`.
- **C (SFTP and terminal tests):** three lows, all fixed. The logout test turns off the periodic session recheck, so only the registry path can end the download. The rate test shows the limit holds across a new session of the same user, and that exactly 20 opens reached the device. The T3.3a reason in the Deferred table was reworded.
- **D (BMC proxy and session pool):** three lows, all fixed.
  - The logins bound is also tested in the attach branch, with a cached detection.
  - The API test checks the `not_held` row, and `TestConsoleReleaseNotHeld` checks the 500 on a failed audit write.
  - `not_held` rows pass the refusal gate.
- **F (docs):** one medium and two lows, all fixed in the docs.
  - Medium: `INSTALL.md` claimed every audited action fails closed on a full disk. It now says that data changes are refused and logins and setup are undone, but device actions (power, connections) can reach the device before their audit write fails. The underlying design (event after the device call) is pre-existing and recorded in the Deferred table.
  - Lows: the note now says which events are rate-limited, and that each backup is a full copy, three pre-migration copies are kept, and an upgrade needs room for one more.

## Test status

- `go test -race -count=1 -p 4 ./...`: all packages pass. With the default parallelism on the Windows dev machine, timing-bound tests in packages this sweep does not touch (`internal/bmc/redfish`, `internal/core/audit`, `internal/core/redfish`, `internal/bmc/proxy` relay) time out under load. Each passes when run alone.
- `golangci-lint run` (Windows, and `GOOS=linux` for the Unix-only files): 0 issues.
- `web`: `npm run check` (0 errors, 0 warnings) and `npm test` (464 tests) pass.
