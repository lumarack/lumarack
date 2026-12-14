# AGENTS.md

Instructions for coding agents (Claude Code, OpenCode and others) working on Lumarack. Read this file fully at the start of every session.

## What Lumarack is

A self-hosted platform that unifies BMC access (iDRAC, iLO, Supermicro, Redfish) and SSH in one web UI. It is security-sensitive software: it stores credentials for entire data centers. Treat every change accordingly.

The full design lives in `docs/PLAN.md`. When this file and the plan disagree, stop and ask.

## How to work

- **One task per session.** Tasks come from the task lists in `docs/PLAN.md`; work on the task the maintainer names, and if none is named, ask. A task with a file in `docs/tasks/` uses that file as its brief. Do not start the next task, and do not implement anything from a later task "while you are there".
- **Plan first.** Before writing code, list the files you plan to create or change and your approach, then wait for the maintainer's go-ahead. Foundation tasks (T0.x) need no go-ahead. For tasks that do not touch `vault`, `auth`, `rbac`, `audit`, `bmc/proxy`, `bmc/session` or `tlslegacy`, the maintainer may waive it for a session.
- **Tick the task** in `docs/PLAN.md` in the same pull request that completes it.
- **Read before writing.** Before changing a package, read its existing code and tests.
- **Tests ship with the change.** A task is done only when its tests exist and `make check` passes.
- **Small, reviewable diffs.** If a task turns out to need more than about 500 changed lines, stop and propose a split.
- **Ask instead of guessing** when a requirement is ambiguous, a dependency is missing, or a decision is not covered by the plan.
- **Security-relevant briefs cite the goals (G) and threats (T) from `docs/THREAT_MODEL.md` that they address.**
- **Security review is mandatory.** Before ending any task that touches `internal/core/{vault,auth,rbac,audit,sshx,importexport,credential,fleet,telnetx,redfish}`, `internal/{vmedia,desktop}`, `internal/bmc/`, `internal/api/` or migrations, delegate to the `security-reviewer` subagent (`.claude/agents/security-reviewer.md`) with the task ID and the full list of changed files. Fix every critical and high finding before finishing; list medium and low findings in the session summary.
- **Use the Explore subagent** when you need to read more than about ten files to understand existing code, so that raw file contents stay out of this session.
- At the end of a session, summarize: what changed, what was tested, what is left, and any decision you made that the plan does not cover.

## Commands

```
make build      # build the server binary (embeds the frontend)
make test       # go test ./... with -race
make lint       # golangci-lint run
make vuln       # govulncheck: known vulnerabilities in reachable Go code
make check      # lint + lint-web + vuln + test + test-web; must pass before a task is done
make web        # build the frontend (web/)
make dev        # run the server with live frontend reload
```

If a command does not exist yet, creating it is part of the foundation tasks; do not invent alternatives.

## Repository layout

Read the tree for the package list. What it does not tell you:

- `internal/core/<pkg>/` holds business logic; `internal/api/` and the shells in `cmd/` call it.
- `design/tokens.json` is the source; `design/tokens.css` is generated with `make tokens`.
- `web/` is built statically and embedded into the binary via `go:embed`.

## Architecture rules

1. **Layering.** `internal/core/*` never imports `net/http`, `internal/api`, Wails, or another core package's storage code. Each core package exposes a service interface; `internal/api` and the shells call only those interfaces.
2. **One permission check.** Every authorization decision goes through `rbac.Authorize`. Handlers never check roles themselves.
3. **Audit every action.** Connections, power actions, credential views and exports, user and role changes, and fleet operations each write an audit event through the `audit` package.
4. **Workspace scoping.** Every query on a workspace-scoped table filters on `workspace_id`. A missing filter is a security bug, not a style issue.
5. **Legacy TLS is quarantined.** Only `internal/bmc/tlslegacy` may enable legacy protocols or ciphers. The application's own HTTPS server always uses modern defaults.
6. **Migrations are append-only.** Never edit a merged migration; add a new one.

## Security rules

- Never log, print, or include in errors: passwords, keys, tokens, decrypted secrets, the DEK, session cookies, or BMC session cookies.
- Use `crypto/rand` for all randomness that matters. Never `math/rand`.
- Use only the vetted primitives already chosen: AES-256-GCM, Argon2id, Ed25519 / RSA via `x/crypto/ssh`. Do not add new cryptographic algorithms or libraries without asking.
- Compare secrets with `crypto/subtle.ConstantTimeCompare`.
- Validate and bound all input from HTTP, WebSocket and BMC responses (sizes, timeouts, allowed values).
- New third-party dependencies need a reason in the session summary. Prefer the standard library.

## Go conventions

- Go version: as set in `go.mod`. Format with `gofmt`; lint with the repo's `.golangci.yml`.
- Pass `context.Context` as the first parameter to anything that does I/O.
- Wrap errors with `fmt.Errorf("doing x: %w", err)`; define sentinel errors for conditions callers branch on.
- Log with `log/slog`, structured key-value pairs, no secrets.
- No package-level mutable state. Dependencies are passed in through constructors.
- Table-driven tests; use `t.Parallel()` where safe. Tests touching SQLite use a temp database per test.

## Frontend conventions

- SvelteKit, static adapter, TypeScript.
- Use the design system in `design/` only: tokens from `design/tokens.json` (compiled to `design/tokens.css`), component styles from `design/components.css`, guidelines in `design/README.md` and `design/components/`. No hard-coded colors, font sizes or spacing values. Fonts are served from the binary, never from a CDN.
- Every interactive element is a real `<button>`, `<a>` or form control, reachable by keyboard.
- Text contrast at least 4.5:1 in both light and dark themes.
- Environment (prod, staging, lab) must always be visible on hosts and tabs.

## Commits

- Conventional Commits: `feat(vault): add passphrase unseal`, `fix(bmc/proxy): ...`, `test(...)`, `docs(...)`, `chore(...)`.
- One logical change per commit. Never commit generated build output, secrets, or local databases.

## Do not

- Do not change `LICENSE`, `CLA.md`, `SECURITY.md` or this file unless the task says so.
- Do not disable tests, linters or the race detector to make `make check` pass.
- Do not add telemetry or any outbound network call that the user did not configure.
