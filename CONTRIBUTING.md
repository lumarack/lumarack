# Contributing to Lumarack

Thank you for your interest in Lumarack. The project is a pre-release candidate, not yet accepted on real hardware, so large external changes are hard to accept right now. Bug reports, hardware reports and design feedback are very welcome.

## Before you start

- **Open an issue first** for anything larger than a small fix, so we can agree on the approach before you spend time on code.
- **Hardware matters.** If you have access to a BMC model that is not in the support matrix, a hardware report (model, firmware version, what works and what does not) is one of the most valuable contributions you can make.
- **Security issues** go through [SECURITY.md](SECURITY.md), never public issues.

## Contributor License Agreement

Every contributor signs the [Contributor License Agreement](CLA.md) once, before their first pull request can be merged. A bot comments on your first pull request with instructions; signing takes a single comment.

Why a CLA: Lumarack is licensed under AGPL-3.0. The CLA lets the maintainer offer Lumarack under additional license terms in the future (for example a commercial edition), which helps fund long-term development. In return, the CLA commits the project to keep every contribution available under an open source license. Read the full text before signing.

## Development setup

Requirements: Go (version in `go.mod`), Node.js LTS, `make`, `golangci-lint`.

```
make dev     # run locally with live frontend reload
make check   # lint + tests; must pass before you open a pull request
```

## Pull requests

- Keep each pull request focused on one change.
- Include tests for new behavior and bug fixes.
- Follow the conventions in [AGENTS.md](AGENTS.md); they apply to humans as well as coding agents.
- Use Conventional Commit messages, e.g. `fix(bmc/drivers): handle iLO 6 session timeout`.
- Describe how you tested the change. For BMC changes, name the hardware model and firmware version you tested against.

## Branches and releases

- `main` is always green. Work happens on short-lived branches named `task/<id>-<slug>` (for example `task/T0.1-repo-skeleton`) and is merged by pull request.
- There are no long-lived alpha or beta branches. Pre-releases are tags: `vX.Y.Z-alpha.N`, `vX.Y.Z-beta.N`, `vX.Y.Z-rc.N`.
- `release/X.Y` branches are created only after v1.0, for patch releases.

## Using AI coding tools

You are welcome to use AI tools. You remain responsible for every line you submit: review it, understand it, and test it as if you had written it by hand.
