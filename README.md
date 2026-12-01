<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/lumarack-lockup-dark.svg">
    <img alt="Lumarack" src="assets/logo/lumarack-lockup-light.svg" width="440">
  </picture>
</p>

<p align="center"><strong>From BMC to shell, one place.</strong></p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
  <img alt="Status: pre-alpha" src="https://img.shields.io/badge/status-pre--alpha-orange">
</p>

---

> **Status: pre-alpha.** Lumarack is being designed and built in the open. Nothing here is ready for production yet. Star or watch the repository to follow along.

Lumarack is a self-hosted platform for reaching every layer of your servers from one place: the management controller (Dell iDRAC, HPE iLO, Supermicro IPMI, Redfish) and the operating system shell (SSH, SFTP).

It discovers servers and management controllers on your network, keeps their credentials in an encrypted vault, and opens BMC panels, KVM consoles and terminals in your browser with one click. Operators reach the BMC without ever seeing its password.

## Why

Most infrastructure teams juggle browser bookmarks for BMC panels, a password manager for their credentials, certificate warnings from old management cards, and a separate SSH client. Enterprise bastion products solve parts of this, but they are heavy to run and rarely understand BMCs.

Lumarack is built around three ideas:

- **The BMC is a first-class citizen.** One-click login to BMC panels and HTML5 KVM consoles, fleet-wide power and health via Redfish, and network discovery.
- **Organization drives everything.** Workspaces isolate clients, folders carry inherited settings, environments (prod, staging, lab) change how the UI behaves, and tags power filters and fleet operations.
- **Small to run.** One binary or one container, embedded SQLite, no external database.

## Planned for v1.0

- Network discovery of iDRAC, iLO, Supermicro and Redfish endpoints and SSH hosts
- Inventory with workspaces, folders, environments, tags and smart folders
- Encrypted vault (AES-256-GCM, envelope encryption) with passphrase or key-file unseal
- BMC reverse proxy with auto-login and HTML5 KVM; operators never see BMC passwords
- Redfish health, temperatures, alerts and power actions across the fleet
- In-browser SSH terminal with tabs and split panes, SFTP, jump hosts
- Multi-user with per-workspace roles (admin, operator, viewer)
- Hash-chained audit log of every connection, power action and credential access
- Import from CSV, JSON and `~/.ssh/config`

Later releases add a Windows desktop app, MultiExec and Run Command across selected hosts, macros, YAML runbooks, OIDC/SSO and an AI assistant that proposes (never runs) commands. See [docs/PLAN.md](docs/PLAN.md) for the full plan.

## Hardware support (v1.0 target)

| Vendor | Controller | Auto-login | HTML5 KVM | Redfish |
| --- | --- | --- | --- | --- |
| Dell | iDRAC9 | Yes | Yes | Yes |
| Dell | iDRAC8 | Yes | Limited | Partial |
| HPE | iLO 5 / iLO 6 | Yes | Yes | Yes |
| Supermicro | X11 / X12 / X13 | Yes | Yes | Yes |
| Generic | Any HTTPS panel | Proxy only | — | If available |

Controllers that only offer a Java-based KVM (iDRAC7, older iLO 4, Supermicro X9/X10) are not supported in v1.0.

## Built with

Go, SQLite, SvelteKit, xterm.js. The desktop app (planned) uses Wails.

## Contributing

Contributions are welcome once the foundation is in place. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first. All contributors sign the [Contributor License Agreement](CLA.md) on their first pull request.

## Security

Locked out, or lost the unseal passphrase? See [docs/RECOVERY.md](docs/RECOVERY.md) for what can and cannot be recovered.

Please do not open public issues for security problems. See [SECURITY.md](SECURITY.md) for how to report a vulnerability privately.

## License

Lumarack is licensed under the [GNU Affero General Public License v3.0](LICENSE).
