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

> **Status: pre-alpha.** Lumarack is being built in the open. It has not yet passed its acceptance test on real hardware, and no release is published. Do not trust it with production credentials yet. Star or watch the repository to follow along.

Lumarack is a self-hosted platform for reaching every layer of your servers from one place: the management controller (Dell iDRAC, HPE iLO, Supermicro IPMI, Redfish) and the operating system shell (SSH, SFTP).

It discovers servers and management controllers on your network, keeps their credentials in an encrypted vault, and opens BMC panels, KVM consoles and terminals in your browser. Once the vendor login drivers ship, operators reach the BMC with one click and without ever seeing its password ([what works today](docs/SUPPORT.md)).

## Why

Most infrastructure teams juggle browser bookmarks for BMC panels, a password manager for their credentials, certificate warnings from old management cards, and a separate SSH client. Enterprise bastion products solve parts of this, but they are heavy to run and rarely understand BMCs.

Lumarack is built around three ideas:

- **The BMC is a first-class citizen.** One-click login to BMC panels and HTML5 KVM consoles (the v1.0 goal), fleet-wide power and health via Redfish, and network discovery.
- **Organization drives everything.** Workspaces isolate clients, folders carry inherited settings, environments (prod, staging, lab) change how the UI behaves, and tags power filters and fleet operations.
- **Small to run.** One binary or one container, embedded SQLite, no external database.

## What it does today

- Encrypted vault (AES-256-GCM envelope encryption, Argon2id) unsealed with a passphrase, or a key file
- Inventory with workspaces, folders, environments (prod, staging, lab), tags and smart folders
- Multi-user with per-workspace roles (admin, operator, viewer) and a hash-chained audit log of every connection, power action, credential view and change
- BMC panels in the browser through an isolating reverse proxy, on per-endpoint host names, with certificates pinned after an admin confirms them
- Redfish health, temperatures, fans, alerts and power actions across the fleet
- Network discovery of Redfish, IPMI, vendor web panels and SSH hosts
- In-browser SSH terminal with tabs and split panes, SFTP, jump hosts
- Import and export as CSV and JSON, import from `~/.ssh/config`, plain and encrypted backups with an offline restore

**Not yet:** one-click auto-login to iDRAC, iLO and Supermicro panels. The vendor drivers wait for captures from real hardware; until then users log in on the BMC's own page. See [docs/SUPPORT.md](docs/SUPPORT.md) for exactly what works on which controller.

Later releases add a Windows desktop app, MultiExec and Run Command across selected hosts, macros, YAML runbooks, OIDC/SSO and an AI assistant that proposes (never runs) commands. See [docs/PLAN.md](docs/PLAN.md) for the full plan.

## Quick start

You need a Linux host with Docker and the Compose plugin, a DNS name for the app (`lumarack.example.com`), a wildcard DNS record for the BMC proxy (`*.bmc.example.com`), and one certificate covering both.

```sh
sudo git clone https://github.com/lumarack/lumarack.git /opt/lumarack && cd /opt/lumarack
sudo git checkout v1.0.0          # a release
sudo cp .env.example .env         # set LUMARACK_IMAGE (verified, by digest), LUMARACK_HOST, LUMARACK_BMC_DOMAIN
sudo mkdir -p certs               # cert.pem and key.pem (key: owner 65532, mode 600)
sudo docker compose up -d
sudo docker exec -it lumarack lumarack admin setup --data-dir /data
```

Setup asks for the first admin and the vault's unseal passphrase. Keep that passphrase safe: it cannot be recovered. Then open `https://lumarack.example.com`, unseal the vault and log in.

Releases are signed with cosign: check the image's signature and take its digest for `LUMARACK_IMAGE` as shown in [Verifying a release](docs/INSTALL.md#verifying-a-release). [docs/INSTALL.md](docs/INSTALL.md) also covers building from source, getting the certificate (a private CA, ACME DNS-01, or an existing reverse proxy), setup from the shell, unsealing after restarts, upgrades and backups.

## Security model in brief

- **Credentials are encrypted at rest** under a key that exists only wrapped by your unseal passphrase (or key file). The server starts sealed; until an admin unseals it, nothing can be decrypted, no credential is used and no authenticated connection is made to any BMC or host. A stolen database or backup reveals no credential without that passphrase.
- **One permission check and one audit trail.** Every action goes through role-based checks scoped to workspaces, and every connection, power action, credential view, export and admin change is written to a hash-chained audit log.
- **BMC panels are isolated from the app.** Each BMC opens on its own host name; its vendor JavaScript cannot reach the app's session or API, and BMC cookies stay on the server.
- **Credentials only go to verified devices.** BMC certificates and SSH host keys are pinned, and an admin confirms the first one before any credential is sent. Discovery never sends credentials.
- **Hardened by default.** Loopback-only until TLS or a trusted proxy is configured, exact Host and Origin checks, CSRF tokens, a strict Content-Security-Policy, a non-root read-only container. No telemetry and no outbound connection you did not configure.

The full threat model is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Hardware support

| Vendor | Controller | Panel through the proxy | Auto-login | Redfish status and power |
| --- | --- | --- | --- | --- |
| Dell | iDRAC9 | Yes | Planned (v1.0) | Yes |
| Dell | iDRAC8 | Yes | Planned (v1.0) | Partial |
| HPE | iLO 5 / iLO 6 | Yes | Planned (v1.0) | Yes |
| Supermicro | X11 / X12 / X13 | Yes | Planned (v1.0) | Yes |
| Generic | Any HTTPS panel | Yes | — | If available |

Nothing has been verified on real hardware yet; that is the v1.0 acceptance test. Controllers that only offer a Java-based KVM (iDRAC7, older iLO 4, Supermicro X9/X10) are not supported in v1.0. Details, including HTML5 KVM: [docs/SUPPORT.md](docs/SUPPORT.md).

## Documentation

- [docs/INSTALL.md](docs/INSTALL.md): install with Docker Compose, verifying a signed release, certificates, first start, upgrades
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md): every setting, TLS, reverse proxies, the BMC proxy
- [docs/RECOVERY.md](docs/RECOVERY.md): setup and password reset from the shell, backups and restore
- [docs/SUPPORT.md](docs/SUPPORT.md): hardware support today and for v1.0
- [docs/PLAN.md](docs/PLAN.md): architecture and roadmap

## Built with

Go, SQLite, SvelteKit, xterm.js. The desktop app (planned) uses Wails.

## Contributing

Contributions are welcome once the foundation is in place. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first. All contributors sign the [Contributor License Agreement](CLA.md) on their first pull request.

## Security

Locked out, or lost the unseal passphrase? See [docs/RECOVERY.md](docs/RECOVERY.md) for what can and cannot be recovered.

Please do not open public issues for security problems. See [SECURITY.md](SECURITY.md) for how to report a vulnerability privately.

## License

Lumarack is licensed under the [GNU Affero General Public License v3.0](LICENSE).
