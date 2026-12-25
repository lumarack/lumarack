<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/lumarack-lockup-dark.svg">
    <img alt="Lumarack" src="assets/logo/lumarack-lockup-light.svg" width="440">
  </picture>
</p>

<p align="center"><strong>From BMC to shell, one place.</strong></p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
  <img alt="Status: release candidate" src="https://img.shields.io/badge/status-release%20candidate-orange">
</p>

---

> **Status: release candidate (0.17.0-rc.1).** Lumarack is a pre-release candidate, not yet accepted on real hardware. Do not store production credentials in it. v1.0 is released only when auto-login and KVM work on every card in [docs/SUPPORT.md](docs/SUPPORT.md).

Lumarack is a self-hosted platform for reaching every layer of your servers from one place: the management controller (Dell iDRAC, HPE iLO, Supermicro IPMI, Redfish) and the operating system shell (SSH, SFTP).

It discovers servers and management controllers on your network, keeps their credentials in an encrypted vault, and opens BMC panels, KVM consoles and terminals in your browser. Where the experimental login works for your card, operators reach the BMC with one click and without ever seeing its password ([what works today](docs/SUPPORT.md)).

## Why

Most infrastructure teams juggle browser bookmarks for BMC panels, a password manager for their credentials, certificate warnings from old management cards, and a separate SSH client. Enterprise bastion products solve parts of this, but they are heavy to run and rarely understand BMCs.

Lumarack is built around three ideas:

- **The BMC is a first-class citizen.** One-click login to BMC panels and HTML5 KVM consoles (the v1.0 goal), fleet-wide power and health via Redfish, and network discovery.
- **Organization drives everything.** Workspaces isolate clients, folders carry inherited settings, environments (prod, staging, lab) change how the UI behaves, and tags power filters and fleet operations.
- **Small to run.** One binary or one container, embedded SQLite, no external database.

## What it does today

- Encrypted vault (AES-256-GCM envelope encryption, Argon2id) unsealed with a passphrase, or a key file, with an optional recovery key
- Inventory with workspaces, folders, environments (prod, staging, lab), tags and smart folders
- Multi-user with per-workspace roles (admin, operator, viewer), folder permissions and a hash-chained audit log of every connection, power action, credential view and change, with a page to search it, fixed reports, and export to a file or syslog
- Installing an SSH key on a host, tried before the host uses it
- A page for each host: overview, terminal, files, Docker containers, systemd services, logs, cron jobs explained in plain words, updates with apt, dnf, zypper and pacman, a security check, and BMC; actions as root ask for the sudo password, which is never stored
- TOTP two-factor login, OpenID Connect single sign-on, and sign-in with LDAP or Active Directory; groups can give roles
- BMC panels in the browser through an isolating reverse proxy, on per-endpoint host names, with certificates pinned after an admin confirms them
- Redfish health, temperatures, fans, alerts and power actions across the fleet
- Network discovery of Redfish, IPMI, vendor web panels and SSH hosts
- In-browser SSH terminal with tabs and split panes, SFTP, jump hosts, macros, host statistics and session recording; Telnet, off until an admin turns it on
- Alerts: background checks of the hosts you choose, with messages by email, Slack, Teams or webhook, and an overview of all hosts
- Run command on many hosts, MultiExec (type into several terminals at once) and YAML runbooks; commands and runbooks at a set time
- Virtual media over Redfish, and scheduled network scans
- A desktop app for Windows and Linux, which adds port forwards and a serial console
- Prometheus metrics
- Import and export as CSV and JSON, import from `~/.ssh/config`, plain and encrypted backups with an offline restore

**Experimental:** one-click login to iDRAC, iLO and Supermicro panels. The drivers were written from published descriptions, have not been tried with a real card, and are off until you turn them on for a host. Without them, users log in on the BMC's own page. See [docs/SUPPORT.md](docs/SUPPORT.md) for exactly what works on which card.

Much of this has not been tried on real hardware or hosts yet ([the list](docs/SUPPORT.md#built-but-not-tested-on-real-hardware-or-hosts)). Not built: a macOS desktop app, and team sync and plugins. See [docs/PLAN.md](docs/PLAN.md) for the full plan.

## Quick start

You need a Linux host with Docker and the Compose plugin, a DNS name for the app (`lumarack.example.com`), a wildcard DNS record for the BMC proxy (`*.bmc.example.com`), and one certificate covering both.

```sh
sudo git clone https://github.com/lumarack/lumarack.git /opt/lumarack && cd /opt/lumarack
sudo git checkout v0.17.0-rc.1     # a release candidate
sudo cp .env.example .env         # set LUMARACK_IMAGE (verified, by digest), LUMARACK_HOST, LUMARACK_BMC_DOMAIN
sudo mkdir -p certs               # cert.pem and key.pem (key: owner 65532, mode 600)
sudo docker compose up -d
sudo docker exec -it lumarack lumarack admin setup --data-dir /data
```

Setup asks for the first admin and the vault's unseal passphrase. Keep that passphrase safe: without it, or a recovery key made later, nothing can be recovered. Then open `https://lumarack.example.com`, log in and unseal the vault. Then create your first workspace under **Administration**.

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
| Dell | iDRAC9 | Yes | Experimental | Yes |
| Dell | iDRAC8 | Yes | Experimental | Partial |
| HPE | iLO 5 / iLO 6 | Yes | Experimental | Yes |
| Supermicro | X11 / X12 / X13 | Yes | Experimental | Yes |
| Generic | Any HTTPS panel | Yes | — | If available |

Nothing has been verified on real hardware yet; that is the v1.0 acceptance test. Controllers that only offer a Java-based KVM (iDRAC7, older iLO 4, Supermicro X9/X10) are not supported in v1.0. Details, including HTML5 KVM: [docs/SUPPORT.md](docs/SUPPORT.md).

## Documentation

- [docs/INSTALL.md](docs/INSTALL.md): install with Docker Compose, verifying a signed release, certificates, first start, upgrades
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md): every setting, TLS, reverse proxies, the BMC proxy
- [docs/RECOVERY.md](docs/RECOVERY.md): setup and password reset from the shell, backups and restore
- [docs/SUPPORT.md](docs/SUPPORT.md): hardware support today and for v1.0
- [docs/PLAN.md](docs/PLAN.md): architecture and roadmap

## Built with

Go, SQLite, SvelteKit, xterm.js. The desktop app uses Wails (WebView2 on Windows, WebKitGTK on Linux).

## Contributing

Please read [CONTRIBUTING.md](CONTRIBUTING.md) before you contribute. All contributors sign the [Contributor License Agreement](CLA.md) on their first pull request.

## Security

Locked out, or lost the unseal passphrase? See [docs/RECOVERY.md](docs/RECOVERY.md) for what can and cannot be recovered.

Please do not open public issues for security problems. See [SECURITY.md](SECURITY.md) for how to report a vulnerability privately.

## License

Lumarack is licensed under the [GNU Affero General Public License v3.0](LICENSE).
