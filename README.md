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

> **Status: release candidate (0.19.0-rc.1).** Lumarack is a pre-release candidate, not yet accepted on real hardware. Do not store production credentials in it. v1.0 is released only when auto-login and KVM work on every card in [docs/SUPPORT.md](docs/SUPPORT.md).

Lumarack is a self-hosted platform for reaching every layer of your servers from one place: the management controller (Dell iDRAC, HPE iLO, Supermicro IPMI, Redfish) and the operating system shell (SSH, SFTP).

It finds servers and management controllers on your network, keeps their logins in an encrypted vault, and opens terminals, files, BMC panels and KVM consoles in one window. Run it as a **desktop app** for yourself, or as a **server** for your team.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/host-dark.webp">
  <img alt="The page of one host: processor, memory, disk and running time as figures, what needs attention, and the busiest processes. The sections Terminal, Files, Docker, Services, Logs, Cron, Updates, Security check and BMC are on the left." src="docs/images/host-light.webp">
</picture>

| | |
| --- | --- |
| ![The host tree on the left and a terminal in the middle, with a tab for each open host.](docs/images/terminals-dark.webp) | ![Two hosts next to each other, prod and staging, both showing their services.](docs/images/side-by-side-dark.webp) |
| **Terminals** in tabs and split panes, with files, macros and recording | **Two hosts side by side**, here their services |
| ![Cron jobs with a name, a sentence that says when each one runs, the next run and the last one.](docs/images/cron-light.webp) | ![A table of all hosts with their state, open problems and the time of the last check.](docs/images/host-status-light.webp) |
| **Cron jobs** explained in plain words | **Host status** from background checks |

The hosts in the pictures are invented ([how they are made](docs/SCREENSHOTS.md)).

## Why

Most infrastructure teams juggle browser bookmarks for BMC panels, a password manager, certificate warnings from old management cards, and a separate SSH client. Enterprise bastion products solve parts of this, but they are heavy to run and rarely understand BMCs. Lumarack is built around three ideas:

- **The BMC is a first-class citizen**, next to the shell of the same server.
- **Organization is a tool, not a list.** Folders pass on their settings, environments (prod, staging, lab) change how the app behaves, and tags drive filters and commands on many hosts.
- **Small to run.** One binary or one container, embedded SQLite, no external database.

## What it does

**Connect**
- SSH terminals with tabs, split panes, jump hosts, macros and recording; SFTP between this computer and servers, or from server to server
- BMC panels through an isolating proxy, with certificates an admin confirms; Redfish health, power and virtual media
- VNC and Remote Desktop, inside Lumarack or in your computer's own client, and Telnet (off until an admin turns it on)

**Look after servers**
- A page for each Linux host: overview, Docker, services, logs, cron, updates (apt, dnf, zypper, pacman) and a security check. For root it asks for the sudo password and never stores it.
- Alerts for the hosts you choose, by email, Slack, Teams or webhook, and the state of all hosts on one page
- One command on many hosts, YAML runbooks, and both at a set time

**Keep order**
- Encrypted vault with a recovery key; roles, folder permissions, two-factor login, single sign-on, LDAP and Active Directory
- A hash-chained audit log of every connection, change and look at a password
- Network discovery; import from `~/.ssh/config`, PuTTY, MobaXterm and CSV; encrypted backups

**Experimental:** one-click login to iDRAC, iLO and Supermicro panels. The drivers were written from published descriptions, have been tried briefly on one iDRAC 9, one iDRAC 8 and one Supermicro board but on no iLO, and are off until you turn them on for a host. Without them, you log in on the BMC's own page.

**Honest limits:** much of this has not been tried on real hardware or many real hosts yet ([the list](docs/SUPPORT.md#built-but-not-tested-on-real-hardware-or-hosts)). There is no macOS app, and there are no plugins. The full plan is in [docs/PLAN.md](docs/PLAN.md).

## Install

### Desktop app: for one person

For Windows 10 and 11, and for Linux with GNOME or KDE. Everything stays on your computer.

1. Download the file for your system from the [releases page](https://github.com/lumarack/lumarack/releases): `…_windows_amd64_setup.exe`, `.deb`, `.rpm` or `.tar.gz`.
2. Check it as described for [Windows](docs/INSTALL.md#verifying-the-desktop-app) or [Linux](docs/INSTALL.md#verifying-the-desktop-app-linux). The packages are not signed by a publisher Windows or your distribution knows, so Windows warns about an "Unknown publisher".
3. Install and start it, choose a vault passphrase, and add your first host.

Keep the passphrase safe: without it, or a recovery key made later, nothing can be recovered. The app can also open the window of a team server.

### Server: for a team

You need a Linux host with Docker and the Compose plugin, a DNS name for the app (`lumarack.example.com`), a wildcard DNS record for the BMC proxy (`*.bmc.example.com`), and one certificate covering both.

```sh
sudo git clone https://github.com/lumarack/lumarack.git /opt/lumarack && cd /opt/lumarack
sudo git checkout v0.19.0-rc.1     # a release candidate
sudo cp .env.example .env         # set LUMARACK_IMAGE (verified, by digest), LUMARACK_HOST, LUMARACK_BMC_DOMAIN
sudo mkdir -p certs               # cert.pem and key.pem (key: owner 65532, mode 600)
sudo docker compose up -d
sudo docker exec -it lumarack lumarack admin setup --data-dir /data
```

Setup asks for the first admin and the vault's passphrase. Then open `https://lumarack.example.com`, sign in, unseal the vault and create your first workspace.

Releases are signed with cosign: check the image and take its digest as shown in [Verifying a release](docs/INSTALL.md#verifying-a-release). [docs/INSTALL.md](docs/INSTALL.md) also covers building from source, certificates, upgrades and backups.

## Security model in brief

- **Credentials are encrypted at rest** under a key that exists only wrapped by your unseal passphrase (or key file). The server starts sealed; until an admin unseals it, nothing can be decrypted, no credential is used and no authenticated connection is made to any BMC or host. A stolen database or backup reveals no credential without that passphrase.
- **One permission check and one audit trail.** Every action goes through role-based checks scoped to workspaces, and every connection, power action, credential view, export and admin change is written to a hash-chained audit log.
- **BMC panels are isolated from the app.** Each BMC opens on its own host name; its vendor JavaScript cannot reach the app's session or API, and BMC cookies stay on the server.
- **Credentials only go to verified devices.** BMC certificates and SSH host keys are pinned, and an admin confirms the first one before any credential is sent. Discovery never sends credentials.
- **Hardened by default.** Loopback-only until TLS or a trusted proxy is configured, exact Host and Origin checks, CSRF tokens, a strict Content-Security-Policy, a non-root read-only container. No telemetry and no outbound connection you did not configure.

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
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): what is protected, from whom, and how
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
