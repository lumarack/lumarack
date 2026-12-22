# cmd/desktop

The Lumarack desktop app for Windows and Linux (T8.D1, `docs/tasks/T8.D1-desktop-shell.md`): a Wails v3 window around WebView2 (Windows) or WebKitGTK (Linux) that serves the same frontend and API as the server, in process. The next paragraphs describe Windows; [Linux](#linux-t104b1) has its own section.

It also has a serial console (`docs/tasks/T10.5-serial-console.md`), which the server does not. Virtual media works by URL only: the desktop has no built-in image library.

Its only socket (T8.D2, `docs/tasks/T8.D2-desktop-proxy.md`) is a loopback listener on `127.0.0.1` with a random port. The listener is exclusive, and it closes any connection from another Windows user's process. It answers two kinds of request:

- the terminal's WebSocket upgrades to `ws://wails.localhost/` that carry a single-use ticket. The WebView reaches this name through a host-resolver mapping in its browser arguments.
- the BMC proxy hosts `<endpoint-id>.lumarack.localhost:<port>`, which the default browser opens for BMC panels.

Port forwards each get a loopback listener of their own.

Terminal recording (T8.D3, `docs/tasks/T8.D3-recording.md`) works as on the server, off until a workspace admin turns it on. Recordings are encrypted files in `%LOCALAPPDATA%\Lumarack\recordings`.

Pop-out windows (T9.2c, `docs/tasks/T9.2-multi-screen.md`) are native windows too. The page asks for one through `POST /api/desktop/windows` with a view name and a window ID; Go builds the URL and opens it with the same constructor and options as the main window, on the screen beside it. There are at most 8 windows. Lock closes every pop-out, and closing the main window closes them and ends the app. Terminals move between windows by detach and reattach, and their tickets go through an in-process handoff.

Inventory import and export (T8.D4, `docs/tasks/T8.D4-inventory-exchange.md`) use the same files as the web app: a JSON or CSV export from a server imports on the desktop, and the reverse. Setup gives the local user a workspace named Local. Export opens the Windows Save As dialog; Import opens the Open dialog. Credential profiles, pins and host keys never travel: imported hosts use their folder's profiles, and their keys and pins are confirmed again.

Update notifications (T8.D6, `docs/tasks/T8.D6-update-notify.md`) are notify only and off until the user says yes to the one-time question. `internal/update` then asks `https://api.github.com/repos/lumarack/lumarack/releases` at start and once a day, from Go and never from the WebView, and the notice opens the release page (a URL rebuilt from the version) in the default browser. The app downloads and runs nothing. A build without `-X main.version=<semver>` never checks.

Build it on Windows (or cross-compile from any OS) after building the frontend:

```
make web
make desktop        # bin/lumarack-desktop.exe
```

`make desktop` runs `go build -tags desktop,production -ldflags "-H windowsgui"` with `GOOS=windows CGO_ENABLED=0`. Without both the `desktop` and `production` tags this package builds a stub (Wails turns devtools on in non-production builds) that only says how to build it, so `go build ./...` and `go test ./...` work everywhere.

The app keeps its data in `%LOCALAPPDATA%\Lumarack` (`--data-dir` overrides it) and needs the WebView2 Evergreen runtime, which ships with Windows 11 and current Windows 10.

Releases (T8.D5, `docs/tasks/T8.D5-installer.md`) ship the app and a per-user NSIS installer, both built by `packaging/windows/build.ps1` in `release.yml` and covered by the release's cosign-signed `checksums.txt` and provenance attestation; they are not Authenticode-signed yet. `--remove-data` deletes the default data directory and its Credential Manager key and exits: only the uninstaller's opt-in "Delete my data" uses it. `make desktop-installer` builds both locally, and `packaging/windows/smoke-test.ps1` installs, starts and uninstalls them.

## Linux (T10.4b1)

The same app on WebKitGTK, built on Linux with cgo, `libgtk-3-dev` and `libwebkit2gtk-4.1-dev`: `make desktop-linux` (it builds the frontend with `LUMARACK_DESKTOP_WS=1` for the terminal's direct loopback socket, which replaces `web/build`; run `make web` before `make build` afterwards). The `gtk3` tag is required; without it you get the stub.

Wails v3 has no WebKitGTK hooks for what T59's isolation needs, so `internal/desktop/webkitguard` attaches a navigation policy, a content filter and a dead proxy to every window's web view, and the app's pages are served from `wails://wails`. Data lives in `$XDG_DATA_HOME/lumarack` (default `~/.local/share/lumarack`); WebKit's, GTK's and Mesa's own files go to `webview/` inside it. `go run -tags gtk3 ./internal/desktop/webkitguard/probe` checks the isolation on your desktop. The manual checklist is in `docs/tasks/T10.4-desktop-macos-linux.md`.

Releases (T10.4b2) ship the Linux app as a `.tar.gz`, a `.deb` (Ubuntu 22.04+, Debian 12+) and an `.rpm` (Fedora 40+), built by `packaging/linux/build.sh` in `release.yml` and covered by the same cosign-signed `checksums.txt` and attestation; they are not GPG-signed and there is no apt or yum repository. `lumarack-desktop --version` prints the version; `make desktop-linux-packages` builds the files and `packaging/linux/smoke-test.sh` installs them in containers. See `docs/INSTALL.md`, "Desktop app (Linux)".
