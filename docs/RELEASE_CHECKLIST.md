# Release checklist

For the maintainer. The examples release `v0.9.0-rc.1`; use your version everywhere. How the pipeline works: [T6.4](tasks/T6.4-releases.md).

## Before the tag

- [ ] The release change is merged and every check on `main` is green. A job that was never picked up by a runner can be re-run.
- [ ] **Security reports can reach you.** Turn on **Settings, Code security, Private vulnerability reporting**: it is the only private channel `SECURITY.md` names. Check that the repository's **Security** tab offers **Report a vulnerability**.
- [ ] **Only you can release.** **Settings, Rules, Rulesets:** a tag ruleset for `v*` that restricts creation, update and deletion to maintainers. **Settings, Environments, release:** deployment tags limited to `v*`, and yourself as required reviewer (leave "prevent self-review" off if you are the only one). Without these, anyone with write access can publish a signed release.
- [ ] **The version is new.** Never reuse one, also not a deleted one. `v1.0.0-rc.1` was built on 2026-12-05: its signature, its attestation and possibly the image `ghcr.io/lumarack/lumarack:1.0.0-rc.1` still exist. Delete that image version under the organisation's **Packages**.
- [ ] `docs/releases/v<version>.md` exists (the release refuses to start without it) and is still true. The version in `README.md`, `.env.example` and `docs/INSTALL.md` matches.
- [ ] Scan the QR code of **Account, Set up two-factor login** with a phone and sign in with its code. This has never been done.

## The tag

On an up-to-date, clean `main`:

```powershell
git switch main
```

```powershell
git pull --ff-only
```

```powershell
git tag -a v0.9.0-rc.1 -m "Lumarack 0.9.0-rc.1"
```

```powershell
git push origin v0.9.0-rc.1
```

## After the release run

- [ ] Approve the `release` environment when the run asks, and check that every job passed. `desktop-signed` is skipped while `WINDOWS_SIGNING` is not set.
- [ ] The **draft** release is marked **Pre-release** and holds: three server archives (linux amd64 and arm64, windows amd64) with their `.sbom.json`, the Windows app and `_setup.exe`, the app's SBOM, the Linux `.deb`, `.rpm`, `.tar.gz` and the tarball's SBOM, `checksums.txt` and `checksums.txt.sigstore.json`.
- [ ] Its text is the release notes file. `latest` on the releases page has not moved.
- [ ] First release only: make the package `lumarack` public (organisation, **Packages**, package settings).
- [ ] Verify the draft as in [INSTALL.md, Verifying a release](INSTALL.md#verifying-a-release). Check the image from a machine that is not logged in to ghcr.io. The package has the tag `0.9.0-rc.1`, and no `latest` or `0.9`.
  A draft's files have no public download link, so the download commands there fail until you publish. Before that, fetch the files with the GitHub CLI, in an empty folder outside the repository, and skip those commands:

  ```powershell
  gh release download v0.9.0-rc.1 --repo lumarack/lumarack
  ```
- [ ] Publish the draft.
- [ ] Install the image by digest and the Windows installer from the published files (the installer has not been installed on your computer by hand yet).

## Withdrawing a bad candidate

A published signature cannot be taken back: the Rekor log keeps it. So remove the files, say so, and move on to the next number.

1. Edit the release: add a warning at the top. Then delete it, or set it back to draft.
2. Delete the image version `0.9.0-rc.1` under **Packages** (with its signature and attestation entries).
3. Delete the tag (your ruleset must allow you): `git push origin :refs/tags/v0.9.0-rc.1`, then `git tag -d v0.9.0-rc.1`.
4. If it is a security problem, publish a security advisory naming the version and the image digest.
5. Fix, and release `rc.2`. Never the same number again.

Desktop users who check for pre-releases are told only about a **higher** version, not that one was withdrawn.

## Linux desktop checks

The manual checklist of [T10.4](tasks/T10.4-desktop-macos-linux.md#manual-checklist-linux-the-maintainer-runs-it-t104-stays-unticked), run with the **released** packages on Ubuntu 24.04 and Fedora 40 or newer, GNOME. Verify and install the file as in [INSTALL.md](INSTALL.md#desktop-app-linux). Write each result into the brief.

- [ ] **Starts:** `lumarack-desktop --version` prints the version. Launch from the menu, set up, lock, unlock. A second launch focuses the first; a relaunch after a clean exit works.
- [ ] **Origin:** create a host and a folder (no 403).
- [ ] **Isolation probe** (needs the source at the tag, Go, `libgtk-3-dev`, `libwebkit2gtk-4.1-dev`): `go run -tags gtk3 ./internal/desktop/webkitguard/probe` prints `PASS`.
- [ ] **Terminal:** opens, takes input, resizes and closes (`ss -ltnp` shows the loopback port).
- [ ] **Other browsers get nothing:** a page on another local origin cannot open `ws://127.0.0.1:<port>/api/...`, without a ticket or with a used one.
- [ ] **Window:** no developer tools (F12, Ctrl+Shift+I), no right-click menu, a dropped file does nothing, no swipe navigation, no permission prompts; the same in a pop-out and a saved layout.
- [ ] **Export:** cancel, new file, overwrite (asks first), unwritable folder (clear error, no file left).
- [ ] **Keychain:** turn it on, relaunch without a passphrase; `lumarack-desktop --remove-data` refuses while the app runs, and afterwards removes the data and the keyring item.
- [ ] **Opener:** a BMC panel and the release page open in the default browser; with `xdg-open` removed the address is shown.
- [ ] **Files:** nothing written outside `~/.local/share/lumarack` except GTK's file-chooser state in dconf.
- [ ] **Downloads:** try an SFTP download and record what happens.
- [ ] **Sessions:** starts under Wayland and X11.
- [ ] Upgrading to the next candidate keeps the data; removing the package keeps it too.
