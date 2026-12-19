#!/bin/bash
# Runs inside a throwaway container as root (started by smoke-test.sh):
#
#   smoke-in-container.sh deb|rpm <version>
#
# with the release files mounted at /pkg. Installs the package, checks what it
# placed and what it did not, runs the binary, removes the package and checks
# that user data stays.
set -euo pipefail

kind=${1:?kind}
version=${2:?version}
name="lumarack-desktop_${version}_linux_amd64"
pkg="/pkg/$name.$kind"

fail() { echo "smoke test FAILED: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

[ -f "$pkg" ] || fail "$pkg is missing"
[ -f "/pkg/$name.tar.gz" ] || fail "/pkg/$name.tar.gz is missing"

# The files the package must hold, and nothing else.
if [ "$kind" = deb ]; then
  want="/usr/bin/lumarack-desktop
/usr/share/applications/io.github.lumarack.Desktop.desktop
/usr/share/doc/lumarack-desktop/copyright
/usr/share/icons/hicolor/scalable/apps/io.github.lumarack.Desktop.svg"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  install_pkgs() { apt-get install -y -qq --no-install-recommends "$@" >/dev/null; }
  remove_pkg() { apt-get purge -y -qq lumarack-desktop >/dev/null; }
  listed() { dpkg -L lumarack-desktop; }
else
  want="/usr/bin/lumarack-desktop
/usr/share/applications/io.github.lumarack.Desktop.desktop
/usr/share/icons/hicolor/scalable/apps/io.github.lumarack.Desktop.svg
/usr/share/licenses/lumarack-desktop/LICENSE"
  install_pkgs() { dnf install -y -q --setopt=install_weak_deps=False "$@" >/dev/null; }
  remove_pkg() { dnf remove -y -q lumarack-desktop >/dev/null; }
  listed() { rpm -ql lumarack-desktop; }
fi

# No maintainer scripts and no triggers (T93): the package only places files.
if [ "$kind" = deb ]; then
  rm -rf /tmp/ctl && mkdir /tmp/ctl && dpkg-deb -e "$pkg" /tmp/ctl
  [ "$(ls /tmp/ctl | sort | tr '\n' ' ')" = "control md5sums " ] || fail "control members: $(ls /tmp/ctl)"
else
  [ -z "$(rpm -qp --scripts "$pkg" | tr -d '[:space:]')" ] || fail "the rpm has scriptlets"
  [ -z "$(rpm -qp --triggers "$pkg" | tr -d '[:space:]')" ] || fail "the rpm has triggers"
fi
ok "no maintainer scripts or triggers"

# Dependencies must resolve on a clean system (the install pulls WebKitGTK).
install_pkgs "$pkg"
ok "installs with its dependencies"

# Exactly the expected files, no symlinks, regular files only.
files=$(listed | while read -r p; do [ -d "$p" ] || echo "$p"; done | sort)
[ "$files" = "$(printf '%s\n' "$want" | sort)" ] || fail "installed files:
$files"
for p in $files; do
  [ -f "$p" ] && [ ! -L "$p" ] || fail "$p is not a regular file"
done
ok "installed files are exactly the expected four"

# Modes and owners: root-owned, 0755 for the binary, 0644 for the rest; no
# setuid, setgid or sticky bit and nothing group- or world-writable, on
# files or on the directories the package owns.
for p in $(listed); do
  [ "$p" = / ] && continue
  [ "$(stat -c %u:%g "$p")" = 0:0 ] || { [ -d "$p" ] && continue; fail "$p is not owned by root"; }
  if [ -f "$p" ]; then
    want_mode=644
    [ "$p" = /usr/bin/lumarack-desktop ] && want_mode=755
    [ "$(stat -c %a "$p")" = "$want_mode" ] || fail "$p has mode $(stat -c %a "$p"), want $want_mode"
  fi
  [ -z "$(find "$p" -maxdepth 0 -perm /7022)" ] || fail "$p has a special or group/world-writable bit"
done
ok "modes: root-owned, 0755 binary, 0644 files, nothing setuid or writable by others"

# The binary is the one in the tarball.
mkdir -p /tmp/tarball && tar -xzf "/pkg/$name.tar.gz" -C /tmp/tarball
[ "$(sha256sum < /usr/bin/lumarack-desktop)" = "$(sha256sum < "/tmp/tarball/$name/lumarack-desktop")" ] \
  || fail "the installed binary differs from the tarball's"
ok "binary identical to the tarball's"

# Links, and runs far enough to print its version (no display needed).
ldd_out=$(ldd /usr/bin/lumarack-desktop)
if grep -q 'not found' <<<"$ldd_out"; then
  grep 'not found' <<<"$ldd_out" >&2
  fail "unresolved libraries"
fi
[ "$(/usr/bin/lumarack-desktop --version)" = "$version" ] || fail "--version printed '$(/usr/bin/lumarack-desktop --version)'"
ok "links and prints version $version"

# Desktop entry: valid, and it names the installed binary and icon.
if [ "$kind" = deb ]; then install_pkgs desktop-file-utils xvfb xauth dbus; else install_pkgs desktop-file-utils xorg-x11-server-Xvfb xauth dbus-daemon; fi
desktop=/usr/share/applications/io.github.lumarack.Desktop.desktop
desktop-file-validate "$desktop" || fail "desktop-file-validate"
[ "$(sed -n 's/^Exec=//p' "$desktop")" = /usr/bin/lumarack-desktop ] || fail "Exec does not name the binary"
icon=$(sed -n 's/^Icon=//p' "$desktop")
[ -f "/usr/share/icons/hicolor/scalable/apps/$icon.svg" ] || fail "icon $icon is not installed"
ok "desktop entry valid"

# Nothing else added: no service, autostart, udev or cron file. (A package
# without maintainer scripts cannot create accounts or groups; dependencies
# such as dbus may, so /etc/passwd is not compared.)
extra=$(find /etc/systemd /usr/lib/systemd /lib/systemd /etc/xdg/autostart /etc/udev /usr/lib/udev /lib/udev /etc/cron* /etc/init.d \
  -iname '*lumarack*' 2>/dev/null || true)
[ -z "$extra" ] || fail "service, autostart, udev or cron files: $extra"
ok "no service, autostart, udev or cron file"

# Starts under a virtual display and a session bus (Wails' single-instance
# check needs the bus, as every desktop session has one; without it the app
# exits with status 1 and no message). The WebKit sandbox, the GPU and the
# Secret Service are not available in a container, so the sandbox is off and
# rendering is software, for this test only. "Starts" means still running
# after 12 s, with the version logged and the data directory created.
out=$(mktemp)
set +e
timeout 12 dbus-run-session -- xvfb-run -a env WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1 \
  WEBKIT_DISABLE_COMPOSITING_MODE=1 LIBGL_ALWAYS_SOFTWARE=1 GDK_BACKEND=x11 \
  /usr/bin/lumarack-desktop --data-dir /tmp/smoke-data >"$out" 2>&1
status=$?
set -e
if [ "$status" != 124 ]; then
  echo "--- output:"; tail -n 30 "$out"
  fail "lumarack-desktop exited with status $status within 12 s under Xvfb"
fi
grep -q "starting lumarack desktop.*version=$version" /tmp/smoke-data/desktop.log || fail "desktop.log lacks the start line"
[ "$(stat -c %a /tmp/smoke-data)" = 700 ] || fail "the data directory is not 0700"
ok "starts under Xvfb, logs $version, data directory is 0700"

# Removal takes the files and leaves the user's data (per user, under
# $XDG_DATA_HOME, never the package's).
mkdir -p "$HOME/.local/share/lumarack" && echo keep > "$HOME/.local/share/lumarack/marker"
remove_pkg
for p in $files; do [ ! -e "$p" ] || fail "$p survived removal"; done
[ "$(cat "$HOME/.local/share/lumarack/marker")" = keep ] || fail "removal touched user data"
[ -f /tmp/smoke-data/desktop.log ] || fail "removal touched the data directory the app created"
ok "removal takes the files and keeps user data"
echo "smoke test ($kind) passed"
