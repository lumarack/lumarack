#!/bin/bash
# Builds the Linux desktop release files (T10.4b2) into <outdir>:
#   lumarack-desktop_<version>_linux_amd64.tar.gz
#   lumarack-desktop_<version>_linux_amd64.deb
#   lumarack-desktop_<version>_linux_amd64.rpm
# Run from the repository root, on Linux, after the frontend was built with
# LUMARACK_DESKTOP_WS=1 (the terminal's direct WebSocket needs the widened
# connect-src; no other binary may embed that build). Needs libgtk-3-dev,
# libwebkit2gtk-4.1-dev and pkg-config, and nfpm (NFPM=<path>, from
# install-nfpm.sh). Used by release.yml, release-check.yml and
# `make desktop-linux-packages`.
#
#   build.sh <version> [outdir]
#
# Reproducible: -trimpath, no build ID, stripped, every timestamp taken from
# the commit (SOURCE_DATE_EPOCH), sorted tar entries owned by root, gzip
# without a name or time. The same commit, Go, GTK headers and nfpm give the
# same bytes (release-check.yml rebuilds and compares).
set -euo pipefail
umask 022

version=${1:?usage: build.sh <version> [outdir]}
outdir=${2:-dist-desktop}
nfpm=${NFPM:?set NFPM to the nfpm that install-nfpm.sh printed}
case $nfpm in /*) ;; *) echo "build.sh: NFPM must be an absolute path" >&2; exit 1 ;; esac
[ -x "$nfpm" ] || { echo "build.sh: NFPM '$nfpm' is not executable" >&2; exit 1; }

# Strict SemVer, as the release tag (without its v).
re='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
if ! [[ $version =~ $re ]]; then
  echo "build.sh: version '$version' is not MAJOR.MINOR.PATCH[-PRERELEASE]" >&2
  exit 1
fi

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
cd "$root"
[ -f web/build/index.html ] || { echo "build.sh: web/build/index.html is missing: build the frontend first" >&2; exit 1; }
# The build must carry the desktop's CSP (and the caller must have built it
# for this binary alone).
grep -q 'ws://127.0.0.1:\*' web/build/index.html || {
  echo "build.sh: web/build was not built with LUMARACK_DESKTOP_WS=1" >&2; exit 1; }

export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
name="lumarack-desktop_${version}_linux_amd64"
mkdir -p "$outdir"
outdir=$(cd "$outdir" && pwd)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stage="$work/$name"
mkdir "$stage"

# -buildvcs=false: Go stamps "modified" into the binary when the tree has
# untracked files (the first build's output is one), so a rebuild of the same
# commit would differ.
CGO_ENABLED=1 GOOS=linux GOARCH=amd64 go build -buildvcs=false -tags desktop,production,gtk3 -trimpath \
  -ldflags "-s -w -buildid= -X main.version=$version" -o "$stage/lumarack-desktop" ./cmd/desktop
install -m 0644 LICENSE "$stage/LICENSE"
install -m 0644 "$here/io.github.lumarack.Desktop.desktop" "$stage/io.github.lumarack.Desktop.desktop"
# The favicon is the app mark on its own rounded dark tile, which reads on
# any launcher background.
install -m 0644 assets/logo/favicon.svg "$stage/io.github.lumarack.Desktop.svg"
chmod 0755 "$stage/lumarack-desktop"
touch -d "@$SOURCE_DATE_EPOCH" "$stage"/* "$stage"

tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" \
  -C "$work" -cf - "$name" | gzip -n -9 > "$outdir/$name.tar.gz"

# nfpm resolves the config's src paths against its working directory.
export VERSION=$version
for fmt in deb rpm; do
  (cd "$stage" && "$nfpm" package --config "$here/nfpm.yaml" --packager "$fmt" --target "$outdir/$name.$fmt")
done

(cd "$outdir" && sha256sum "$name.tar.gz" "$name.deb" "$name.rpm")
