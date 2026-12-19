#!/bin/bash
# Installs the .deb and the .rpm in clean containers and checks them
# (T10.4b2). Needs Docker. Used by release.yml, release-check.yml and by hand:
#
#   smoke-test.sh <version> <dir with the three lumarack-desktop_* files>
#
# The images are pinned by digest (bump them by hand: Dependabot does not
# see them): Ubuntu 22.04 and Debian 12 for the .deb, Fedora 40 (dnf 4) and 43 (dnf 5)
# for the .rpm, the oldest releases the packages promise to support. What is checked
# is in smoke-in-container.sh.
set -euo pipefail

version=${1:?usage: smoke-test.sh <version> <dir>}
dir=$(cd "${2:?usage: smoke-test.sh <version> <dir>}" && pwd)
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

run() { # kind image
  echo "::group::smoke test: $1 on $2"
  # Read-only mounts. The network is needed only to install dependencies.
  docker run --rm --pull=always \
    -v "$dir:/pkg:ro" -v "$here/smoke-in-container.sh:/smoke.sh:ro" \
    "$2" bash /smoke.sh "$1" "$version"
  echo "::endgroup::"
}

run deb ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f
run deb debian:12@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6
run rpm fedora:43@sha256:f01112b9a1f1d0504ad962d9adfa401425033f8ab067e0a821904ebdde5b8ca5
run rpm fedora:40@sha256:3c86d25fef9d2001712bc3d9b091fc40cf04be4767e48f1aa3b785bf58d300ed
echo "smoke test passed"
