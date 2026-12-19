#!/bin/sh
# Downloads nfpm, checks it against the pinned SHA-256 and unpacks the one
# binary (T10.4b2). The hash is the one in nfpm's own checksums.txt for this
# release, taken when the version was approved. Bump the version and the
# hash together, by hand: Dependabot does not see them.
#
#   install-nfpm.sh <dir>   # prints the path of the nfpm binary
set -eu

VERSION=2.49.2
SHA256=494554fc9105c0bcea5c5e8e6cb9b4ac155ff5b22f27501c9e9e8d8803ca1c15
URL="https://github.com/goreleaser/nfpm/releases/download/v${VERSION}/nfpm_${VERSION}_Linux_x86_64.tar.gz"

dest=${1:?usage: install-nfpm.sh <dir>}
mkdir -p "$dest"
tgz="$dest/nfpm_${VERSION}_Linux_x86_64.tar.gz"
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --retry 3 --output "$tgz" "$URL"
got=$(sha256sum "$tgz" | cut -d' ' -f1)
if [ "$got" != "$SHA256" ]; then
  rm -f "$tgz"
  echo "install-nfpm: $tgz has SHA-256 $got, want $SHA256" >&2
  exit 1
fi
tar -xzf "$tgz" -C "$dest" nfpm
rm -f "$tgz"
# --version prints a banner first; the line to check is GitVersion.
if ! "$dest/nfpm" --version | grep -qx "GitVersion: *${VERSION}"; then
  echo "install-nfpm: nfpm does not report version $VERSION" >&2
  exit 1
fi
echo "$dest/nfpm"
