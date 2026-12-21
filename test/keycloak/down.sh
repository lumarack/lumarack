#!/bin/sh
# Stops the Keycloak harness and removes its throwaway certificates.
set -eu
cd "$(dirname "$0")"
docker compose down --volumes --remove-orphans
rm -rf .certs
