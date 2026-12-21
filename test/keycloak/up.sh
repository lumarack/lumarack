#!/bin/sh
# Starts the Keycloak harness (T10.3c) and waits until its discovery document
# answers. Test only: see docker-compose.yml. Needs Docker and curl.
set -eu
cd "$(dirname "$0")"
[ -f .certs/keycloak.key ] || (cd ../.. && go run ./tools/keycloakcerts test/keycloak/.certs)
chmod 755 .certs
docker compose up -d
url=https://127.0.0.1:18444/realms/lumarack-test/.well-known/openid-configuration
i=0
until curl -fsS --ssl-no-revoke --cacert .certs/ca.pem -o /dev/null "$url" 2>/dev/null; do
	i=$((i + 1))
	if [ "$i" -gt 90 ]; then
		echo "keycloak did not become ready in 3 minutes; see: docker compose -f test/keycloak/docker-compose.yml logs" >&2
		exit 1
	fi
	sleep 2
done
echo "keycloak ready: $url"
