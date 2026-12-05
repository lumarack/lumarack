#!/bin/sh
# Installs a renewed certificate for Lumarack and makes the container load it
# (docs/INSTALL.md, path 2). Runs as root, as a certbot --deploy-hook or a
# lego --run-hook / --renew-hook.
#
# Settings (environment, all optional):
#   LUMARACK_COMPOSE_DIR  directory holding the docker-compose.yml in use
#                         (default /opt/lumarack)
#   LUMARACK_CERT_DIR     its certs directory (default $LUMARACK_COMPOSE_DIR/certs)
#   LUMARACK_TARGET       app:   Lumarack serves TLS itself (docker-compose.yml);
#                                restarts it, which SEALS THE VAULT until an
#                                admin unseals it again
#                         proxy: nginx serves TLS (deploy/reverse-proxy); reloads
#                                nginx only, Lumarack keeps running
#                         (default app)
set -eu

compose_dir=${LUMARACK_COMPOSE_DIR:-/opt/lumarack}
cert_dir=${LUMARACK_CERT_DIR:-$compose_dir/certs}
target=${LUMARACK_TARGET:-app}

case $target in
app) owner=65532 ;; # the Lumarack container's user
proxy) owner=101 ;; # the nginx-unprivileged container's user
*)
	echo "LUMARACK_TARGET must be app or proxy, not $target" >&2
	exit 2
	;;
esac

if [ -n "${RENEWED_LINEAGE:-}" ]; then # certbot
	chain=$RENEWED_LINEAGE/fullchain.pem
	key=$RENEWED_LINEAGE/privkey.pem
elif [ -n "${LEGO_CERT_PATH:-}" ] && [ -n "${LEGO_CERT_KEY_PATH:-}" ]; then # lego
	chain=$LEGO_CERT_PATH
	key=$LEGO_CERT_KEY_PATH
else
	echo "run this from certbot (--deploy-hook) or lego (--run-hook, --renew-hook)" >&2
	exit 2
fi

# This runs as root: refuse directories another user could tamper with
# (planted links, swapped files, a changed docker-compose.yml).
for d in "$compose_dir" "$cert_dir"; do
	if [ -L "$d" ] || [ ! -d "$d" ]; then
		echo "$d must be a directory, not a link" >&2
		exit 1
	fi
	case "$(stat -c '%u' "$d"):$(stat -c '%a' "$d")" in
	0:*[2367]? | 0:*[2367] | [!0]* | 0?*:*)
		echo "$d must be owned by root and not writable by group or others" >&2
		exit 1
		;;
	esac
done

# The new certificate must parse and match the new key.
cert_pub=$(openssl x509 -noout -pubkey -in "$chain")
key_pub=$(openssl pkey -pubout -in "$key")
if [ -z "$cert_pub" ] || [ "$cert_pub" != "$key_pub" ]; then
	echo "the new certificate does not match its key; nothing was changed" >&2
	exit 1
fi

umask 077
# Write beside the old files, keep the old ones, then rename over them: the
# container never reads a half-written file.
install -m 0644 "$chain" "$cert_dir/cert.pem.new"
install -m 0600 -o "$owner" -g "$owner" "$key" "$cert_dir/key.pem.new"
for f in cert.pem key.pem; do
	if [ -f "$cert_dir/$f" ]; then
		cp -p "$cert_dir/$f" "$cert_dir/$f.old"
	fi
done
mv -f "$cert_dir/cert.pem.new" "$cert_dir/cert.pem"
mv -f "$cert_dir/key.pem.new" "$cert_dir/key.pem"

rollback() {
	echo "loading the new certificate failed; restoring the previous one from *.old" >&2
	for f in cert.pem key.pem; do
		if [ -f "$cert_dir/$f.old" ]; then
			mv -f "$cert_dir/$f.old" "$cert_dir/$f"
		fi
	done
}

cd "$compose_dir"
if [ "$target" = app ]; then
	docker compose restart lumarack
	echo "Lumarack restarted with the new certificate; unseal the vault in the web UI." >&2
else
	if ! docker compose exec -T proxy nginx -t || ! docker compose exec -T proxy nginx -s reload; then
		rollback
		exit 1
	fi
fi
