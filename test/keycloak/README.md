# Keycloak harness for OIDC (T10.3c)

Runs the real OIDC sign-in flow against Keycloak in a container: Lumarack's
real services and HTTPS server, a cookie-keeping HTTP client as the browser,
Keycloak's login form and the callback. **Test only**: every credential here is
a published test value, the certificates are made fresh and thrown away, and
the container listens on loopback.

```
make keycloak-up      # needs Docker and curl; pulls quay.io/keycloak/keycloak (pinned tag)
make test-keycloak    # go test -tags keycloak ./cmd/server
make keycloak-down    # removes the container and the certificates
```

`make test` and `make check` never build the test (build tag `keycloak`) and
never need Docker.

## What is in it

- `docker-compose.yml`: Keycloak, pinned tag, `start-dev --import-realm`, HTTPS
  on `https://127.0.0.1:18444`. The only outbound traffic is pulling the image.
- `realm-lumarack-test.json`: realm `lumarack-test`, the confidential client
  `lumarack` (secret `test-only-client-secret`, PKCE S256 required, a `groups`
  claim in the ID token), redirect URIs
  `https://localhost:18443/auth/oidc/<id>/callback` for the provider IDs the
  test uses, and these users (password `test-only-password`, fixed subjects
  `00000000-0000-4000-8000-<12 hex>`):

  | user | subject suffix | group | use |
  |------|----------------|-------|-----|
  | alice | `0000000000a1` | ops | linked by an admin |
  | bob | `0000000000b2` | ops | links himself in link mode |
  | carol | `0000000000c3` | ops | provisioned |
  | dave | `0000000000d4` | ops | username collides with a local account |
  | eve | `0000000000e5` | ops | unknown to Lumarack, must not be provisioned |
  | frank | `0000000000f6` | ops | disabled at the IdP |
  | grace | `000000000007` | ops | disabled in Lumarack |
  | mallory | `000000000008` | sales | outside `required_claim` |

- `up.sh`, `down.sh`: the make targets. `tools/keycloakcerts` writes the
  throwaway CA and certificate into `.certs/` (git-ignored).
- `cmd/server/oidc_keycloak_test.go`: the test. It listens on
  `127.0.0.1:18443` (the host name in the redirect URIs is `localhost`), so
  nothing else may hold ports 18443 and 18444.

Docker's clock must agree with the host's: Lumarack refuses an ID token issued
more than 10 minutes ago or 60 seconds ahead.

## Coverage

See "IdP acceptance checklist" in `docs/tasks/T10.3-oidc.md`.
