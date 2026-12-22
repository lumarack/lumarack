BIN := bin/lumarack$(shell go env GOEXE)
DESKTOP_BIN := bin/lumarack-desktop.exe
# The icon and version resources of the Windows desktop app (tools/winres).
DESKTOP_SYSO := cmd/desktop/rsrc_windows_amd64.syso
DESKTOP_VERSION ?= 0.0.0-dev
WEB_DEPS := web/node_modules/.package-lock.json

.PHONY: test-desktop-tag keycloak-up keycloak-down test-keycloak build desktop desktop-linux test test-heavy test-rest check-static lint vuln check clean web dev test-web lint-web tokens release-snapshot desktop-installer desktop-linux-packages

build: web
	go build -trimpath -o $(BIN) ./cmd/server

# Build the Windows desktop app (T8.D1), from any OS: Wails on WebView2
# needs no cgo. The desktop tag selects the real main over the stub.
desktop: web
	go run ./tools/winres syso -version $(DESKTOP_VERSION) -o $(DESKTOP_SYSO)
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -tags desktop,production -trimpath -ldflags "-H windowsgui" -o $(DESKTOP_BIN) ./cmd/desktop; status=$$?; rm -f $(DESKTOP_SYSO); exit $$status
	go run ./tools/winres check -app -version $(DESKTOP_VERSION) $(DESKTOP_BIN)

# Build the Linux desktop app (T10.4b1) on Linux: Wails on WebKitGTK needs
# cgo, GTK 3 and libwebkit2gtk-4.1 (libgtk-3-dev, libwebkit2gtk-4.1-dev).
# The gtk3 tag selects them over Wails' GTK 4 default, and the guard in
# internal/desktop/webkitguard only exists with it.
#
# The frontend is built with LUMARACK_DESKTOP_WS=1, which adds
# connect-src ws://127.0.0.1:* to the page CSP for the terminal's direct
# socket. That build must reach only this binary: it replaces web/build, so
# run `make web` again before `make build` (T10.4b2 does this in its own
# release job).
desktop-linux: $(WEB_DEPS)
	cd web && LUMARACK_DESKTOP_WS=1 npm run build
	CGO_ENABLED=1 go build -tags desktop,production,gtk3 -trimpath -o bin/lumarack-desktop ./cmd/desktop

# Build the Linux desktop's .tar.gz, .deb and .rpm (T10.4b2) into
# dist-desktop-linux/, as the release does. Needs what desktop-linux needs
# plus nfpm 2.49.2: run packaging/linux/install-nfpm.sh <dir> (it checks the
# pinned SHA-256) and set NFPM to the path it prints. The frontend is built
# with LUMARACK_DESKTOP_WS=1, so run `make web` before `make build`
# afterwards. Then `packaging/linux/smoke-test.sh <version> dist-desktop-linux`
# installs them in containers (Docker).
LINUX_DESKTOP_VERSION ?= 0.0.0-dev
desktop-linux-packages: $(WEB_DEPS)
	cd web && LUMARACK_DESKTOP_WS=1 npm run build
	packaging/linux/build.sh $(LINUX_DESKTOP_VERSION) dist-desktop-linux

# Build the desktop app and its per-user installer (T8.D5) into
# dist-desktop/, on Windows, as the release does. Needs NSIS 3.13: run
# packaging/windows/install-nsis.ps1 -Destination <dir> (it checks the
# pinned SHA-256) and set MAKENSIS to the makensis.exe it prints. Then try
# it with packaging/windows/smoke-test.ps1.
desktop-installer: web
	powershell -NoProfile -ExecutionPolicy Bypass -File packaging/windows/build.ps1 -Version $(DESKTOP_VERSION)

test: test-desktop-tag
	go test -race ./...

# The local terminal (R0.11) is built only with the desktop tag, which the
# run above leaves out.
test-desktop-tag:
	go test -race -tags desktop ./internal/localterm/ ./internal/desktopapp/
	go test -race -tags desktop -run 'Local' ./internal/api/

# CI runs `make test` as two jobs on separate runners. The first takes the
# slowest packages and the second every other one, so a new package is never
# left out.
TEST_HEAVY := ./cmd/server ./internal/api ./internal/bmc/redfish ./internal/bmc/session

test-heavy:
	go test -race $(TEST_HEAVY)

test-rest: test-desktop-tag
	set -e; heavy=$$(go list $(TEST_HEAVY)); rest=$$(go list ./... | grep -vxF "$$heavy"); go test -race $$rest

lint:
	golangci-lint run
	golangci-lint run --build-tags desktop ./internal/localterm/... ./internal/api/... ./internal/desktopapp/...

# Report known vulnerabilities in code the module can reach. govulncheck is
# pinned as a tool in go.mod and needs network access to vuln.go.dev.
vuln:
	go tool govulncheck ./...

check: check-static test

# Everything in check but the Go tests; CI runs it beside them.
check-static: lint lint-web vuln test-web

# OIDC acceptance against a real Keycloak in a container (T10.3c,
# test/keycloak/README.md). Not part of check: it needs Docker and pulls the
# pinned image. keycloak-up makes throwaway certificates and waits until
# Keycloak answers; test-keycloak runs the end-to-end test (build tag
# keycloak); keycloak-down removes the container and the certificates.
keycloak-up:
	sh test/keycloak/up.sh

keycloak-down:
	sh test/keycloak/down.sh

test-keycloak:
	go test -tags keycloak -race -count=1 -v -run Keycloak ./cmd/server

clean:
	rm -rf bin dist

# Dry-run the release (T6.4): archives, checksums, SBOMs and both platform
# images into dist/, with no tag, upload or signature. Needs goreleaser,
# syft and Docker with buildx.
release-snapshot: web
	goreleaser release --snapshot --clean --skip=sign

# Regenerate design/tokens.css from design/tokens.json.
tokens:
	go run ./tools/tokengen

$(WEB_DEPS): web/package-lock.json
	cd web && npm ci

test-web: $(WEB_DEPS)
	cd web && npm test

lint-web: $(WEB_DEPS)
	cd web && npm run check

# Build the frontend into web/build, which the server binary embeds.
web: $(WEB_DEPS)
	cd web && npm run build

# Run the Go server and the Vite dev server (with live reload) together.
# Open the URL Vite prints; it proxies /api and /healthz to the Go server.
dev: $(WEB_DEPS)
	@trap 'kill 0' INT TERM EXIT; go run ./cmd/server & (cd web && npm run dev); wait
