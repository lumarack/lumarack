BIN := bin/lumarack$(shell go env GOEXE)
WEB_DEPS := web/node_modules/.package-lock.json

.PHONY: build test lint vuln check clean web dev test-web lint-web tokens

build: web
	go build -trimpath -o $(BIN) ./cmd/server

test:
	go test -race ./...

lint:
	golangci-lint run

# Report known vulnerabilities in code the module can reach. govulncheck is
# pinned as a tool in go.mod and needs network access to vuln.go.dev.
vuln:
	go tool govulncheck ./...

check: lint lint-web vuln test test-web

clean:
	rm -rf bin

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
