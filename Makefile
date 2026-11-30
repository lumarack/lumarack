BIN := bin/lumarack$(shell go env GOEXE)
WEB_DEPS := web/node_modules/.package-lock.json

.PHONY: build test lint check clean web dev test-web lint-web tokens

build:
	go build -trimpath -o $(BIN) ./cmd/server

test:
	go test -race ./...

lint:
	golangci-lint run

check: lint lint-web test test-web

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

web:
	@echo "not implemented yet (T0.4)"

dev:
	@echo "not implemented yet (T0.4)"
