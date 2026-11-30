BIN := bin/lumarack$(shell go env GOEXE)

.PHONY: build test lint check clean web dev

build:
	go build -trimpath -o $(BIN) ./cmd/server

test:
	go test -race ./...

lint:
	golangci-lint run

check: lint test

clean:
	rm -rf bin

web:
	@echo "not implemented yet (T0.4)"

dev:
	@echo "not implemented yet (T0.4)"
