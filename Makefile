.PHONY: build test test-integration lint check

build:
	go build -o bin/auth ./cmd/auth

test:
	go test -race ./...

# Needs BASEFORGE_AUTH_TEST_DATABASE_URL pointing at a disposable database: the auth schema is dropped.
test-integration:
	go test -race -count=1 -tags integration ./internal/postgres/...

lint:
	golangci-lint run ./...

check: lint test build
