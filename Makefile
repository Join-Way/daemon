# Common tasks. Every recipe is plain shell, so the commands also work by hand
# (for example in Git Bash on Windows, where make may be missing).

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: help generate web web-clean build build-agent build-server test test-web lint e2e

help:
	@echo "generate      regenerate protocol, server API, sqlc and web types from their sources"
	@echo "web           build the SPA and copy it into server/internal/webui/dist for go:embed"
	@echo "web-clean     drop the copied SPA, keeping the committed placeholder"
	@echo "build         web + static daemon-server and daemon-agent in bin/"
	@echo "test          go test for every module (DB tests need TEST_DATABASE_URL)"
	@echo "test-web      web unit tests (needs Node)"
	@echo "lint          gofmt, go vet, golangci-lint, biome"
	@echo "e2e           scripts/e2e.sh (needs DAEMON_DATABASE_URL)"

# sqlc runs from its official image so nobody needs a local install.
generate:
	cd protocol && go generate ./...
	cd server && go generate ./internal/api/...
	cd server/internal/db && docker run --rm -v "$$(pwd):/src" -w /src sqlc/sqlc:1.31.1 generate
	cd web && npm run gen:api

web: web-clean
	cd web && npm ci && npm run build
	cp -R web/dist/. server/internal/webui/dist/

# Removes only files git ignores in that directory, then restores the placeholder.
web-clean:
	git clean -fdX -- server/internal/webui/dist
	git checkout -- server/internal/webui/dist/index.html

build: web build-server build-agent

build-server:
	cd server && CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o ../bin/daemon-server ./cmd/daemon-server

build-agent:
	cd agent && CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o ../bin/daemon-agent ./cmd/daemon-agent

test:
	cd protocol && go test ./...
	cd agent && go test ./...
	cd server && go test ./...

# Web unit tests need Node, so they stay out of `make test`.
test-web:
	cd web && npm test

lint:
	test -z "$$(gofmt -l agent protocol server)" || (gofmt -l agent protocol server; exit 1)
	cd agent && go vet ./... && golangci-lint run ./...
	cd server && go vet ./... && golangci-lint run ./...
	cd web && npx biome check .

e2e:
	scripts/e2e.sh
