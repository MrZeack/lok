SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c

BIN_NAME := lok
DIST_DIR := dist
BIN_PATH := $(DIST_DIR)/$(BIN_NAME)
# Same default as scripts/install.sh; override only on the command line (make install-bin PREFIX=...).
PREFIX := $(HOME)/.local
MIN_COVERAGE ?= 80

.PHONY: env install lint vuln test build install-bin ops-test check bump clean

env:
	@command -v go >/dev/null 2>&1 || { echo "error: go is required" >&2; exit 1; }
	@go version

install: env
	@go mod download
	@go mod verify

lint: env
	@unformatted=$$(gofmt -l .); \
	if [ -n "$$unformatted" ]; then \
		echo "error: unformatted Go files:" >&2; \
		echo "$$unformatted" >&2; \
		exit 1; \
	fi
	@go vet ./...
	@# DEFERRED(D-2): run golangci-lint automatically once installed/configured
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run ./...; \
	fi

vuln: env
	@go tool govulncheck ./...

test: env
	@go test -race -coverprofile=coverage.out ./...
	@total=$$(go tool cover -func=coverage.out | awk '/^total:/ {gsub(/%/, "", $$3); print $$3}'); \
	echo "Total statement coverage: $${total}% (minimum: $(MIN_COVERAGE)%)"; \
	awk -v cov="$$total" -v min="$(MIN_COVERAGE)" 'BEGIN { if (cov + 0 < min + 0) { exit 1 } }'

build: env
	@mkdir -p $(DIST_DIR)
	@CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BIN_PATH) ./cmd/lok

install-bin: build
	@mkdir -p "$(PREFIX)/bin"
	@install -m 0755 $(BIN_PATH) "$(PREFIX)/bin/$(BIN_NAME)"
	@"$(PREFIX)/bin/$(BIN_NAME)" --version
	@case ":$$PATH:" in \
		*":$(PREFIX)/bin:"*) ;; \
		*) echo "warning: $(PREFIX)/bin is not in your PATH; add it to run '$(BIN_NAME)' from anywhere" >&2 ;; \
	esac

ops-test:
	@bash scripts/operations.test.sh

check: env lint vuln test build ops-test

bump:
	@bash scripts/bump.sh "$(TYPE)" "$(VERSION)"

clean:
	@rm -rf $(DIST_DIR) coverage.out
