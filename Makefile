# obsidian-lock Makefile

BINARY_NAME := obsidian-lock
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS := -ldflags "-s -w -X main.version=$(VERSION)"

.PHONY: build install clean test lint release checksums help

## build: Compile the binary
build:
	go build $(LDFLAGS) -o $(BINARY_NAME) .

## install: Install to $$GOPATH/bin
install:
	go install $(LDFLAGS) .

## test: Run all tests
test:
	go test ./... -v -count=1

## lint: Run go vet
lint:
	go vet ./...

## release: Cross-compile for multiple platforms
release: clean
	mkdir -p dist
	GOOS=darwin  GOARCH=amd64 go build $(LDFLAGS) -o dist/$(BINARY_NAME)-darwin-amd64 .
	GOOS=darwin  GOARCH=arm64 go build $(LDFLAGS) -o dist/$(BINARY_NAME)-darwin-arm64 .
	GOOS=linux   GOARCH=amd64 go build $(LDFLAGS) -o dist/$(BINARY_NAME)-linux-amd64 .
	GOOS=linux   GOARCH=arm64 go build $(LDFLAGS) -o dist/$(BINARY_NAME)-linux-arm64 .
	@echo "Binaries in dist/"

## checksums: SHA256 checksums for release binaries
checksums: release
	cd dist && shasum -a 256 * > checksums.txt
	@cat dist/checksums.txt

## clean: Remove build artifacts
clean:
	rm -f $(BINARY_NAME)
	rm -rf dist/

## help: Show this help
help:
	@grep -E '^## ' Makefile | sed 's/## //' | column -t -s ':'
