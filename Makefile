# FleetRune build and verification targets. Run `make help` for the list.
#
# Everything here works offline except `lint` and `vuln`, which download the
# pinned staticcheck/govulncheck versions (and govulncheck the Go vulnerability
# database), `docker` and `strace`, which need the pinned base image locally or
# network (`strace` also Debian packages), and `schema-check`, which downloads
# hash-pinned Python wheels on first run. `docs-check` needs python3 and jq.

SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

GO ?= go
# Version embedded with -X github.com/fleetrune/fleetrune/internal/buildinfo.Version. Release builds get it from GoReleaser
# (the tag without the leading v); local builds use git describe when there is
# a repository, else "0.6.0-dev" (internal/buildinfo's default).
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null | sed 's/^v//' || true)
ifeq ($(strip $(VERSION)),)
VERSION := 0.6.0-dev
endif
REVISION ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)

LDFLAGS := -s -w -X github.com/fleetrune/fleetrune/internal/buildinfo.Version=$(VERSION)
BUILD_FLAGS := -trimpath -ldflags "$(LDFLAGS)"
BIN := bin
CMDS := fleetrune fleetrune-advisories fleetrune-upload
# Windows stays source-only until native CI passes and release verification covers .exe archives.
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64

# Pinned tool versions (bump deliberately; dependabot does not see these).
# v0.8.2 is staticcheck 2026.2.2.
STATICCHECK_VERSION := v0.8.2
GOVULNCHECK_VERSION := v1.11.0

FUZZTIME ?= 5s
IMAGE ?= fleetrune:dev
ADVISORIES_IMAGE ?= fleetrune-advisories:dev

HUGO ?= hugo
PAGEFIND ?= pagefind
# 1 adds the search box and its index to docs-build.
DOCS_SEARCH ?= 0
docs-build: export HUGO_PARAMS_SEARCH = $(if $(filter 1,$(DOCS_SEARCH)),true,false)

.PHONY: help build test test-race test-integration test-dates fuzz vet fmt-check lint vuln \
	guard cross docker docker-test strace schema-check docs-check docs-gen docs-gen-check site-check docs-serve docs-build repro go-install-check release-check check clean

help: ## Show this list of targets
	@echo "FleetRune make targets (VERSION=$(VERSION)):"
	@grep -hE '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*## "} {printf "  %-17s %s\n", $$1, $$2}'
	@echo "Variables: VERSION, GO, FUZZTIME (default $(FUZZTIME)), IMAGE, ADVISORIES_IMAGE"

build: ## Build the binaries into ./bin (static, -trimpath, stripped)
	@mkdir -p $(BIN)
	@for c in $(CMDS); do \
		echo "go build $$c ($(VERSION))"; \
		CGO_ENABLED=0 $(GO) build $(BUILD_FLAGS) -o $(BIN)/$$c ./cmd/$$c; \
	done

test: ## Run all tests (unit and integration) once, without the race detector
	$(GO) test -count=1 ./...

test-race: ## Run all tests with the race detector
	$(GO) test -race -count=1 -timeout=30m ./...

test-integration: ## Run the black-box tests in tests/integration (builds the binaries)
	$(GO) test -count=1 ./tests/integration/...

test-dates: ## Run the tests with the clock before and after the sample dates
	@for at in 2008-02-29T23:59:59Z 2040-01-01T00:00:00Z; do \
		echo "Testing with FLEETRUNE_TEST_NOW=$$at"; \
		FLEETRUNE_TEST_NOW=$$at $(GO) test -tags=fleetrune_testclock -count=1 ./... || exit 1; \
	done

fuzz: ## Smoke-run every Fuzz* target for FUZZTIME each (default 5s)
	GO=$(GO) scripts/fuzz.sh $(FUZZTIME)

vet: ## go vet for the host and for every release OS plus windows
	$(GO) vet ./...
	@for os in linux darwin windows; do \
		echo "GOOS=$$os go vet ./..."; GOOS=$$os $(GO) vet ./...; \
	done

fmt-check: ## Fail if any Go file is not gofmt-formatted
	@out=$$(gofmt -l $$(find . -name '*.go' -not -path './bin/*' -not -path './dist/*')); \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi; \
	echo "gofmt: ok"

lint: ## staticcheck for linux and darwin (pinned; downloads on first run)
	@# Install for the host first: `GOOS=x go run` would build a binary for x.
	GOBIN=$(abspath $(BIN)/tools) $(GO) install honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION)
	@for os in linux darwin; do \
		echo "GOOS=$$os staticcheck ./..."; \
		GOOS=$$os $(BIN)/tools/staticcheck ./...; \
	done

vuln: ## govulncheck (pinned; needs network for the vulnerability database)
	$(GO) run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

guard: ## Fail if the scanner links net, os/exec, plugin, internal/feed, internal/upload or raw socket/exec calls, or writes outside internal/outdir
	GO=$(GO) scripts/guard.sh

cross: ## Build the binaries for every release platform into ./bin/cross
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		for c in $(CMDS); do \
			echo "go build $$c $$os/$$arch"; \
			CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build $(BUILD_FLAGS) \
				-o $(BIN)/cross/$${os}_$${arch}/$$c ./cmd/$$c; \
		done; \
	done

docker: ## Build the scanner and fetcher images locally (fleetrune:dev, fleetrune-advisories:dev)
	docker build --build-arg VERSION=$(VERSION) --build-arg REVISION=$(REVISION) \
		-t $(IMAGE) -f Dockerfile .
	docker build --build-arg VERSION=$(VERSION) --build-arg REVISION=$(REVISION) \
		-t $(ADVISORIES_IMAGE) -f Dockerfile.advisories .

docker-test: docker build ## Run the isolated container scan and assert its results
	IMAGE=$(IMAGE) ADVISORIES_IMAGE=$(ADVISORIES_IMAGE) FLEETRUNE=$(BIN)/fleetrune \
		scripts/docker-isolation-test.sh

SECTEST_IMAGE ?= fleetrune-sectest:local

strace: ## Trace every syscall of the scanner on Linux, in Docker (needs ptrace; not part of `check`)
	docker build -t $(SECTEST_IMAGE) - < tests/security/Dockerfile
	docker run --rm --cap-add=SYS_PTRACE -v "$(CURDIR)":/src:ro -w /src \
		$(SECTEST_IMAGE) sh tests/security/strace-test.sh

schema-check: ## Validate real output against schemas/ with an independent validator (needs Python 3.11+; not part of `check`)
	GO=$(GO) scripts/schema-check.sh

docs-check: ## Run every command in the Markdown files in a sandbox; check links and anchors (needs python3, jq; not part of `check`)
	GO=$(GO) scripts/docs-check.sh

docs-gen: ## Fill the generated help and schema blocks in docs/; commit the result
	GO=$(GO) $(GO) run ./tools/docsgen

docs-gen-check: ## Fail if a generated block in docs/ is stale or missing (not part of `check`)
	GO=$(GO) $(GO) run ./tools/docsgen -check

site-check: ## Check the site built by docs-build: links, anchors, other hosts, inline code, titles, schemas (needs python3)
	GO=$(GO) scripts/site-check.sh --self-test
	GO=$(GO) scripts/site-check.sh site/public

docs-serve: ## Preview docs.fleetrune.com at http://localhost:1313 while editing (needs hugo)
	$(HUGO) server --source site --disableFastRender

docs-build: ## Build docs.fleetrune.com into site/public; warnings are errors (needs hugo; DOCS_SEARCH=1 also pagefind)
	$(HUGO) --source site --cleanDestinationDir --panicOnWarning --printPathWarnings
ifeq ($(DOCS_SEARCH),1)
	$(PAGEFIND) --site site/public --quiet
	@# The site has its own search dialog: drop Pagefind's ready-made ones.
	rm -f site/public/pagefind/pagefind-*ui.* site/public/pagefind/pagefind-highlight.js
endif

release-check: ## Rehearse a release without publishing (needs goreleaser and syft; not part of `check`)
	GO=$(GO) scripts/release-rehearsal.sh

repro: ## Build twice (different source path, empty cache) and compare SHA-256
	GO=$(GO) scripts/repro.sh

go-install-check: ## Check that `go install ...@REF` works for the current commit (uncommitted changes are not seen)
	GO=$(GO) scripts/go-install-check.sh

check: fmt-check vet test-race guard lint vuln fuzz cross repro go-install-check docker-test ## Everything a pull request must pass
	@echo "make check: all targets passed"

clean: ## Remove build output (bin/, dist/)
	rm -rf $(BIN) dist
