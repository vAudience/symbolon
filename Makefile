# symbolon gates. `make ci-local` IS the CI until DC14: every gate runs in
# both modules (the root library and the nested tests/ module, which root
# ./... does not cover).

TESTS_DIR      := tests
COVERAGE_MIN   := 85
FUZZ_TIME      := 15s
# Go's minimizer spends up to 60s on each new input by default, which looks
# like a stalled fuzzer in a short run.
FUZZ_MINIMIZE  := 3s
# Gitignored; overwritten on every run.
COVER_PROFILE  := coverage.out
# Packages a consumer imports. internal/storetest is test support.
LIBRARY_PKGS   := . ./middleware ./sqlstore

.PHONY: help build vet fmt-check lint tidy-check stdlib-check test coverage fuzz-short integration e2e \
	vuln license-check docs-check public-hygiene gitleaks ci-local hooks hooks-status

help: ## List targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-16s %s\n", $$1, $$2}'

build: ## Compile both modules, every build tag
	go build ./...
	go -C $(TESTS_DIR) build ./...
	go -C $(TESTS_DIR) vet -tags e2e ./...

vet: ## go vet both modules
	go vet ./...
	go -C $(TESTS_DIR) vet ./...

fmt-check: ## gofmt finds nothing to change
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt:"; echo "$$out"; exit 1; fi

lint: fmt-check ## golangci-lint (config verified first) on both modules and tags, plus shellcheck
	golangci-lint config verify
	golangci-lint run ./...
	cd $(TESTS_DIR) && golangci-lint run --build-tags e2e --config ../.golangci.yml ./...
	shellcheck scripts/*.sh

tidy-check: ## go mod tidy changes nothing in either module (diffs against the git index)
	go mod tidy
	go -C $(TESTS_DIR) mod tidy
	git diff --exit-code go.mod go.sum $(TESTS_DIR)/go.mod $(TESTS_DIR)/go.sum
	@grep -qx 'go 1.25' go.mod || { echo "go.mod: the library's go directive must stay 1.25"; exit 1; }

stdlib-check: ## The library packages import nothing outside the standard library
	@ext="$$(go list -deps -f '{{if not .Standard}}{{.ImportPath}}{{end}}' $(LIBRARY_PKGS) | grep -v '^github.com/vaudience/symbolon' || true)"; \
	if [ -n "$$ext" ]; then echo "non-stdlib runtime imports:"; echo "$$ext"; exit 1; fi; echo "stdlib-check: ok"

test: ## Unit, conformance (SQLite) and guard tests with -race
	go test -race -count=1 ./...

coverage: ## Library coverage must stay at or above COVERAGE_MIN percent
	go test -count=1 -coverpkg=./,./middleware,./sqlstore -coverprofile=$(COVER_PROFILE) ./... >/dev/null
	@pct="$$(go tool cover -func=$(COVER_PROFILE) | awk '/^total:/ {sub("%","",$$3); print $$3}')"; \
	echo "coverage: $$pct% (minimum $(COVERAGE_MIN)%)"; \
	awk -v p="$$pct" -v m="$(COVERAGE_MIN)" 'BEGIN { exit (p+0 >= m+0) ? 0 : 1 }'

fuzz-short: ## Each fuzz target for FUZZ_TIME
	go test -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZ_TIME) -fuzzminimizetime $(FUZZ_MINIMIZE) .
	go test -run '^$$' -fuzz '^FuzzScope$$' -fuzztime $(FUZZ_TIME) -fuzzminimizetime $(FUZZ_MINIMIZE) .
	go test -run '^$$' -fuzz '^FuzzClientIP$$' -fuzztime $(FUZZ_TIME) -fuzzminimizetime $(FUZZ_MINIMIZE) .
	go test -run '^$$' -fuzz '^FuzzUserCode$$' -fuzztime $(FUZZ_TIME) -fuzzminimizetime $(FUZZ_MINIMIZE) .
	go test -run '^$$' -fuzz '^FuzzPKCE$$' -fuzztime $(FUZZ_TIME) -fuzzminimizetime $(FUZZ_MINIMIZE) .
	go test -run '^$$' -fuzz '^FuzzBearerHeader$$' -fuzztime $(FUZZ_TIME) -fuzzminimizetime $(FUZZ_MINIMIZE) ./middleware

integration: ## Conformance suite on real PostgreSQL (testcontainers)
	go -C $(TESTS_DIR) test -race -count=1 ./conformance/...

e2e: ## Real HTTP server, both dialects
	go -C $(TESTS_DIR) test -race -count=1 -tags e2e ./e2e/...

vuln: ## govulncheck both modules
	govulncheck ./...
	cd $(TESTS_DIR) && govulncheck ./...

license-check: ## Every dependency of both modules carries an allowed license
	bash scripts/license-check.sh

docs-check: ## Every error, outcome and option is documented
	bash scripts/docs-check.sh

public-hygiene: ## No internal file is tracked or staged
	bash scripts/check-public-hygiene.sh

gitleaks: ## No secret in the history or the working tree
	gitleaks git --no-banner .
	gitleaks dir --no-banner .

ci-local: build vet lint tidy-check stdlib-check test coverage fuzz-short integration e2e vuln license-check docs-check public-hygiene gitleaks ## Every gate
	@echo "ci-local: all gates green"

hooks: ## Install the pre-commit hook (public-hygiene + gitleaks on staged changes)
	printf '#!/usr/bin/env bash\nset -e\nbash scripts/check-public-hygiene.sh\ngitleaks git --staged --no-banner .\n' > .git/hooks/pre-commit
	chmod +x .git/hooks/pre-commit

hooks-status: ## Report whether the pre-commit hook is installed
	@grep -q check-public-hygiene .git/hooks/pre-commit 2>/dev/null && echo "hooks: OK" || { echo "hooks: MISSING (make hooks)"; exit 1; }
