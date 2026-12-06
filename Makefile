.PHONY: build lint test public-hygiene gitleaks ci-local hooks

build:
	go build ./... && go vet ./...

lint:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)

test:
	go test -race ./...

public-hygiene:
	./scripts/check-public-hygiene.sh

gitleaks:
	gitleaks git --no-banner .

ci-local: build lint test public-hygiene gitleaks

# Installs the pre-commit hook: public-hygiene + gitleaks on staged changes.
hooks:
	printf '#!/usr/bin/env bash\nset -e\n./scripts/check-public-hygiene.sh\ngitleaks git --staged --no-banner .\n' > .git/hooks/pre-commit
	chmod +x .git/hooks/pre-commit
