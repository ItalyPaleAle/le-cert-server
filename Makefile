.PHONY: lint test test-race vulncheck gen-config check-config-diff gen-dns-providers check-dns-providers-diff

lint:
	golangci-lint run -c .golangci.yaml

test:
	go test -tags unit ./...

test-race:
	CGO_ENABLED=1 go test -race -tags unit ./...

# Scan for known vulnerabilities in code that is reachable from le-cert-server, for every OS that releases are built for
# The tool is built once for the host and then run with GOOS set, since `GOOS=x go tool` would build govulncheck itself for that OS
vulncheck:
	@set -e; \
	govulncheck=$$(go tool -n govulncheck); \
	for goos in linux windows freebsd; do \
		echo "### govulncheck GOOS=$$goos"; \
		GOOS=$$goos $$govulncheck ./...; \
	done

gen-config:
	go tool gen-config

# Ensure gen-config ran
check-config-diff: gen-config
	git diff --exit-code config.sample.yaml config.md

gen-dns-providers:
	go tool gen-dns-providers

check-dns-providers-diff: gen-dns-providers
	git diff --exit-code pkg/config/provider_*.go pkg/config/dnsproviders_gen.go docs/content/dns-providers
