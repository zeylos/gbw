# Tests run with CGO_ENABLED=0. The shipped binary has no cgo.
# The race detector needs cgo (go 1.27, linux/amd64), so test-race sets CGO_ENABLED=1 for the test run only.
FUZZTIME ?= 30s
GOVULNCHECK_VERSION ?= v1.11.0
GORELEASER_VERSION ?= v2.20.6

export CGO_ENABLED := 0

.PHONY: build build-darwin test test-race vet fuzz deps vuln check snapshot release-check oracle vaultwarden-up vaultwarden-down vaultwarden-passkey-up vaultwarden-passkey-down diff golden

build:
	go build -trimpath -o gbw ./cmd/gbw

build-darwin:
	GOOS=darwin GOARCH=amd64 go build ./...
	GOOS=darwin GOARCH=arm64 go build ./...

test:
	go test ./...

test-race:
	CGO_ENABLED=1 go test -race ./...

vet:
	go vet ./...

fuzz:
	FUZZTIME=$(FUZZTIME) scripts/fuzz-all.sh

deps:
	scripts/check-deps.sh

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

check: vet deps test

snapshot:
	scripts/completions.sh
	scripts/man.sh
	go run github.com/goreleaser/goreleaser/v2@$(GORELEASER_VERSION) release --snapshot --clean --skip=publish

release-check:
	go run github.com/goreleaser/goreleaser/v2@$(GORELEASER_VERSION) check

oracle:
	test/docker/build-rbw.sh

vaultwarden-up:
	test/docker/vaultwarden.sh up

vaultwarden-down:
	test/docker/vaultwarden.sh down

vaultwarden-passkey-up:
	test/docker/vaultwarden.sh up passkey
	test/docker/vaultwarden.sh wait passkey

vaultwarden-passkey-down:
	test/docker/vaultwarden.sh down passkey

diff:
	go test -tags=oracle -count=1 -timeout 45m ./test/diff/...

golden:
	go test -tags=oracle -count=1 -timeout 45m ./test/diff/... -args -update
