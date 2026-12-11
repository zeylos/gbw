# Testing gbw

All commands run from the repository root. The Makefile sets `CGO_ENABLED=0`. Only `make test-race` turns cgo on, for the test run, because the race detector needs it. The shipped binary has no cgo.

## Test layers

| Layer | What it checks | How to run |
|---|---|---|
| Unit tests | Each package in `internal/`: crypto vectors, parsers, config, db, agent, IPC, CLI | `make test` |
| Race tests | The same tests with the race detector | `make test-race` |
| Fuzz tests | Each parser of hostile input: cipherstring, Assuan, IPC request, MessagePack, CTAPHID, CBOR, db, sync JSON, SSH agent frames | `make fuzz` (`FUZZTIME=30s` per target; `FUZZTIME=5m make fuzz` for more) |
| Hostile-server tests | The mock Bitwarden server (`internal/mockserver`) injects faults: bad KDF values, bad keys, prompt injection, redirects, huge bodies, wrong two-factor data | Part of `make test` (`internal/login`, `internal/agent`, `internal/api`) |
| Offline golden parity | gbw runs against the mock server. The output is compared with the recorded rbw output in `test/golden/rbw/` (1186 scenarios) | `go test ./internal/cli -run TestGolden` (about 100 s) |
| Differential test | rbw 1.15.0 and gbw run the same scenarios against a real Vaultwarden. Only the entries in `test/diff/deviations*.go` can differ. The agent of gbw pauses reprompt dialogues after three failures, so the harness restarts the shared agent after a scenario that cancelled a dialogue or answered it empty or wrong. The rule is wider than the back-off on purpose: one failure of a scenario can add to the count of the next scenario on the shared agent, and the scenarios run too close together to rely on the 10 s window. A narrower rule would let a pause change the result of the next scenario for gbw only | `make diff` (Docker, about 5 to 15 minutes) |
| Live tests | Some packages (`internal/login`, `internal/webauthn`) also run against a local Vaultwarden. They skip when the server is absent | Start Vaultwarden, then `make test` |
| Passkey live tests | `internal/cli/vaultwarden_passkey_test.go` runs passkey login against the Vaultwarden `testing` image on port 8001 (see below). They skip when the container is absent. Plain `go test ./...` needs no Docker | `make vaultwarden-passkey-up`, then `go test -run TestVaultwarden ./internal/cli/` |
| Script tests | The helper scripts in `bin/` run with fake `gbw`, `fzf`, `rofi`, `xclip`, `secret-tool`, `pass`, and `pinentry` programs. They skip when `bash` or `sh` is absent. `shellcheck` runs when it is installed | `go test ./test/scripts/` |
| Static checks | `go vet`, the dependency allowlist, the cgo check | `make check`, `make deps`, `make vet` |
| Vulnerability scan | `govulncheck` (it downloads the tool) | `make vuln` |

The darwin build check is `make build-darwin`. The tests run on Linux only. `make build-darwin` cross-compiles for macOS. No test runs on macOS.

Set `GBW_GOLDEN=config,auth/login` to run only some golden groups of `TestGolden`. Use `GBW_GOLDEN=all` for every group.

## Test environment

The differential and live tests need Docker with host networking.

1. Install Docker, `docker-compose` (or a `docker-compose` wrapper for the `docker compose` plugin), and `curl`. Start the Docker daemon.
2. Run `test/docker/build-rbw.sh` (or `make oracle`). It builds rbw at commit `77464d4` into `test/oracle/bin/`. The first build takes about 4 minutes.
3. Run `test/docker/vaultwarden.sh up`, then `test/docker/vaultwarden.sh wait`. Use `reset` for an empty server.
4. The script `vaultwarden.sh` calls `docker-compose`. Containers use `network_mode: host`.

## Passkey test server

Vaultwarden 1.37.5 has no passkey login. The second container runs the image `vaultwarden/server:testing`. The compose file `test/docker/compose.yaml` pins it by digest (the tag `testing` on 2026-12-10). Settings: `ROCKET_ADDRESS=127.0.0.1`, `ROCKET_PORT=8001`, `DOMAIN=http://localhost:8001` (the rpId is the host of `DOMAIN`; an IP address turns the feature off), volatile storage, and the same rate limits as the first container.

- `make vaultwarden-passkey-up` starts it and waits. `make vaultwarden-passkey-down` removes it. `test/docker/vaultwarden.sh up|down|reset|status|wait passkey` does the same.
- The containers are independent: the server on port 8000 (1.37.5) stays for `make diff` and `make golden`.
- The test creates an account through the API, makes entries (one with the reprompt flag), and acts as the web vault with the software key `internal/testutil/softauthn` (PIN, `hmac-secret`, resident key): attestation options, makeCredential, one assertion for the PRF output, the key set, and `POST /api/webauthn`. Then it runs the CLI and a real agent in the test process with a fake pinentry and the software key as the device.
- `TestVaultwardenPasskeyFlow`: `login`, `list`, `get`, `lock`, `unlock`, `get` of the reprompt entry, the db file shape (no `protected_key`, no KDF), a wrong PIN (one attempt used), and `logout_timeout` with a fake clock (the db is gone, and the next command logs in again with the key).
- `TestVaultwardenPasskeyWithoutEncryption`: a passkey without "Use for vault encryption" gives the error that names the setting.
- `TestVaultwardenOldServerHasNoPasskeyLogin`: a profile on the 1.37.5 server (port 8000) with `unlock_method=passkey` gives "the server does not support passkey login" and does not use the key.

Notes on the test hosts:

- A TCP listener on `127.0.0.1:0` can report a port that refuses connections on some hosts. Tests use explicit ports. Each package has its own range (for example `tlspolicy` 18700 to 18799, `api` 18800 to 18899).
- A new loopback connection can hang on some hosts. The test HTTP clients retry a request that gets no response header, up to three times.
- The WebAuthn tests do not need `/dev/hidraw*` or `/dev/uhid`. They use a software authenticator (`internal/testutil/softauthn`) behind a fake HID transport.

## Golden files

`make golden` records the rbw output again. It resets and seeds Vaultwarden, writes `test/fixture/`, and rewrites `test/golden/rbw/`. It takes about 4 to 5 minutes. Run it only when the rbw version or a scenario changes.

`make diff` seeds the server again with new ids. The live tests of other packages read the ids in `test/fixture/seed.json`, so they fail after `make diff` until the next `make golden`.

To compare gbw in the differential test, set `GBW_BIN=<path to gbw>`. Without it, `TestDiff` skips and only `TestOracle` (rbw against the goldens) runs.

## Deviations

[DEVIATIONS.md](../DEVIATIONS.md) lists each difference between gbw and rbw. The code `test/diff/deviations*.go` lists the differences that the differential test accepts. Each entry names a row of DEVIATIONS.md (a test checks that each entry names `DEVIATIONS.md`). Add a deviation entry only together with a row in DEVIATIONS.md.

## Dependency allowlist

`scripts/deps-allowlist.txt` lists the allowed modules. `make deps` fails for a module that is not in the list and for a package with cgo files.
