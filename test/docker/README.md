# Docker test harness

This directory holds the Docker part of the gbw test harness.

## Files

- `Dockerfile.rbw`, `build-rbw.sh`: build rbw 1.15.0 and copy `rbw` and `rbw-agent` to `test/oracle/bin/`.
- `compose.yaml`, `vaultwarden.sh`: run a local Vaultwarden server 1.37.5 on `http://127.0.0.1:8000`, and a second one (image `testing`, with passkey login) on `http://127.0.0.1:8001`.

## Use

1. Install Docker, `docker-compose` (or a `docker-compose` wrapper for the `docker compose` plugin), and `curl`. Start the Docker daemon.
2. Run `test/docker/build-rbw.sh`. Use `--force` to rebuild. The first build takes about 4 minutes.
3. Run `test/docker/vaultwarden.sh up` and then `test/docker/vaultwarden.sh wait`.
4. Run `test/docker/vaultwarden.sh reset` to get an empty server. The server has no volume.

`vaultwarden.sh` accepts `up`, `down`, `reset`, `status` and `wait`. Add `passkey` as the second argument for the passkey server, for example `vaultwarden.sh reset passkey`.

## Requirements

- Docker and `docker-compose` (the Compose command in `vaultwarden.sh`; the scripts use Compose v2).
- Containers use `network_mode: host`, and the scripts do not publish ports. Use `--network host` for `docker build` and `docker run`.

## Pinned versions

- rbw: commit `77464d414a9e41165d5b15f049bee1f0c0f2a982` (1.15.0).
- Rust image: `rust:1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85` (rustc 1.100.1).
- Vaultwarden: `vaultwarden/server:1.37.5@sha256:4fe17f415f90087377d37c755e0ea3cf189dcc6794e49cdd2a9adbb4937d9e1f`.
- Vaultwarden passkey server: `vaultwarden/server:testing@sha256:8341307fdaf3dc810f893b891e1942454ff7e4e1346ef4c11469a433916e4782` (the tag `testing` on 2026-12-10, the `main` branch with passkey login).

## Vaultwarden settings

- Admin token: `gbw-test-admin-token`. Signups are open and mail is off.
- Rate limits are raised to 60000 bursts per 1 s for login, unauthenticated and admin requests. The burst is a u16: Vaultwarden ignores a larger value and uses its default (10 login, 50 unauthenticated).
- `EXPERIMENTAL_CLIENT_FEATURE_FLAGS` is not set. Release 1.37.5 no longer lists `ssh-key-vault-item` or `ssh-agent`.
