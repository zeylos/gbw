# Changelog

All notable changes to this project are in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-12

### Added

- The release has man pages: `gbw(1)` and one page for each command. The packages install them in `/usr/share/man/man1/`. The archives hold them in `man/`.
- The release has a `.deb` package and an `.rpm` package for Linux on amd64 and arm64.

### Changed

- The documents `INSTALL.md`, `CONFIGURATION.md`, and `FEATURES.md` hold the long texts of `README.md`. `DEVIATIONS.md` is now in `docs/`.
- `CONTRIBUTING.md` holds the development, test, and release steps. It replaces `docs/TESTING.md` and `docs/RELEASING.md`.

### Removed

- The packages and the archives no longer contain `DEVIATIONS.md` and `SECURITY.md`. The documents are in `docs/` of the repository.
- The release no longer contains the helper script `bin/pass-import`.
- The release no longer contains the example udev rule `contrib/70-gbw-fido.rules`. The udev rules of systemd (`60-fido-id.rules`, `70-uaccess.rules`) already give access to a FIDO key.

## [0.1.0] - 2026-12-11

First release. gbw is a command-line client for Bitwarden and Vaultwarden. It is a Go implementation of the feature set of rbw 1.15.0.

### Added

- Same commands, flags, output formats, and exit codes as rbw 1.15.0. [DEVIATIONS.md](docs/DEVIATIONS.md) lists each difference.
- One binary with no cgo. The background agent is the hidden command `gbw agent`.
- Helper scripts in `bin/`: `git-credential-gbw`, `gbw-fzf`, `gbw-rofi`, `gbw-pinentry-keyring`, and `pass-import`.
- Shell completions for bash, zsh, fish, and powershell.
- The command `gbw import-rbw` copies the rbw config.
- Profiles: `--profile`, `GBW_PROFILE`, and `gbw profiles`. Each profile has its own config, vault, and agent.
- WebAuthn as a two-factor method with a USB security key. This works on Linux only.
- Automatic logout: with `logout_timeout` the agent deletes the cache of the profile after a time of no use.
- Passkey login and unlock with a security key and its PIN: set `unlock_method=passkey`. This works on Linux only.
- SSH agent in the same binary.
- `gbw remove` moves an entry to the trash. `gbw remove --permanent` deletes it for good.
- Offline mode: when the server is not reachable and the cache has a valid MAC, reads work and writes are refused until a sync succeeds.
- Clipboard clear after `clipboard_timeout` seconds (default 45), on lock, and on `gbw stop-agent`.

### Security

- gbw refuses weak KDF parameters, plain `http://` URLs (except loopback), and TLS below 1.3, unless a config key permits them.
- The master password reprompt covers every protected field of a flagged entry.
- The SSH agent refuses RSA keys below 3072 bits.
- The agent refuses to start when the runtime directory is not mode 0700 or has another owner.
- The reprompt dialogue names the entry and the requesting process. A pause of 30 seconds follows three cancelled or failed dialogues in 10 seconds.
- The agent checks the user id of each socket peer.
- TLS key exchange offers post-quantum hybrid groups first. It does not offer X25519 alone or P-256 alone, unless `allow_legacy_tls_curves` is `true`.
- gbw escapes control characters in its output.

### Known limits

- The tests do not cover macOS at run time, real security keys, or bitwarden.com. See "Status" in [README.md](README.md).

[Unreleased]: https://github.com/zeylos/gbw/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/zeylos/gbw/releases/tag/v0.1.0
