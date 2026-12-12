# gbw

gbw is a command-line client for Bitwarden and Vaultwarden. It is a Go implementation of the feature set of [rbw](https://github.com/doy/rbw) 1.15.0.

- rbw does not seem to be maintained now. gbw gives the same commands, flags, output formats, and helper scripts.
- gbw has no cgo. The build needs no C compiler.
- gbw has a small list of dependencies: cobra, coder/websocket, fxamacker/cbor, and `golang.org/x/{crypto,sys,term}`.
- gbw keeps the rbw design: a background agent holds the keys, and the command-line program talks to it through a Unix socket.

## Status

- The tests compare gbw with the real rbw 1.15.0 on 1186 recorded scenarios. Each scenario gives the same output and the same exit code, except for the differences in [DEVIATIONS.md](DEVIATIONS.md).
- gbw adds four features that rbw does not have: profiles, WebAuthn as a two-factor method, automatic logout, and passkey login and unlock with a security key.
- The tests do not cover these parts on real hardware or services: security keys, macOS, a real clipboard tool, a real `ssh` login through the SSH agent, and bitwarden.com.
- The passkey tests use a software key. They run against a mock server and against the Vaultwarden `testing` image.

## Install

### Linux packages

The releases page has a `.deb` package and an `.rpm` package for amd64 and arm64 on Linux. Verify the package with `checksums.txt`, as for the archives below. In the file name, `<arch>` is `amd64` or `arm64` for a `.deb`, and `x86_64` or `aarch64` for an `.rpm`. Then install the package:

```
sudo apt install ./gbw_<version>_<arch>.deb
sudo dnf install ./gbw-<version>-1.<arch>.rpm
```

A Debian system can also use `sudo dpkg -i ./gbw_<version>_<arch>.deb`. The package has no hard dependency. It installs:

- `gbw` and the helper scripts `gbw-fzf`, `gbw-rofi`, `gbw-pinentry-keyring`, and `git-credential-gbw` in `/usr/bin/`,
- the completions for bash, zsh, and fish,
- `LICENSE`, `README.md`, `DEVIATIONS.md`, `CHANGELOG.md`, and `SECURITY.md` in `/usr/share/doc/gbw/`. The `.deb` package also installs `LICENSE` as `/usr/share/doc/gbw/copyright`.

The package recommends a pinentry program. It suggests `wl-clipboard`, `xclip`, `xsel`, `fzf`, `rofi`, and the package with `secret-tool`. The package has no signature. The GitHub CLI verifies the build provenance attestation of a package:

```
gh attestation verify ./gbw_<version>_<arch>.deb --repo zeylos/gbw
```

### Release archives

Download the archive for your system from the [releases page](https://github.com/zeylos/gbw/releases). The systems are Linux and macOS, on amd64 and arm64. In the archive name, `<os>` is `linux` or `darwin`. Verify the archive with the checksum file:

```
sha256sum -c --ignore-missing checksums.txt
```

On macOS, use `shasum -a 256 -c --ignore-missing checksums.txt`.

Each archive and each package has a build provenance attestation. The GitHub CLI verifies it:

```
gh attestation verify gbw_<version>_<os>_<arch>.tar.gz --repo zeylos/gbw
```

Each `gbw_<version>_<os>_<arch>.tar.gz` archive extracts into one directory with the same name. The directory holds:

- the `gbw` binary,
- `bin/` (the optional helper scripts),
- `completions/` for bash, zsh, and fish,
- `LICENSE`, `README.md`, `DEVIATIONS.md`, `CHANGELOG.md`, and `docs/SECURITY.md`.

Copy `gbw` to a directory in `PATH`.

The macOS binaries are not signed or notarized. A download with a browser gets the quarantine attribute. Remove it before the first run:

```
xattr -d com.apple.quarantine gbw
```

### Build from source

Requirements: the Go version in `go.mod` (Go 1.27 or newer).

```
make build
```

The command builds `./gbw` with `CGO_ENABLED=0`. The Makefile sets this variable. Do not build gbw with cgo.

A second way is `go install`. Replace `vX.Y.Z` with a release tag:

```
CGO_ENABLED=0 go install github.com/zeylos/gbw/cmd/gbw@vX.Y.Z
```

Copy `gbw` to a directory in `PATH`. The scripts in `bin/` are optional.

Programs that gbw starts at run time:

| Program | Use | Needed |
|---|---|---|
| `pinentry` | Asks for the master password and the two-factor codes. The `pinentry` key selects another program. | Yes |
| `wl-copy` (Wayland), `xclip` or `xsel` (X11), `pbcopy` (macOS) | The `--clipboard` flag | Optional |
| `xdg-open` (Linux), `open` (macOS) | Opens the browser for SSO login | Only for SSO |

The agent sends the clipboard text to the tool through stdin.

## Quick start

```
gbw config set email you@example.com
gbw config set base_url https://vault.example.com   # not needed for bitwarden.com
gbw login
gbw unlock
gbw list
gbw get example.com
gbw code example.com
gbw generate 20 example.org you
gbw add example.net you
gbw edit example.net
gbw remove example.net
gbw lock
```

The agent starts when a command needs it. Use `gbw stop-agent` to stop it. After an upgrade, the first command stops the old agent, starts a new one, and prints one notice on stderr. The new agent starts locked. `gbw register` registers the device with an API key. The official Bitwarden server needs this step before the first `gbw login`. `gbw remove` moves an entry to the trash; `gbw remove --permanent` deletes it for good. With `sso_id`, `gbw login` prints the SSO URL on stderr and also tries to open a browser.

Run `gbw <command> --help` for the flags of a command. The commands are: `config`, `register`, `login`, `unlock`, `unlocked`, `sync`, `list`, `get`, `search`, `code`, `add`, `generate`, `edit`, `remove`, `history`, `lock`, `purge`, `stop-agent`, `gen-completions`, `profiles`, `import-rbw`, and `help`.

## Profiles

A profile is a separate configuration, with its own server, account, cache, agent, and sockets.

```
gbw profiles add work
gbw --profile work config set email me@work.example
gbw --profile work login
gbw profiles default work
gbw profiles list
```

`profiles list` prints one line for each profile with five tab-separated fields: name, `*` for the default profile, server, email, and state (`locked`, `unlocked`, `logged out`, or `stopped`). An unlocked agent that has not synced yet shows `unlocked (offline mode)` or `unlocked (cache not verified)`. On a terminal the command prints an aligned table with the header `NAME DEFAULT SERVER EMAIL STATE`. In a pipe it prints the tab-separated lines with no header.

- The profile name matches `[A-Za-z0-9_-]{1,64}`.
- gbw selects the profile in this order: `--profile`, then `GBW_PROFILE`, then `default_profile` in `gbw.json`, then `default`.
- `profiles remove <name>` stops the agent of the profile and deletes its config, cache, and data.
- `--all-profiles` is available for `list`, `search`, `get`, `code`, `lock`, and `stop-agent`. It is not available for commands that write.
- The read commands use only the profiles whose agent runs and is unlocked. `list` and `search` add a `profile` column. `get` and `code` succeed only when exactly one entry matches in all these profiles.
- The key `all_profiles` in `gbw.json` makes `--all-profiles` the default of the read commands. `--profile` or `GBW_PROFILE` then selects one profile again. `--profile` together with `--all-profiles` is a usage error.
- Each profile has one agent, one agent socket, and one SSH socket.
- The password prompt of a named profile shows the profile name and the server host.

Files on Linux (`XDG_*` variables change the roots; `<p>` is the profile name):

| Path | Content |
|---|---|
| `~/.config/gbw/gbw.json` | Global keys |
| `~/.config/gbw/profiles/<p>/config.json` | Profile configuration |
| `~/.cache/gbw/profiles/<p>/<server>_<email>.json` | Local vault cache (encrypted) |
| `~/.local/share/gbw/profiles/<p>/device_id` | Device id |
| `~/.local/share/gbw/profiles/<p>/agent.out`, `agent.err` | Agent logs |
| `$XDG_RUNTIME_DIR/gbw/profiles/<p>/socket` | Agent socket |
| `$XDG_RUNTIME_DIR/gbw/profiles/<p>/ssh-agent-socket` | SSH agent socket |
| `$XDG_RUNTIME_DIR/gbw/profiles/<p>/pidfile` | Agent pid file |

When `XDG_RUNTIME_DIR` is not set, the runtime root is `<tmpdir>/gbw-<uid>`. On macOS the config and data root is `~/Library/Application Support/gbw`, and the cache root is `~/Library/Caches/gbw`.

## Migration from rbw

```
gbw import-rbw                  # the unnamed rbw profile, into the gbw profile "default"
gbw import-rbw --profile work   # the rbw profile "work", into the gbw profile "work"
gbw import-rbw --all            # every rbw profile
```

- The command copies the rbw `config.json` and the device id. It copies only the rbw keys.
- The command does not copy the local vault cache. Run `gbw login` and `gbw sync` after the import.
- The command never changes the rbw files.
- `--as <name>` sets the name of the gbw profile. `--force` replaces the config of an existing gbw profile.

## Two-factor login

gbw supports these methods: authenticator app, YubiKey OTP, email, and WebAuthn (a USB security key).

- Without the key `two_factor_order`, gbw uses WebAuthn first when the server offers it and a security key is connected. Then it uses the rbw order: authenticator, YubiKey OTP, email.
- When a method fails (for example, three wrong codes), gbw tries the next method.
- `gbw config set two_factor_order authenticator,webauthn` sets an own order. The names are `authenticator`, `yubikey`, `email`, and `webauthn`.
- WebAuthn: the key must be a USB key. You must touch it. gbw asks for the key PIN only when the key itself demands it (the key option `alwaysUv`). Without that demand, gbw never asks for the PIN. A server that sets `userVerification: required` is refused.
- WebAuthn works on Linux only in this version. The user must have write access to the `/dev/hidraw*` node of the key. The udev rules of the distribution give this access: systemd with `60-fido-id.rules` and `70-uaccess.rules`, or on some distributions the package `libfido2` or `libu2f-udev`. The systemd rules give access only to the user of the active local session. Over SSH, or without systemd-logind, add the user to the group of the udev rule, for example `plugdev`.
- The relying party must match the web vault host. If it does not, set `webauthn_origin`. gbw refuses a challenge for another site.
- Not supported: new-device email codes, remember-me tokens, and Duo. For passkey login see the section "Passkey login and unlock".

## Automatic logout

The key `logout_timeout` makes the agent delete the local vault data after a time without use. The next use needs a full login, with the second factor.

```
gbw config set logout_timeout 28800   # 8 hours
```

- The value is in seconds. A missing value or `0` turns the function off. This is the default.
- The time starts at the last use of an unlocked agent. A request to a locked agent (a login that finds a cache, a cancelled unlock, an SSH key list) does not count. A successful login or unlock counts.
- The logout deletes the cache files (vault data and tokens) and clears the clipboard. It keeps the config, the device id, and the empty `.lock` files.
- If the agent cannot delete a file, it refuses login, unlock, decrypt, encrypt, and SSH requests with an error. It tries the logout again at each request.
- If `lock_timeout` is equal to or more than `logout_timeout`, the agent logs out before it locks.
- `gbw stop-agent` only locks. The agent keeps the deadline in the file `session.json` in the cache directory. The next agent start deletes the cache when the deadline passed, or when the file is absent or damaged.
- The first time that you set the key, the running session ends once, because no deadline exists yet. `gbw config set` prints a notice.
- `profiles list` shows the state `logged out` for an agent that has no login.
- When `logout_timeout` is set and the SSH agent gets a request without a login, the agent logs in on demand. A password profile asks for the master password. A passkey profile asks for the key PIN and a touch. The SSH client waits for the dialogue.

Limits: nothing deletes the files while the computer is off or suspended. The deletion runs at the next start or wake-up. A copy of the cache that a hostile program made before the logout stays valid. The session tokens stay valid on the server: revoke the device in the web vault. A process of the same user can keep the session alive only while the agent is unlocked, for example with SSH key list requests. See [docs/SECURITY.md](docs/SECURITY.md).

## Passkey login and unlock

With `unlock_method` set to `passkey`, gbw logs in and unlocks with a FIDO2 security key and its PIN. gbw uses the Bitwarden "Log in with passkey" function with the WebAuthn PRF extension (the `hmac-secret` extension of the key). The local cache then holds no copy of the vault key that the master password can open.

What you must do in the web vault, one time:

1. Open the account settings, the security page. Add a passkey under "Log in with passkey".
2. Turn on "Use for vault encryption" for this passkey.

gbw never creates a passkey itself.

What you need:

- A FIDO2 security key on USB, with a PIN set, and with PRF support (`hmac-secret`). The passkey must be a resident key: the web vault makes it so.
- Linux. The key function is not available on macOS. The user must have access to the `/dev/hidraw*` node of the key (the udev rules of the distribution give it: systemd with `60-fido-id.rules` and `70-uaccess.rules`, or on some distributions the package `libfido2` or `libu2f-udev`).
- A server with passkey login: Bitwarden cloud, or Vaultwarden after 1.37.5 (today the image `vaultwarden/server:testing`). Vaultwarden 1.37.5 gives the error "the server does not support passkey login". The rpId is the host of `DOMAIN`: it must not be an IP address.

```
gbw config set unlock_method passkey
gbw login      # PIN dialogue, then touch
gbw unlock     # PIN dialogue, then touch
```

- Each key operation shows one PIN dialogue and one touch message. A command can start two operations: for example, `get` of an entry with reprompt on a locked agent unlocks first and then asks for the reprompt. There is no second attempt in the same operation. The key operation of an unlock is local. A new agent process can still sync after the unlock. A wrong PIN uses one of the 8 attempts of the key. The dialogue shows the number of attempts that remain, with a strong warning at 3 or fewer.
- The PIN must be valid UTF-8, from 4 characters (code points) to 63 bytes, with no control character. If the key demands a longer minimum, that minimum applies. gbw does not normalize the PIN, like Chromium, Firefox and libfido2. A character with two Unicode forms (for example `é`) gives two different PINs, and the wrong form costs one PIN attempt. gbw refuses a PIN with a bad format before it sends the PIN to the key, so no attempt is lost. gbw gives the locale of the command (`LC_ALL`, `LC_CTYPE` or `LANG`) to the pinentry program with `OPTION lc-ctype`, only when that locale is a UTF-8 locale. `pinentry-curses` then reads the typed text with that locale. `pinentry-tty` ignores the option and reads raw bytes. For any other locale value, and for a value that fails the check, the agent sends no option and the pinentry program uses the locale of the agent process. Limit: if the machine does not have the locale that the command names, `pinentry-curses` cannot show a text that is not ASCII (for example an entry name) and the dialogue fails. SSH agent dialogues use the locale of the last gbw command.
- An entry with the master password reprompt asks for the key PIN and a touch, because no master password exists on the device.
- The mode is strict: gbw never asks for the master password and has no fallback to it. `unlock_method` does not work together with `sso_id`.
- If the passkey has no vault encryption, `gbw login` fails and tells you to turn on "Use for vault encryption".
- A change of `unlock_method` logs the profile out when the local cache has the other mode.
- `profiles list` shows `logged out` after a logout (see "Automatic logout").

If you lose the key: set `unlock_method` back to `password`, then run `gbw login` with the master password. The master password and the second factor still log in on the server. Remove the lost passkey in the web vault.

The mode protects the local files only. See [docs/SECURITY.md](docs/SECURITY.md) for what it does not protect.

## SSH agent

The agent serves the SSH keys of the vault on a socket. rbw does the same.

```
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/gbw/profiles/default/ssh-agent-socket"
ssh-add -L
```

- Use the socket of the profile that you want. Each profile has its own socket.
- The agent supports `List` and `Sign`. The key types are RSA and Ed25519.
- The agent log gets one warning for each Ed25519 key. See the security model.
- A key of an entry that needs the master password reprompt asks for the password once for each connection.

## Configuration keys

Use `gbw config show`, `gbw config set <key> <value>`, and `gbw config unset <key>`. A change stops the agent.

| Key | Default | Meaning |
|---|---|---|
| `email` | none | Account email address. |
| `sso_id` | none | Organization identifier for SSO login. |
| `base_url` | `https://api.bitwarden.com` | Server URL. |
| `identity_url` | from `base_url` | Identity server URL. |
| `ui_url` | from `base_url` | Web vault URL. |
| `notifications_url` | from `base_url` | Notifications server URL. |
| `lock_timeout` | `3600` | Seconds without use until the agent locks. A value above `86400` gives a warning. |
| `sync_interval` | `3600` | Seconds between automatic syncs. `0` turns them off. |
| `pinentry` | `pinentry` | The pinentry program. |
| `client_cert_path` | none | Absolute path of a PEM file with a client certificate and key. |
| `clipboard_timeout` | `45` | Seconds until the agent clears the clipboard. `0` turns it off. |
| `two_factor_order` | empty | Comma-separated list of two-factor methods. |
| `webauthn_origin` | origin of `ui_url` | Origin that gbw puts in the WebAuthn client data. |
| `allow_insecure_http` | `false` | Permits plain `http://` URLs for hosts that are not loopback. |
| `allow_weak_kdf` | `false` | Permits KDF parameters below the limits of the official clients. |
| `allow_legacy_tls_curves` | `false` | Adds X25519 and P-256 to the TLS key exchange groups. |
| `allow_tls12` | `false` | Permits TLS 1.2. |
| `logout_timeout` | `0` | Seconds without use until the agent deletes the local vault data (automatic logout). `0` turns it off. See "Automatic logout". |
| `unlock_method` | `password` | `password` or `passkey`. `passkey` logs in and unlocks with a security key and its PIN. Another value in the file is a config error. See "Passkey login and unlock". |
| `ssh_confirm` | `false` | Asks for a confirmation (pinentry) before each SSH signature. It protects against the use of a forwarded agent by a remote host and against silent use. It does NOT protect against a hostile process of the same user: that process can change this key, replace the pinentry program, or route the dialogue to its own terminal. |
| `allow_weak_ssh_rsa` | `false` | The SSH agent accepts RSA keys of 2048 bits and more. The default limit is 3072 bits. |

Global keys, in `~/.config/gbw/gbw.json`:

| Key | Default | Meaning |
|---|---|---|
| `default_profile` | none (then `default`) | The default profile. `gbw profiles default <name>` sets it. |
| `all_profiles` | `false` | Makes `--all-profiles` the default of the read commands. |

A URL must use `https`, or `http` for a loopback host (or with `allow_insecure_http`). A URL must not hold a user name. `config set` accepts such a value. The command that uses the URL (for example `login` or `sync`) refuses it.

## Environment variables

| Variable | Use |
|---|---|
| `GBW_PROFILE` | Selects the profile when `--profile` is absent. |
| `GBW_TTY` | Terminal name for pinentry. An empty value gives no `--ttyname`. |
| `VISUAL`, `EDITOR` | The editor for `add` and `edit`. `VISUAL` wins. The default is `/usr/bin/vim`. |
| `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_DATA_HOME`, `XDG_RUNTIME_DIR` | Directory roots (absolute paths only). |
| `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` | Proxy for all server calls (lowercase names also work). |
| `SSL_CERT_FILE`, `SSL_CERT_DIR` | Root certificates. |
| `DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY` | The CLI passes these to the agent for the clipboard tools and pinentry. |
| `LC_ALL`, `LC_CTYPE`, `LANG` | The CLI passes the first non-empty value of these to the agent. The agent sends it to the pinentry program as `OPTION lc-ctype`, only when it names a UTF-8 codeset. Otherwise the agent sends no option. The agent does not set these variables for the pinentry program. |

There is no `GBW_AGENT` variable. The agent is always the executable of the CLI (`gbw agent`, a hidden command). The agent starts with an allowlist of environment variables.

## Security model

The agent holds the master key and the vault keys in protected memory. The CLI never sees them. The agent refuses connections from other users, and it locks after `lock_timeout`. Details are in [docs/SECURITY.md](docs/SECURITY.md).

Hardening over rbw:

- The MAC of every encrypted value is mandatory. Malformed input from the server, a socket, pinentry, or the db never causes a panic.
- The agent checks the user id of each socket peer, limits the size of requests, and uses read timeouts. The runtime directory must have mode 0700 and the right owner.
- The agent never decrypts a text that it does not know from the vault, and it never returns item keys or organization keys.
- The local cache has a MAC. The agent trusts the reprompt flags of the cache only when the MAC is valid and the cache is the file that the agent saved itself. Else it syncs. If the sync fails and the MAC is valid, the agent is in "offline mode": reads work, flagged entries still ask for the master password, and writes are refused until a sync succeeds. If the MAC is absent or wrong, no read works until a sync succeeds. The agent never encrypts under keys of an unverified cache, and `add`, `edit`, `generate <name>`, and `remove` ask for a sync first.
- The master password reprompt covers all fields of a flagged entry, except the fields that the official clients show in the vault list. The dialogue shows the entry name and the requesting process. Three cancelled dialogues in 10 seconds pause all reprompts for 30 seconds.
- The SSH agent refuses RSA keys below 3072 bits (`allow_weak_ssh_rsa` lowers the limit to 2048 bits). With `ssh_confirm` it asks for a confirmation before each signature.
- gbw escapes control characters in names, rows, warnings, and errors. The single value of `get` is raw in a pipe and escaped on a terminal.
- gbw clears the clipboard after `clipboard_timeout`, on lock, and on `stop-agent`, when the text did not change.
- gbw refuses weak KDF parameters, plain `http://` to hosts that are not loopback, and server messages with control characters.
- All files are written atomically, with mode 0600 (directories 0700). gbw does not follow symlinks.
- The client never follows an HTTP redirect.
- The agent starts with an allowlist of environment variables. The agent and the CLI have no core dumps and no ptrace (a child process such as the editor inherits the zero core limit). Long-lived keys are in `mmap` memory with `mlock`.

TLS policy: TLS 1.3 is the minimum (`allow_tls12` permits TLS 1.2). gbw offers post-quantum hybrid key exchange first (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`), then P-384 and P-521. It does not offer X25519 alone or P-256 alone, unless `allow_legacy_tls_curves` is `true`. A connection without a post-quantum group gives a warning. A handshake error names the key that can help. gbw accepts all standard server certificates.

The master password reprompt: when an entry has the reprompt flag, the agent asks for the master password. It asks once for each flagged entry and each connection, also in offline mode. A CLI command uses one connection, so a command that reads several flagged entries gives one prompt for each entry. The dialogue names the entry and the requesting process. With `--all-profiles`, each profile asks on its own.

Known limits:

- Go cannot wipe every copy of a secret. The crypto packages make short-lived copies on the heap.
- A process of the same user can use the agent socket and can read the files of the user.
- A hostile server can add an organization with a key of its own choice. gbw warns once. A hostile server can also lock the agent through notifications.
- gbw does not check the signature of a WebAuthn assertion. The server checks it. The security key signs with its own curve algorithm, and gbw cannot change that.
- SSH Ed25519 keys use a curve algorithm. gbw supports them as rbw does, and it logs a warning.
- The PIN protocol of the security key needs an ECDH key agreement on P-256. gbw uses the standard library for it, in one file (`internal/ctap/keyagreement.go`), only for the USB channel to the key.
- A clipboard history manager can keep a copy of a value after the clipboard is cleared. gbw cannot remove that copy.

## Helper scripts

The directory `bin/` has gbw versions of the rbw helper scripts. They need `gbw` in `PATH`. They also read `GBW_PROFILE`.

| Script | Use | Extra programs |
|---|---|---|
| `bin/git-credential-gbw` | Git credential helper. | none |
| `bin/gbw-fzf` | Pick an entry with `fzf` and print its password. | `fzf` |
| `bin/gbw-rofi` | Pick an entry with `rofi` and copy its password. | `rofi`, `xclip` |
| `bin/gbw-pinentry-keyring` | A pinentry program that stores the master password in the Secret Service keyring. | `secret-tool` |

`bin/gbw-pinentry-keyring` stores the master password in the keyring. It trades security for convenience. It is optional. Read the note in the header of the script before you use it.

The scripts treat all entry names as data. The scripts `gbw-fzf` and `gbw-rofi` skip an entry whose name, user, or folder holds a tab or a line break, and they print a warning on stderr.

## Differences from rbw

[DEVIATIONS.md](DEVIATIONS.md) lists every difference. The most visible ones are:

1. gbw has one binary. The agent is the hidden command `gbw agent`, and the directories and variables use the names `gbw` and `GBW_*`.
2. gbw adds profiles, `--profile`, `--all-profiles`, and `import-rbw`.
3. The clipboard is cleared after `clipboard_timeout` seconds (45 by default).
4. The reprompt covers more fields, and `search` does not match notes and field values of a flagged entry without the master password.
5. gbw refuses weak KDF parameters, plain `http://`, and TLS 1.2 unless a config key permits them.
6. gbw has the keys `logout_timeout` (automatic logout) and `unlock_method` (passkey login and unlock), and the `profiles list` state `logged out`.

The error text of the argument parser, the version text (`gbw <version>`), and the completions for `elvish`, `nushell`, and `fig` also differ.

## Development

| Command | Use |
|---|---|
| `make check` | `vet`, the dependency check, and the unit tests |
| `make test`, `make test-race` | Tests. Use `make test`: it sets `CGO_ENABLED=0`. Plain `go test ./...` also works. The race detector needs cgo for the test run only. |
| `make fuzz` | Fuzz tests of the parsers (`FUZZTIME=30s` by default) |
| `make deps` | Checks `go list -m all` against `scripts/deps-allowlist.txt`, and checks that no package uses cgo |
| `make vuln` | `govulncheck` |
| `make snapshot` | Makes the completions and builds the release archives into `dist/` with GoReleaser, with no tag and no upload |
| `make release-check` | Checks `.goreleaser.yaml` |
| `make oracle` | Builds rbw 1.15.0 in Docker |
| `make vaultwarden-up`, `make vaultwarden-down` | Local Vaultwarden server 1.37.5 on port 8000 |
| `make vaultwarden-passkey-up`, `make vaultwarden-passkey-down` | Local Vaultwarden `testing` image with passkey login on port 8001 |
| `make golden` | Records the rbw output into `test/golden/rbw/` |
| `make diff` | Compares rbw and gbw against Vaultwarden |

The tests for the parity use three sources. The real rbw binary ran every scenario against Vaultwarden and wrote the golden files. The offline tests run gbw against a Go mock server and compare it with the golden files. The differential test runs rbw and gbw side by side, and it allows only the differences that `test/diff/deviations*.go` lists. See [docs/TESTING.md](docs/TESTING.md).

The dependency allowlist is `scripts/deps-allowlist.txt`. The steps of a release are in [docs/RELEASING.md](docs/RELEASING.md).

## License

gbw is under the MIT license (see `LICENSE`). Parts are based on rbw, which is under the MIT license, copyright Jesse Luehrs. The diceware word list is the EFF long word list, under CC-BY 3.0.
