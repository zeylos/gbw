# gbw

gbw is a command-line client for Bitwarden and Vaultwarden. It is a Go implementation of the feature set of [rbw](https://github.com/doy/rbw) 1.15.0.

- rbw does not seem to be maintained now. gbw gives the same commands, flags, output formats, and helper scripts.
- gbw has no cgo. The build needs no C compiler.
- gbw has a small list of dependencies: cobra, coder/websocket, fxamacker/cbor, and `golang.org/x/{crypto,sys,term}`.
- gbw keeps the rbw design: a background agent holds the keys, and the command-line program talks to it through a Unix socket.

## Status

- The tests compare gbw with the real rbw 1.15.0 on 1186 recorded scenarios. Each scenario gives the same output and the same exit code, except for the differences in [docs/DEVIATIONS.md](https://github.com/zeylos/gbw/blob/main/docs/DEVIATIONS.md).
- gbw adds four features that rbw does not have: profiles, WebAuthn as a two-factor method, automatic logout, and passkey login and unlock with a security key.
- The tests do not cover these parts on real hardware or services: security keys, macOS, a real clipboard tool, a real `ssh` login through the SSH agent, and bitwarden.com.
- The passkey tests use a software key. They run against a mock server and against the Vaultwarden `testing` image.

## Install

Download a package or an archive from the [releases page](https://github.com/zeylos/gbw/releases). The systems are Linux and macOS, on amd64 and arm64.

```
sudo apt install ./gbw_<version>_<arch>.deb
sudo dnf install ./gbw-<version>-1.<arch>.rpm
```

gbw needs a `pinentry` program at run time. [docs/INSTALL.md](https://github.com/zeylos/gbw/blob/main/docs/INSTALL.md) gives the full procedure: the checksum, the archives, the build from source, and the helper scripts. After a package install, `man gbw` shows the commands and the configuration keys.

## Quick start

```
gbw config set email you@example.com
gbw config set base_url https://vault.example.com   # not needed for bitwarden.com
gbw register                                         # bitwarden.com only, before the first login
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

### Migrating from rbw

```
gbw import-rbw                  # the unnamed rbw profile, into the gbw profile "default"
gbw import-rbw --profile work   # the rbw profile "work", into the gbw profile "work"
gbw import-rbw --all            # every rbw profile
```

- The command copies the rbw `config.json` and the device id. It copies only the rbw keys.
- The command does not copy the local vault cache. Run `gbw login` and `gbw sync` after the import.
- The command never changes the rbw files.
- `--as <name>` sets the name of the gbw profile. `--force` replaces the config of an existing gbw profile.

## Documentation

| File | Content |
|---|---|
| [docs/INSTALL.md](https://github.com/zeylos/gbw/blob/main/docs/INSTALL.md) | The packages, the archives, the build from source, and the helper scripts |
| [docs/CONFIGURATION.md](https://github.com/zeylos/gbw/blob/main/docs/CONFIGURATION.md) | The configuration keys, the environment variables, and the files |
| [docs/FEATURES.md](https://github.com/zeylos/gbw/blob/main/docs/FEATURES.md) | The commands, profiles, two-factor login, automatic logout, passkey login and unlock, and the SSH agent |
| [docs/SECURITY.md](https://github.com/zeylos/gbw/blob/main/docs/SECURITY.md) | The security model and its limits |
| [docs/DEVIATIONS.md](https://github.com/zeylos/gbw/blob/main/docs/DEVIATIONS.md) | Each difference from rbw |
| [CONTRIBUTING.md](https://github.com/zeylos/gbw/blob/main/CONTRIBUTING.md) | Development, tests, and releases |
| [CHANGELOG.md](https://github.com/zeylos/gbw/blob/main/CHANGELOG.md) | The changes of each release |

## License

gbw is under the MIT license (see `LICENSE`). Parts are based on rbw, which is under the MIT license, copyright Jesse Luehrs. The diceware word list is the EFF long word list, under CC-BY 3.0.
