# Install gbw

## Linux packages

The releases page has a `.deb` package and an `.rpm` package for amd64 and arm64 on Linux. Verify the package with `checksums.txt`, as for the archives below. In the file name, `<arch>` is `amd64` or `arm64` for a `.deb`, and `x86_64` or `aarch64` for an `.rpm`. Then install the package:

```
sudo apt install ./gbw_<version>_<arch>.deb
sudo dnf install ./gbw-<version>-1.<arch>.rpm
```

A Debian system can also use `sudo dpkg -i ./gbw_<version>_<arch>.deb`. The package has no hard dependency. It installs:

- `gbw` and the helper scripts `gbw-fzf`, `gbw-rofi`, `gbw-pinentry-keyring`, and `git-credential-gbw` in `/usr/bin/`,
- the completions for bash, zsh, and fish,
- `LICENSE`, `README.md`, and `CHANGELOG.md` in `/usr/share/doc/gbw/`. The `.deb` package also installs `LICENSE` as `/usr/share/doc/gbw/copyright`,
- the man pages in `/usr/share/man/man1/`: `gbw(1)` and one page for each command, for example `gbw-get(1)`.

The package recommends a pinentry program. It suggests `wl-clipboard`, `xclip`, `xsel`, `fzf`, `rofi`, and the package with `secret-tool`. The package has no signature. The GitHub CLI verifies the build provenance attestation of a package:

```
gh attestation verify ./gbw_<version>_<arch>.deb --repo zeylos/gbw
```

## Release archives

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
- `LICENSE`, `README.md`, and `CHANGELOG.md`,
- `man/` with the man pages (gzip files).

Copy `gbw` to a directory in `PATH`. To use the man pages, copy `man/*.1.gz` to a `man1` directory of the `MANPATH`, for example `~/.local/share/man/man1/`.

The macOS binaries are not signed or notarized. A download with a browser gets the quarantine attribute. Remove it before the first run:

```
xattr -d com.apple.quarantine gbw
```

## Build from source

Requirements: the Go version in `go.mod` (Go 1.27 or newer).

```
make build
```

The command builds `./gbw` with `CGO_ENABLED=0`. The Makefile sets this variable. Do not build gbw with cgo. The command does not build the man pages. The script `scripts/man.sh` writes them to `man/`.

A second way is `go install`. Replace `vX.Y.Z` with a release tag:

```
CGO_ENABLED=0 go install github.com/zeylos/gbw/cmd/gbw@vX.Y.Z
```

Copy `gbw` to a directory in `PATH`. The scripts in `bin/` are optional.

## Run-time programs

Programs that gbw starts at run time:

| Program | Use | Needed |
|---|---|---|
| `pinentry` | Asks for the master password and the two-factor codes. The `pinentry` key selects another program. | Yes |
| `wl-copy` (Wayland), `xclip` or `xsel` (X11), `pbcopy` (macOS) | The `--clipboard` flag | Optional |
| `xdg-open` (Linux), `open` (macOS) | Opens the browser for SSO login | Only for SSO |

The agent sends the clipboard text to the tool through stdin.

## Helper scripts

The directory `bin/` has gbw versions of the rbw helper scripts. The packages install the scripts in `/usr/bin/`. The archives hold them in `bin/`. They need `gbw` in `PATH`. They also read `GBW_PROFILE`.

| Script | Use | Extra programs |
|---|---|---|
| `bin/git-credential-gbw` | Git credential helper. | none |
| `bin/gbw-fzf` | Pick an entry with `fzf` and print its password. | `fzf` |
| `bin/gbw-rofi` | Pick an entry with `rofi` and copy its password. | `rofi`, `xclip` |
| `bin/gbw-pinentry-keyring` | A pinentry program that stores the master password in the Secret Service keyring. | `secret-tool` |

`bin/gbw-pinentry-keyring` stores the master password in the keyring. It trades security for convenience. It is optional. Read the note in the header of the script before you use it.

The scripts treat all entry names as data. The scripts `gbw-fzf` and `gbw-rofi` skip an entry whose name, user, or folder holds a tab or a line break, and they print a warning on stderr.
