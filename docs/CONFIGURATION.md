# Configuration of gbw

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
| `logout_timeout` | `0` | Seconds without use until the agent deletes the local vault data (automatic logout). `0` turns it off. See [Automatic logout](FEATURES.md#automatic-logout). |
| `unlock_method` | `password` | `password` or `passkey`. `passkey` logs in and unlocks with a security key and its PIN. Another value in the file is a config error. See [Passkey login and unlock](FEATURES.md#passkey-login-and-unlock). |
| `ssh_confirm` | `false` | Asks for a confirmation (pinentry) before each SSH signature. It protects against the use of a forwarded agent by a remote host and against silent use. It does NOT protect against a hostile process of the same user: that process can change this key, replace the pinentry program, or route the dialogue to its own terminal. |
| `allow_weak_ssh_rsa` | `false` | The SSH agent accepts RSA keys of 2048 bits and more. The default limit is 3072 bits. |

Global keys, in `~/.config/gbw/gbw.json`:

| Key | Default | Meaning |
|---|---|---|
| `default_profile` | none (then `default`) | The default profile. `gbw profiles default <name>` sets it. |
| `all_profiles` | `false` | Makes `--all-profiles` the default of the read commands. |

A URL must use `https`, or `http` for a loopback host (or with `allow_insecure_http`). A URL must not hold a user name. `config set` accepts such a value. The command that uses the URL (for example `login` or `sync`) refuses it.

For the security effect of the keys, see [SECURITY.md](SECURITY.md). For the profiles, see [Profiles](FEATURES.md#profiles).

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

## Files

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
