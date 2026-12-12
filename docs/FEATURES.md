# Features of gbw

## Commands and agent

The agent starts when a command needs it. Use `gbw stop-agent` to stop it. After an upgrade, the first command stops the old agent, starts a new one, and prints one notice on stderr. The new agent starts locked. `gbw register` registers the device with an API key. The official Bitwarden server needs this step before the first `gbw login`. `gbw remove` moves an entry to the trash; `gbw remove --permanent` deletes it for good. With `sso_id` (see [CONFIGURATION.md](CONFIGURATION.md#configuration-keys)), `gbw login` prints the SSO URL on stderr and also tries to open a browser.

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

The file paths of a profile are in [CONFIGURATION.md](CONFIGURATION.md#files).

## Two-factor login

gbw supports these methods: authenticator app, YubiKey OTP, email, and WebAuthn (a USB security key).

- Without the key `two_factor_order`, gbw uses WebAuthn first when the server offers it and a security key is connected. Then it uses the rbw order: authenticator, YubiKey OTP, email.
- When a method fails (for example, three wrong codes), gbw tries the next method.
- `gbw config set two_factor_order authenticator,webauthn` sets an own order. The names are `authenticator`, `yubikey`, `email`, and `webauthn`.
- WebAuthn: the key must be a USB key. You must touch it. gbw asks for the key PIN only when the key itself demands it (the key option `alwaysUv`). Without that demand, gbw never asks for the PIN. A server that sets `userVerification: required` is refused.
- WebAuthn works on Linux only in this version. The user must have write access to the `/dev/hidraw*` node of the key. The udev rules of the distribution give this access: systemd with `60-fido-id.rules` and `70-uaccess.rules`, or on some distributions the package `libfido2` or `libu2f-udev`. The systemd rules give access only to the user of the active local session. Over SSH, or without systemd-logind, add the user to the group of the udev rule, for example `plugdev`.
- The relying party must match the web vault host. If it does not, set `webauthn_origin`. gbw refuses a challenge for another site.
- Not supported: new-device email codes, remember-me tokens, and Duo. For passkey login see the section [Passkey login and unlock](#passkey-login-and-unlock).

## Automatic logout

The key `logout_timeout` (see [CONFIGURATION.md](CONFIGURATION.md#configuration-keys)) makes the agent delete the local vault data after a time without use. The next use needs a full login, with the second factor.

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

Limits: nothing deletes the files while the computer is off or suspended. The deletion runs at the next start or wake-up. A copy of the cache that a hostile program made before the logout stays valid. The session tokens stay valid on the server: revoke the device in the web vault. A process of the same user can keep the session alive only while the agent is unlocked, for example with SSH key list requests. See [SECURITY.md](SECURITY.md).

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
- `profiles list` shows `logged out` after a logout (see [Automatic logout](#automatic-logout)).

If you lose the key: set `unlock_method` back to `password`, then run `gbw login` with the master password. The master password and the second factor still log in on the server. Remove the lost passkey in the web vault.

The mode protects the local files only. See [SECURITY.md](SECURITY.md) for what it does not protect.

## SSH agent

The agent serves the SSH keys of the vault on a socket. rbw does the same.

```
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/gbw/profiles/default/ssh-agent-socket"
ssh-add -L
```

- Use the socket of the profile that you want. Each profile has its own socket.
- The agent supports `List` and `Sign`. The key types are RSA and Ed25519.
- The agent log gets one warning for each Ed25519 key. See the [security model](SECURITY.md).
- A key of an entry that needs the master password reprompt asks for the password once for each connection.
