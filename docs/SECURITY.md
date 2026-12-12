# gbw security notes

This file describes what gbw protects, what it does not protect, and which rules the code follows. [DEVIATIONS.md](DEVIATIONS.md) lists the differences from rbw.

## Threat model

| Attacker | What gbw does | What gbw cannot do |
|---|---|---|
| Other local user | The directories have mode 0700 and an owner check. The sockets, the files, and the pid file have mode 0600. The agent checks the user id of each peer. | Nothing, when the file system and the kernel are correct. |
| Other process of the same user | The agent and the CLI have no core dumps and no ptrace. Long-lived keys are in `mmap` memory with `mlock`. The agent never returns item keys or organization keys. The reprompt asks for the master password for each connection, shows the entry and the requesting process, and pauses reprompt dialogues after three cancelled, empty, or wrong answers. | A process of the same user can use the agent socket, read the cache, and read the memory of the shell. Go makes short-lived heap copies of secrets. |
| Hostile or compromised server | gbw checks every key that the server sends, skips malformed entries, never follows a redirect, limits the size and the time of each call, and cleans every server text. A server cannot change the reprompt flags without a sync. | The server knows the public key of the user. It can add an organization with a key of its own choice. gbw warns once. The server can send a notification that locks the agent or starts a sync (at most one sync each 2 seconds). |
| Network attacker | TLS 1.3 with a post-quantum key exchange. A broken handshake never falls back silently. | An attacker on the path can make a connection fail. |
| Lost laptop (disk at rest) | See the next section. The key `logout_timeout` deletes the cache after a time without use. With `unlock_method` `passkey`, the cache holds no KDF parameters and no protected key. | A weak master password, in the default mode: the cache holds the KDF parameters and the protected key. |
| Thief with the cache file and the master password | Without `logout_timeout` and passkey mode, this attacker opens the vault with no second factor. See "Automatic logout and passkey mode". | See "Automatic logout and passkey mode". |

## Automatic logout and passkey mode

The threat: the cache file and the master password open the vault with no second factor. The server checks the second factor, and the cache file does not depend on it. Two profile keys address this threat.

### `logout_timeout`

The agent deletes all cache files of the profile (vault data and tokens) after a time without use, and it clears the clipboard. The next use needs a full login with the second factor. The agent keeps the deadline in `session.json` in the cache directory. A stop of the agent only locks. The next agent start deletes the cache when the deadline passed, or when the file is absent or damaged (fail closed).

What it does not protect:

- Nothing deletes the files while the computer is off or suspended. The deletion runs when the agent runs again.
- A copy of the cache that a hostile program made before the logout stays valid. With the master password it opens the vault.
- The session tokens stay valid on the server after a logout. The user must revoke the device in the web vault.
- A process of the same user can keep the session alive only while the agent is unlocked, for example with SSH key list requests. A request to a locked agent does not move the deadline. A same-user process can also read the files of the user while the session is on.
- The logout does not check the cache directory for a symbolic link. A process of the same user can replace the profile cache directory with a link, and the logout then removes db files in the target. This is outside the threat model.
- If the agent cannot remove a db file, it refuses login, unlock, decrypt, encrypt, and SSH requests until a later logout succeeds. The logout keeps the empty `.lock` files.
- The first time that the user sets the key, the running session ends once, because no deadline exists yet.
- The wall clock decides. A clock set back by more than 120 seconds against the last write ends the session.

### `unlock_method` = `passkey`

gbw logs in and unlocks with a FIDO2 security key and its PIN (Bitwarden passkey login with the WebAuthn PRF extension). The PRF output of the key opens a private RSA key, and that key opens the vault key. The cache holds no `protected_key` and no KDF parameters, so the master password cannot open the cache. As key material for the vault key, the file `<server>_<email>.json` holds only the encrypted key set of the passkey, the credential ids, and the rpId. It also holds the tokens, the protected private key, the organization keys, and the entries.

What it does not protect:

- It protects the local files only. The master password still exists on the server. The master password and the second factor still log in online, and so can a thief who knows both.
- The key and its PIN are the two factors. A thief with the cache needs both. The PIN alone and the key alone open nothing. While the agent is unlocked, its memory holds the vault key.
- The reprompt in passkey mode asks for the PIN and a touch, because no master password copy exists. The result must equal the vault key. A failure counts for the back-off.
- A hostile server can force a logout. It sends a sync answer without the PRF options, or with other key data. gbw then deletes the cache (a denial of service, no disclosure).
- The PIN must be valid UTF-8, from 4 characters (code points) to 63 bytes, with no control character. If the key demands a longer minimum, that minimum applies. gbw does not normalize the PIN, like Chromium, Firefox and libfido2. A character with two Unicode forms (for example `é`) gives two different PINs, and the wrong form costs one PIN attempt. gbw refuses a PIN with a bad format before it sends the PIN to the key, so no attempt is lost. gbw gives the locale of the command (`LC_ALL`, `LC_CTYPE` or `LANG`) to the pinentry program with `OPTION lc-ctype`, only when that locale is a UTF-8 locale. `pinentry-curses` then reads the typed text with that locale. `pinentry-tty` ignores the option and reads raw bytes. For any other locale value, and for a value that fails the check, the agent sends no option and the pinentry program uses the locale of the agent process. Limit: if the machine does not have the locale that the command names, `pinentry-curses` cannot show a text that is not ASCII (for example an entry name) and the dialogue fails. SSH agent dialogues use the locale of the last gbw command.
- A wrong PIN uses one of the 8 attempts of the key. Each command makes one attempt and never repeats it. A blocked key must be reset, and a reset deletes its passkeys. The dialogue warns at 3 attempts or fewer.
- The PIN, the shared secret, the PIN token, the PRF output, and the vault key stay in locked memory. Known limit: some copies are on the Go heap (see "Known limits").
- A passkey without "Use for vault encryption" gives an error: gbw cannot open the vault with it.
- The mode is strict: there is no fallback to the master password. If the key is lost, the user sets `unlock_method` to `password` and logs in with the master password.
- gbw takes PRF options from a sync only with a live vault, keeps at most 16, and matches them by the decoded bytes of the credential id. The key set of a known credential never changes. A sync that the agent does not trust takes the options from the server only. The email of the account in the sync data must equal the `email` of the profile, else gbw saves nothing.
- The key function works on Linux only. On other platforms gbw gives an error before any server call.

## Files on disk

| File | Plaintext content | Needs the master password |
|---|---|---|
| `profiles/<p>/config.json` | All config keys: email, server URLs, timeouts, the `pinentry` path | No |
| Cache file `<server>_<email>.json` | The access token and the refresh token (bearer secrets), the KDF parameters, the entry ids, folder ids, organization ids, entry types, the reprompt flags, the URI match types, the file name (server and email) | The names, user names, passwords, notes, URIs, fields, and all keys are encrypted. Opening them needs the master password. |
| `device_id` | A random UUID | No |
| `agent.out`, `agent.err` | The agent log. It holds no secret, no token, and no URL of the notifications hub. | No |
| `gbw.json` | The default profile and the `all_profiles` flag | No |

The tokens in the cache let a thief use the API of the account until the user logs out or revokes the device. They do not open the vault: the keys stay encrypted. Run `gbw purge` to delete the cache.

gbw writes the config, the device id, and the cache atomically. It does not follow symbolic links for these files.

The MAC of the cache covers the whole file except the two tokens. The tokens change while the agent is locked, and they are not a trust input.

## Agent trust rules

- Verified sync. A sync while the agent is unlocked checks the protected key, the private key, and the organization keys against the unlocked keys. A changed account key stops the sync with an error ("run `gbw login` again"). The db stays unchanged.
- MAC and digest. The agent trusts the reprompt flags and the entry roles of the cache only when the cache MAC is valid and the SHA-256 digest of the file equals the digest of the last file that this agent process saved. A valid MAC alone is not enough, because an old copy of the file has a valid MAC.
- Offline mode. If the agent cannot verify the cache (for example, after an agent restart), it syncs at once. If the sync fails and the cache MAC is valid, the agent is in offline mode. Reads work as usual with no extra password prompt, and an entry with the reprompt flag still asks for the normal reprompt. Writes are refused. A later successful sync ends the mode. See the known limit "Offline mode and a restored db file".
- Unverified cache. If the cache MAC is absent or wrong and no sync succeeded, no read works: every decrypt and every SSH key request fails with an error that says that the cache is not verified. A later successful sync ends the state.
- Writes. In offline mode and with an unverified cache, the agent refuses every `encrypt` request with an `entry_id` and every `encrypt` request with an `org_id`. An unverified cache can hold an item key or an entry that an attacker chose, and the agent must not encrypt new data under it. `encrypt` with no `entry_id` and no `org_id` uses the user key, and it stays allowed. The `status` action reports the states in the fields `untrusted` (both states), `offline`, and `unverified`. The write commands (`add`, `edit`, `generate <name>`, `remove`) ask the agent to sync first. They refuse to write while no sync succeeds.
- Index. The agent resolves each `decrypt` request through its own index of the cipherstrings. It refuses unknown texts and item keys. It takes the key and the organization from the index, never from the request.
- Keys. The agent holds the master key and the vault keys in protected memory. The CLI never sees them.
- Input. The MAC of every encrypted value is mandatory. Malformed input from the server, a socket, pinentry, or the db never causes a panic.
- Socket. The agent limits the size of requests and uses read timeouts.
- Environment. The agent starts with an allowlist of environment variables.
- Clipboard. The agent clears the clipboard after `clipboard_timeout`, on lock, and on `stop-agent`, when the text did not change.
- Lock. The agent locks after `lock_timeout`. A lock destroys the keys, drops the index and the approvals, cancels pending prompts, and clears the clipboard.

## TLS policy

- TLS 1.3 is the minimum. The key `allow_tls12` permits TLS 1.2.
- Key exchange groups: `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`, then `CurveP384` and `CurveP521`. X25519 alone and P-256 alone are off. The key `allow_legacy_tls_curves` adds them.
- A connection without a post-quantum group gives one warning for each host.
- A failed handshake names the key that can help, and says that an attacker on the network path can cause the failure.
- The client never follows a redirect. It refuses plain `http://` to hosts that are not loopback, unless `allow_insecure_http` is `true`.
- gbw refuses an HTTPS proxy together with a client certificate.
- gbw accepts all standard server certificates.
- The KDF parameters from the server must be in the range of the official clients (Argon2id: at least 2 iterations, 15 MiB, parallelism 1). The key `allow_weak_kdf` removes the lower limits.

## Master password reprompt

The agent is the only source of the reprompt flags. For a flagged entry, the agent asks for the master password for every field except name, folder, user name, URIs, card brand, the first and last name of an identity, and the public key and fingerprint of an SSH key. One approval covers one connection, one entry, and one lock period. A refusal is remembered for the connection. A CLI command uses one connection, so a command that reads several flagged entries gives one prompt for each entry. With `--all-profiles`, each profile asks on its own.

`list` never asks for the password. `search` does not match the notes and the field values of a flagged entry.

The dialogue text starts with the name of the entry (up to three names, then "and N more") and the requesting process (the command line and the pid of the socket peer). The agent cleans both texts: it replaces control characters, invisible characters, blank-look characters (for example U+3164, U+2800, U+00AD, zero-width characters, variation selectors, tag characters), and unassigned code points with a space, and it collapses each run of white space to one ASCII space. So a name cannot start a new visual line. The text has a length limit.

The pid and the command are a hint, not proof. The agent reads the pid from the socket when the connection is accepted, and it reads `/proc/<pid>/cmdline` (at most 4 KiB) at the same time. A process of the same user can falsify the command line, or pass the socket to another process and exit, and then the pid can belong to another process. The dialogue shows the full command line of the requester (cleaned and cut to 120 characters). A secret on the command line of the requester is therefore visible in the dialogue.

Back-off. Three reprompt dialogues in 10 seconds that the user cancels or answers empty or wrong start a pause of 30 seconds for all connections. A pinentry crash or a timeout does not count. The agent refuses each reprompt in the pause with no dialogue. A right password resets the count. The back-off limits reprompt dialogues only. Unlock dialogues and `ssh_confirm` dialogues have no limit. The pause is in memory, so a restart of the agent clears it.

Known limit: a process of the same user can keep the back-off active. It asks for a flagged entry with a terminal that it owns, and it cancels the dialogue there three times in 10 seconds, again after each pause. Then every reprompt of the user is refused and the user sees no dialogue. This is a denial of the reprompt. It never discloses a secret.

## WebAuthn relay rules

- gbw refuses a challenge whose `rpId` or `appid` does not agree with the web vault host (or `webauthn_origin`) before it opens a key. It does not use a public suffix list.
- gbw refuses `userVerification: required` from the server for the second factor. gbw asks for the PIN only when the key itself demands user verification (`alwaysUv`): then it shows one PIN dialogue. The PIN of a second factor is never stored. A wrong PIN there goes to the next two-factor method.
- gbw refuses authenticator data with a wrong `rpIdHash` or without the user-presence flag.
- gbw does not check the signature of the assertion. The server does.
- The touch prompt shows the `rpId` that the key signs for.
- A challenge with a foreign `rpId` or `appid` aborts the login: no other method, no code prompt, no touch prompt. The error names the `rpId`, the expected host, and `webauthn_origin`. A server that asks for another site can be hostile.
- After an ordinary error (no key, a refused assertion), gbw goes on with the next two-factor method.
- The assertion itself needs no curve computation in gbw. The security key uses its own algorithm. The only curve code is the key agreement of the PIN protocol (see "Scoped curve exception").

## Scoped curve exception

gbw has a rule against curve computation (the "no-curve rule"). Two exceptions exist, and each has a scope that build tests enforce:

- Ed25519 for the SSH agent keys (see the SSH agent rules).
- ECDH on P-256, only in `internal/ctap/keyagreement.go`. The CTAP PIN protocol needs it. It protects the PIN and the PIN token on the USB channel between gbw and the key. Only this file imports `crypto/ecdh`. Every name that the file binds to `crypto/ecdh` can have only the selectors `P256`, `PrivateKey`, and `PublicKey`. A dot import, a blank import, and a second import are refused. No exported name of the package names an `ecdh` type, also through an unexported alias, wrapper, or function. The tests `internal/buildcheck/nocurve_test.go` and `internal/ctaphid/noec_test.go` fail when another file breaks the scope. The same tests parse the imports of every non-test source file of the module, without regard to build tags. They refuse `crypto/ecdsa`, `crypto/elliptic`, `crypto/hpke`, `golang.org/x/crypto/curve25519`, `golang.org/x/crypto/nacl/box`, and other curve packages. Tests of the checkers on synthetic sources prove that each check refuses its bypass. The code has no curve arithmetic of its own.

## SSH agent rules

- The socket directory is private, the socket has mode 0600, and the peer user id must be the user of the agent. The agent accepts 64 connections, messages up to 256 KiB, and closes an idle connection after 10 minutes.
- The agent supports `List` and `Sign` with RSA and Ed25519 keys. Other requests fail. The agent logs one warning for each Ed25519 key.
- A key whose entry needs the reprompt asks for the master password once for each connection.
- RSA keys below 3072 bits are not listed and not used; the agent logs one line for each entry while the agent runs. The key `allow_weak_ssh_rsa` lowers the limit to 2048 bits. Keys below 2048 bits are always refused. The agent reads the config for each request.
- With `ssh_confirm` true, each signature needs a pinentry CONFIRM dialogue that shows the key name, the fingerprint, the requesting process, and the profile when it is not the default profile. Cancel refuses. The dialogue comes before the private key is read and before any reprompt dialogue. The agent reads the config for each request. A refusal is logged with the key name and the pid, never with the key.
- `ssh_confirm` protects against the use of a forwarded agent by a remote host and against silent use. It does NOT protect against a hostile process of the same user. That process can change the config key, replace the `pinentry` program, or route the dialogue to its own terminal or display.
- A signature with SHA-1 (`ssh-rsa`) is always refused.
- The private key is in locked memory for one signature. The agent does not cache it.
- A process of the same user can keep the agent unlocked with `List` requests.

## What gbw logs

The agent log (`agent.out`, `agent.err`) holds: start and stop, sync results, warnings (new organization, Ed25519 key, offline mode, unverified cache, skipped entries), and sanitised error texts. It never holds a password, a token, a decrypted value, a URL with a token, or an SSO state or URL. Every text that comes from a server passes a filter that removes control characters, bidi marks, and long text.

## Output escaping

The CLI escapes these code points as `\xNN` (C0 controls and DEL) or `\u{NNNN}`: C1 controls (U+0080 to U+009F), U+200B to U+200F, U+2028, U+2029, U+202A to U+202E, U+2060 to U+2064, U+2066 to U+2069, U+FEFF, and tag characters (U+E0000 to U+E007F). It escapes each byte of invalid UTF-8 as `\xNN`. Other format characters (for example U+00AD and U+061C) stay. The CLI does this in rows and labels (`list`, `search`, `get --full`, field names, folders, URIs, names, warnings, error lines, usage errors, `profiles list`), also when stdout is a pipe. A hostile entry name cannot move the cursor or forge a row. In the `get --full` layout, every single-line value (user name, URIs, field names and values, card and identity values) is escaped like a row, so a line feed in a value cannot forge a `Password:` or `URI:` line. The notes keep real line feeds and tabs and print last. The restart notice of the agent (old version text) is escaped and cut to 40 characters. The single value of `get`, `get --field`, and `code`, and the password of `history`, are raw in a pipe, so that scripts get the exact secret, and are escaped on a terminal. `--raw` (JSON) is not changed.

## SSO URL

The agent always sends the SSO URL to the CLI process of the login request, as an interim IPC response on the same connection, and the CLI prints it on stderr. The agent also tries to open a browser. The URL holds the login state: the agent never writes it to a log, and it sends it to no other connection. The agent refuses a URL longer than 8192 bytes, and a request can carry at most 4 interim frames. If the URL cannot reach the CLI, the login fails with an error.

## Known limits

- Go cannot give the same memory guarantee as a locked vector. The heap holds copies: HMAC state and pads, AES key schedules, Argon2 work memory, RSA big integers, and SSH key parser buffers.
- The CTAP PIN protocol leaves these copies on the Go heap, and gbw cannot wipe them: the `ecdh.PrivateKey` and the internal values of `ECDH`, Z in the block buffer of the SHA-256 state (protocol 1) or of the HMAC inner hash (protocol 2), the PIN in the block buffer of the SHA-256 state, the HMAC states that the token, the shared secret, and the PRF output key, and the `bigmod` values of the RSA decryption that gives the vault key. The HKDF pseudorandom key of protocol 2 is in locked memory and gbw wipes it.
- Offline mode and a restored db file. In offline mode the agent trusts the cache file when its MAC is valid. A same-user process that restores an old copy of the file (with a valid MAC) can hide a reprompt flag that the user added later. The effect lasts until a sync succeeds. A MAC cannot prove that a file is current without the server.
- A process of the same user can force offline mode. It can stop every sync (for example, with a bad `base_url` in `config.json`) and restore an old db file, so the limit above lasts as long as it wants. This agrees with the trust that gbw gives to `config.json`: the `pinentry` path in that file already receives the master password.
- The browser URL of an SSO login holds the state value. Other local users can read it in the process list. PKCE and the key checks make a stolen state useless.
- The agent trusts the user id of the peer, not the program.
- A clipboard history manager can keep a copy of a value after the clipboard is cleared. gbw cannot remove that copy.
- Every `gbw` process sets the core file limit to zero. The editor that `add` and `edit` start is a child process and inherits this limit. The dump flag (`PR_SET_DUMPABLE`) is not inherited across `exec`, so the editor keeps its default.
- The editor temporary file is in `$XDG_RUNTIME_DIR` when it exists, else in the private runtime root `<tmp>/gbw-<uid>` (mode 0700). If that root cannot be made private, it is in the system temporary directory.
- The `pinentry` program receives the master password. Use a pinentry that you trust. `bin/gbw-pinentry-keyring` stores the master password in the keyring, and it trades security for convenience.

## Report a vulnerability

Open a private security advisory on the repository. Do not open a public issue for a vulnerability.
