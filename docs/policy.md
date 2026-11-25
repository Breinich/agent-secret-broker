# Policy: who may resolve what

A policy answers one question: *may this caller resolve this name?* It is enforced by the daemon (`asbd`), not by the adapters. An adapter that ignores a refusal gets nothing.

## File

`<ASB_HOME>/policy.json`, mode `0600`, owned by the vault owner. `ASB_HOME` defaults to `$XDG_CONFIG_HOME/asb` (usually `~/.config/asb`).

```json
{
  "version": 1,
  "callers": {
    "claude": { "token_sha256": "9f2c…64 hex chars…", "allow": ["app-*", "cloudflare-?"] },
    "ci":     { "token_sha256": "…", "allow": ["deploy-key"] }
  }
}
```

Write it with `asb caller add ID --allow GLOB...`; hand-editing works but the hash must match the token file.

- **`allow`** is a list of globs over entry names. `*` matches any run of characters, `?` matches exactly one. There is no `**`, no character class and no negation: a matcher you can predict beats one that surprises you.
- **`token_sha256`** is the SHA-256 of a 32-byte random token, hex. Only the hash is stored; the daemon compares it in constant time against every configured caller, so a presented token cannot be steered by timing.
- **No entry means no access.** A caller absent from `callers` resolves nothing. An absent, empty, unparsable or wrongly versioned policy file denies everyone. There is no default allow and no anonymous mode.

## Identity: kernel peer uid, then a token

Two checks, in this order, for every request except `ping`:

1. **Peer uid.** The daemon reads `SO_PEERCRED` from the accepted connection and requires the uid to equal its own effective uid. The socket is `0600` inside a `0700` directory, so this is defence in depth rather than the whole boundary — but it is a real check, not an assumption, and it is the reason the daemon cannot be shared across accounts by accident.
2. **Caller token.** A 32-byte token is written by `asb caller add ID` to `<ASB_HOME>/callers/ID.token` (mode `0600`), and only its SHA-256 goes into the policy. The adapter is configured with `ASB_TOKEN_FILE=/…/callers/ID.token` (or `ASB_CALLER_ID=ID` for the default path). The token travels inside the request body over the owner-only socket — never in argv, never in an environment variable's value, never in the policy file.

What this achieves: a misconfigured or buggy agent cannot reach a secret outside its globs, two agents cannot borrow each other's permissions by accident, and every caller is named in the audit log.

What it does not achieve: a process running as the same uid can read the token file and impersonate that caller. **Caller identity is a boundary between cooperating agents, not a defence against a hostile process in the same account.** For a real boundary, run each caller under its own uid: give the socket directory a shared group, keep each token file owned by — and readable only to — its caller, and start the daemon as the vault owner. That deployment is not automated in phase 1.

## What is checked, in order

1. Parse the request. Malformed, wrong `v`, oversized → `bad-request`, no vault access.
2. `ping` → answered unauthenticated, logged as `anonymous`; it reveals no names.
3. Peer uid must equal the daemon's effective uid → otherwise `denied`.
4. Identify the caller by token. Unknown token or none → `denied`, logged with caller `unconfigured`.
5. For `resolve`: validate the name, then check the caller's globs **before** the vault is opened. Not allowed → `denied`, whether or not the name exists.
6. Load the passphrase and decrypt the vault. Failure → `unavailable` (never a partial answer).
7. Look the name up. Missing → `unknown`. A detected entry past its TTL → `expired`.
8. Write the audit line. If that write fails, answer `unavailable`: a resolution that cannot be logged is not granted.

`list` follows the same path and returns only the names the caller's globs allow, with kind and expiry, never a value.

## Passphrase failures are refusals

The daemon resolves the passphrase per request (`--passphrase-stdin` is not available to it: `ASB_PASSPHRASE_FILE`, the keyring, then `<ASB_HOME>/passphrase`). A wrong passphrase, a damaged vault, a missing keyring, or a passphrase file that is group/other-readable all produce `unavailable`. There is no path where an unreadable vault yields an empty success.

## Audit

`<ASB_HOME>/audit.log`, mode `0600`, one JSON object per line:

```json
{"ts":"2026-01-31T09:12:44.512Z","caller":"claude","op":"resolve","name":"app-token","outcome":"ok"}
{"ts":"2026-01-31T09:12:45.003Z","caller":"claude","op":"resolve","name":"db-password","outcome":"denied"}
```

Fields: `ts` (RFC 3339, UTC, milliseconds), `caller`, `op` (`resolve`, `list`, `ping`), `name` (resolve only), `outcome` (`ok`, `denied`, `expired`, `unknown`, `unavailable`, `bad-request`). **No value, no fragment of one, and no free-text reason.** Denials are logged with the same weight as successes.

The log is append-only by convention, not by enforcement: it is a file owned by the vault owner, and anyone with that uid can edit it. Ship it somewhere the agents cannot reach if you need tamper evidence.

## Rotating and revoking

```sh
asb caller add claude --allow 'app-*'   # re-running with the same id rotates its token
asb caller rm claude                     # deletes the policy entry and the token file
asb rotate app-token                     # new random value; update whatever consumes it
```

Both take effect on the next request: the daemon re-reads `policy.json` and the vault for every request, so no restart is needed. A running adapter keeps values it resolved earlier in memory until it reloads — that is the leak window you accept for redaction to work at all.

## What a policy cannot do

- It cannot stop `asb exec`, `asb rotate`, `asb list` or a direct decryption by the vault owner's uid; those are the owner's own paths and CI needs them.
- It cannot revoke a value a caller already received.
- It cannot express conditions (time, host, purpose). "Only during a deploy" belongs in the caller's tooling.
- It cannot protect the vault from anything that can read both the vault file and its passphrase.
