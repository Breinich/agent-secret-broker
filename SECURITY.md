# Security

## What this protects

- **Values at rest.** Argon2id (32 MiB, 2 passes, random 16-byte salt) derives a key from the passphrase; XChaCha20-Poly1305 encrypts the vault with a random 24-byte nonce. The KDF parameters and salt are bound to the ciphertext as AEAD associated data, so weakening them breaks the tag. No secret is stored in this repository, in its history, or in any test fixture — tests generate synthetic values in temporary directories.
- **Values in text an agent emits or stores.** The Pi shim replaces known values with `[ASB_SECRET:<name>]` at the prompt, transcript and tool-result boundaries before they are persisted or sent to a model. Opaque provider fields and identity metadata are left untouched on purpose.
- **Cross-caller access.** Each caller has a token and an allowlist of name globs. The daemon verifies the socket peer's uid, then the token, then the policy for that name — before it opens the vault. A caller that is not configured resolves nothing.
- **Silent failure.** Unknown caller, expired entry, unreadable vault, unwritable audit log, malformed request and missing daemon all produce a refusal code. There is no code path that returns an empty value as success.
- **Unaudited resolution.** The audit line is written before the response is sent. If the log cannot be written, the request is refused.

## What this does not protect

- **A process running as the same uid.** It can read the vault file, the passphrase file, another caller's token file, or run `asb exec`. The socket (`0600`), its directory (`0700`) and the token files (`0600`) put this attack at "same account", which is out of scope by construction, not by oversight.
- **An agent that has been handed a value.** Once a tool call receives the secret, the calling process owns it. `asb` cannot revoke what it already gave out.
- **A compromised host or a root attacker.** Root reads everything; a compromised kernel, keyring, or `asb` binary defeats every layer here.
- **Exfiltration by an agent with code execution.** Redaction is pattern matching over text it knows about. Base64, splitting, paraphrasing or an unknown format all get through. Treat redaction as protection against accidents.
- **A malicious adapter.** Adapters are ordinary programs. One that reads the vault itself, or ignores a refusal, is outside the policy path — the policy is enforced by the daemon for callers that use the daemon.
- **Tamper-evident audit.** The log is a file the vault owner can edit.

## Design decisions worth knowing

- **The daemon never writes.** No plaintext cache, no TTL extension on read. A stolen daemon process cannot corrupt or extend the vault, and "who can resolve what" cannot depend on request order. The cost is one Argon2id derivation per request (~50 ms); that is the trade, and it is the decision I am least certain about — a short-lived key cache would make a session with many placeholders cheaper at the price of holding key material between requests.
- **Peer uid plus token, not peer uid alone.** `SO_PEERCRED` proves the connection came from the same account; the token distinguishes callers inside it. Neither is a boundary against a hostile same-uid process. For a real boundary, run callers under separate uids and share the socket directory through a group.
- **Refusals carry a code only.** No interpolated messages, no "name not found: X" strings that could carry data or split a value into a log.
- **Existence is only visible to permitted callers.** Policy is checked before lookup, so an unlisted name reveals nothing about the vault.
- **Deliberately indistinguishable failures.** A wrong passphrase, a tampered header and a corrupt file all produce the same `unavailable` refusal and the same `gpg`-free error text, so a caller cannot probe the vault.

## Operational rules

- Keep `ASB_HOME` (`~/.config/asb` by default), the passphrase file and the token files at mode `0600`; the CLI refuses a passphrase file that group or others can read. A passphrase on the command line is never accepted.
- Give every agent its own caller id and the narrowest globs that work. Never share a token between two agents.
- Rotate with `asb rotate`, revoke with `asb caller rm`. Both take effect on the next request; a running adapter keeps what it already resolved until it reloads.
- Do not point two homes at one vault, and do not run the old `pi-secret-broker` extension against a vault this project writes (the formats differ; import is phase 2).
- `asb exec` is the owner's path and bypasses caller policy. Anything that can run commands as you can use it. That is a documented property, not a bug.

## Reporting

This is a personal project; open an issue at <https://github.com/Breinich/agent-secret-broker>. Do not include real secret values in a report — redact them, or describe the shape of the problem instead.
