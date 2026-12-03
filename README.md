# agent-secret-broker

An encrypted local vault, a policy-enforcing resolver daemon, and adapters that let an AI agent *use* a secret without the value passing through its prompt, transcript or logs.

**MCP is the compatibility answer.** `asb-mcp` speaks stdio MCP, so any MCP-capable agent — Pi, Claude Code, Codex, OpenCode — lists and resolves secrets with no per-harness code. The Pi extension in `integrations/pi-extension/` is a thin shim for Pi's in-process redaction hooks, not a second implementation.

## This is leak prevention, not authorization

`asb` keeps secret values out of prompts, transcripts, tool output and log files, and it can refuse a caller that asks for a name its policy does not allow. That is all it does.

**Any process that can resolve a name can use the secret.** The vault does not make a compromised or hostile agent safe, and it is not a sandbox.

What does **not** work, by design:

- **An agent that can read the vault file and the passphrase.** Both are files on the same machine; if the agent's uid can read both, it can decrypt the vault directly and no policy applies.
- **A hostile process running as the same uid.** It can read another caller's token file, connect to the socket as that caller, or run `asb exec`. Caller identity separates well-behaved callers from each other; it is not a boundary against someone who already has your account.
- **Secrets an agent legitimately holds.** Once a tool receives a value, the calling process has it. Redaction after the fact is best-effort pattern matching, not a guarantee.
- **A determined exfiltration path.** An agent that can run arbitrary code can encode a value it was given.

Full threat model: [SECURITY.md](SECURITY.md). Per-caller policy, and its limits: [docs/policy.md](docs/policy.md).

## Components

Four binaries from one workspace, one shared crate:

| Binary / crate | Role |
| --- | --- |
| `asb` (`crates/asb-cli`) | owner CLI: `init`, `set`, `list`, `rm`, `rotate`, `exec`, caller management, audit; the only writer of the vault |
| `asbd` (`crates/asbd`) | resolver daemon on a unix socket: per-caller policy, audit-before-answer, read-only, fail-closed |
| `asb-mcp` (`crates/asb-mcp`) | MCP stdio server: `secret_list`, `secret_resolve` — the portable adapter |
| `asb-core` | vault format and encryption, policy, audit, protocol, TTLs, client |
| `integrations/pi-extension/` | Pi shim in TypeScript: redaction + placeholder expansion through the CLI |

Design rules that follow from the goal:

- **The daemon never writes.** It decrypts, answers and forgets. No plaintext cache, no lifetime extension on read, so "who can resolve what" never depends on request order.
- **Policy is checked before the vault is opened.** A caller asking for a name outside its globs gets `denied` whether or not that name exists.
- **Refusals carry a code, never data.** `denied`, `expired`, `unknown`, `unavailable`, `bad-request`. There is no empty-success path.
- **The audit line is written before the answer is sent.** If the log cannot be written, the request is refused.

## Why Rust, and what encrypts the vault

Rust because the core holds secrets and ships to machines that should not need a runtime: `cargo build --release --target x86_64-unknown-linux-musl` produces three static binaries you can copy as single files. It also means the secrets component has no `node_modules`, no interpreter and no supply chain beyond a short crate list.

Encryption is Argon2id (32 MiB, 2 passes, per-vault salt) over the passphrase, then XChaCha20-Poly1305 over the JSON. The KDF parameters and salt are bound to the ciphertext as AEAD associated data, so an attacker cannot weaken the KDF without breaking the tag, and a wrong passphrase, a tampered header and a corrupt file are deliberately indistinguishable. Rust-native AEAD beats shelling out to `gpg`: no external process holding a passphrase, no armour/encoding layer, no implicit keyring or trust database. It also means phase 1 writes a **new vault format** — see migration below.

## Quickstart

Requirements: a Rust toolchain (1.85+), and for the passphrase either a desktop keyring (`secret-tool`) or a passphrase file. No root, no service.

```sh
git clone git@github.com:Breinich/agent-secret-broker.git
cd agent-secret-broker
cargo test --workspace                 # 28 tests, synthetic values only, no keyring

cargo build --release                  # target/release/{asb,asbd,asb-mcp}
./target/release/asb init              # creates the vault; passphrase to keyring or a 0600 file
printf 'my-value\n' | ./target/release/asb set app-token
./target/release/asb list              # names and lifetimes only
./target/release/asb caller add my-agent --allow 'app-*'   # prints the token file path
./target/release/asbd                  # the resolver daemon, foreground
```

The end-to-end demo with a synthetic secret, a throwaway home, no keyring and no real credentials:

```sh
./scripts/demo.sh
```

### Adapter setup

```sh
# MCP: any client that can spawn a stdio server
ASB_TOKEN_FILE=$HOME/.config/asb/callers/claude.token asb-mcp

# check a caller from the shell, using the same policy path
ASB_TOKEN_FILE=$HOME/.config/asb/callers/ci.token asb names
ASB_TOKEN_FILE=$HOME/.config/asb/callers/ci.token asb resolve --name app-token
```

Client-specific snippets (Claude Code, Codex, Pi, a new adapter): [docs/adapters.md](docs/adapters.md).

### Passphrase

First match wins:

1. `--passphrase-stdin` — read from stdin (CI, scripted hosts).
2. `ASB_PASSPHRASE_FILE` — a passphrase file; refused if group or others can read it.
3. The desktop keyring via `secret-tool` (`service=agent-secret-broker account=vault`).
4. `<ASB_HOME>/passphrase` — the fallback `asb init` uses when no keyring is available.

`asb init` generates a 32-byte passphrase and stores it with the first available of (3) or (4).

### Entries and lifetimes

Every entry is either **registered** (permanent, what `asb set` creates) or **detected** (has a TTL, created with `asb set NAME --ttl 24h`). Detected entries exist because an automatically captured value is a guess, and a guess should not become a permanent vault entry. An expired entry is refused by the daemon, by `asb exec` and by the Pi shim; it is still listed (name and expiry only) until you remove it. Phase 1 has no sliding TTL — the clock starts when the entry is created.

### CLI surface

```
asb init [--passphrase-file PATH]
asb set NAME [--ttl 24h] [--rule R] [--file PATH]
                                        # value prompted, the whole of stdin, or a file; never argv
asb list [--json]                       # owner view: names, kinds, expiries
asb rm NAME
asb rotate NAME [--length 32]           # new random value, printed once
asb exec --env [VAR=]NAME ... -- CMD    # scripts and CI
asb names [--json]                      # caller view, through the daemon, policy applies
asb resolve --name NAME                 # caller view; value or a typed refusal
asb status [--json]
asb scan --path DIR [--path DIR ...] [--json] [--quiet]   # value-aware sweep, exit 1 on a hit
asb caller add ID --allow GLOB... | list | rm ID
asb audit [--tail N] [--json]
```

`asb rotate` is the only command that prints a stored value, because the new value has to go somewhere. `asb exec` is the owner's path: it reads the vault directly and bypasses caller policy, because CI runs as the owner.

## Finding a leaked value, not just a leaked shape

On 2026-11-30 a Codeberg write token was printed into a worker's session transcript by something that looked like a human probe. Nothing that inspects *shapes* could have caught it. A Forgejo token is 40 characters with no prefix, so the Pi shim's auto-detect set (`sk-`, `ghp_`, `xox?-`, `npm_`, Stripe) does not describe it, and gitleaks has no rule that knows a bare 40-character token. The shim also did not know the value: it lived in `asbd`'s vault, not in the shim's own GPG vault, so the redaction layer never had it to match.

**Only something that knows the value catches that class**, so `asb scan` matches values, not patterns:

```sh
asb scan --path DIR [--path DIR ...] [--json] [--quiet]
```

- It resolves every name the *calling* caller may resolve — the same policy path as `asb names` and `asb resolve`, with no new permission model — and then searches each file literally for those values. A caller that may resolve nothing scans nothing and exits 0; that is a note, not a failure.
- It walks regular files only: symlinks are never followed, `ASB_HOME` (vault, passphrase, caller tokens) is never entered, files over 8 MiB and files with a NUL byte in their first 4 KiB are skipped, and a missing `--path` is reported while the sweep continues.
- Output is `NAME<TAB>PATH:LINE` per hit (`--json`: `[{"name":…,"path":…,"line":…}]`) plus a summary line `scanned N files, M values, K hits`. With `--json` the summary goes to stderr so stdout stays parseable. **A value is never printed** — not to stdout, not to stderr, not to a log, not in the JSON.
- Exit codes: `1` a value was found, `0` clean, `2` usage error or the daemon is unreachable (`refused: unavailable`).

It is a sweep, not a proof: `scanned N files` counts only what it read, and it can only match names you have registered. It asks the daemon once per name (each `resolve` decrypts the vault), so the cost grows with the size of the vault, not with the disk.

### Daily sweep

```sh
install -Dm644 packaging/asb-scan.service ~/.config/systemd/user/asb-scan.service
install -Dm644 packaging/asb-scan.timer   ~/.config/systemd/user/asb-scan.timer
asb caller add secret-scanner --allow '*'   # deliberately broad; see below
systemctl --user daemon-reload
systemctl --user enable --now asb-scan.timer
systemd-analyze --user verify ~/.config/systemd/user/asb-scan.service \
                                   ~/.config/systemd/user/asb-scan.timer
```

The timer is `OnCalendar=daily`, `Persistent=true`, `RandomizedDelaySec=15m`. The service scans `~/.pi/agent/sessions`, `~/.orca`, `~/orca/workspaces` and `~/.local/state` (the broker's own state inside `~/.local/state` is excluded by construction), runs `asb scan --quiet`, and needs no passphrase because it goes through the daemon. A hit makes the unit fail, so `systemctl --user --failed` is where the alarm appears — and the journal therefore contains names and paths only, never a value.

`secret-scanner` gets `--allow '*'`, a deliberate exception to "nothing that resolves a secret runs outside the relay". That rule exists so an *interactive* probe cannot read a value out of the vault. A scanner is the opposite case: it resolves values in order to find them, never prints one, and its entire purpose is to answer "did one of these get out?". You can narrow the globs, but a scanner whose globs match nothing finds nothing, so the exception has to cover the values you actually care about.

### Shapes and values are complementary

`gitleaks` covers what has a recognisable shape; `asb scan` covers the values this host already knows; **neither catches a token nobody registered**. `.gitleaks.toml` extends the default rules and allowlists synthetic test fixtures only, CI runs `gitleaks dir . --no-banner --redact`, and `packaging/pre-push` refuses a push whose new commits contain a finding (`git push --no-verify` bypasses it, on purpose). A brand-new credential is invisible to both until it is `asb set` — which is why the sweep is a second line of defence, not a guarantee.

## Policy in one paragraph

`<ASB_HOME>/policy.json` maps a caller id to a SHA-256 token hash and a list of name globs. The daemon verifies the peer uid on the socket and then the token; a caller that is not configured resolves nothing, and there is no default allow. Full rules: [docs/policy.md](docs/policy.md).

## Migration from `pi-secret-broker`

**Not implemented in phase 1.** The previous implementation keeps a GPG-armoured vault at `~/.pi/agent/secret-broker.vault.gpg` with a `~/.pi/agent/secret-broker.json` naming some entries; this project uses a new Argon2id + XChaCha20-Poly1305 format and a caller policy that has no equivalent there. An importer is phase 2 work: decrypt the GPG vault with the old keyring passphrase, carry entries over as `registered`, and carry its detected candidates over as `detected` with their remaining TTL. Until then, cutover means re-entering entries — so the cutover is a deliberate step, and **this repository installs nothing into `~/.pi/agent`.** Registering the Pi shim replaces the old extension only when you decide to.

## Testing

```sh
cargo test --workspace                                    # 22 unit + 19 cross-binary integration tests
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
node --test integrations/pi-extension/test/*.test.mjs     # the Pi shim's text rules
```

Every integration test builds its own `ASB_HOME`, passphrase file and synthetic values in a temporary directory; nothing reads or writes a real vault. The fixture values are low-entropy phrases on purpose, so secret scanners do not flag the tests themselves. The suite proves, among other things:

- no value appears in `asb list` (text or JSON), in `asb names`, in `secret_list`, or in the audit log;
- an unconfigured caller, a wrong token and an empty policy resolve nothing — through the CLI and through MCP;
- an entry past its TTL is refused by the daemon, by `asb exec` (the command is not run) and through MCP;
- a wrong passphrase or an over-permissive passphrase file fails closed, with no output and a non-zero exit;
- the MCP adapter refuses when the daemon is down even though the vault and passphrase are readable, i.e. it never falls back to the vault;
- a declared KDF parameter that has been tampered with breaks the AEAD tag;
- `asb scan` finds a planted value, reports it as `name\tfile:line`, and that value appears in neither stdout nor stderr — including in the `--json` output and with `--quiet`; a value outside the caller's globs is not searched, and binaries, oversized files and symlinks are skipped rather than read.

CI (`.github/workflows/ci.yml`) runs fmt, clippy, tests, a static musl release build, the shim tests and `gitleaks dir . --no-banner --redact` on push and pull request, with no secrets.

## Deliberately deferred to phase 2

- **GPG vault import** from `~/.pi/agent/secret-broker.vault.gpg` (see migration above).
- **Format detection and auto-capture** in the Pi shim. The vault's `detected` kind and TTL already exist; the detector does not.
- **Pi provider-payload redaction** — the old extension rewrote known request-text fields of provider payloads at the final egress boundary. Phase 1 covers the prompt, transcript and tool boundaries.
- **Sliding TTL** for detected entries, `asb rotate --all`, a `systemd --user` unit for `asbd` itself (the scan units ship in `packaging/`), per-uid deployment tooling, and a Windows named-pipe transport.

## License

MIT.
