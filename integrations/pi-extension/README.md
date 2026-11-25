# Pi extension shim

`secret-broker.ts` is a Pi extension. Pi loads extensions in-process as
JavaScript, so this is the one piece of TypeScript in the project — a thin shim,
not a second implementation.

**MCP (`asb-mcp`) is the portable path.** Any MCP-capable agent — Pi, Claude
Code, Codex, OpenCode — gets `secret_list` and `secret_resolve` with no
per-harness code. This shim exists only because Pi's redaction hooks have to run
inside the Pi process.

## What it does

- keeps a redaction mapping (name → value → `[ASB_SECRET:<name>]`) in memory:
- redacts values at the `input`, `message_end` and `tool_result` boundaries;
- expands placeholders in tool arguments immediately before execution, resolving
  each one through `asb resolve --name` so expiry and policy apply at use time;
- blocks a tool call whose placeholder cannot be resolved;
- `/asb-list` (names and lifetimes), `/asb-reload` (re-resolve).

## What it does not do

- It never opens the vault, never sees the passphrase and holds no policy.
  Everything comes from the daemon, through the CLI.
- It is **not installed by this project.** `cargo build` and `cargo install`
  touch nothing in `~/.pi/agent`; registering it is a deliberate cutover step
  (see "migration" in the top-level README).

## Configuration

The shim reads the same environment as the CLI:

| Variable | Meaning |
| --- | --- |
| `ASB_BIN` | path to the `asb` binary (default: `asb` on `PATH`) |
| `ASB_TOKEN_FILE` | this caller's token (or `ASB_CALLER_ID` for the default path) |
| `ASB_HOME` | vault home, if it is not `~/.config/asb` |

Register it from a clone:

```json
{ "extensions": ["/opt/agent-secret-broker/integrations/pi-extension/secret-broker.ts"] }
```

...with `ASB_TOKEN_FILE=$HOME/.config/asb/callers/pi.token` in Pi's environment.

## What is lost compared with the previous in-process extension

- **Format detection and auto-capture.** No scanner: the shim only redacts values
  the vault already holds. Auto-capturing a credential it notices in tool output
  would need a detector in the adapter (phase 2); the vault's `detected` entry
  kind and TTL already exist for it.
- **Provider-payload redaction.** The old extension rewrote known request-text
  fields of provider payloads at the final egress boundary. Not ported; the
  prompt, transcript and tool boundaries are covered, provider protocol surgery
  is not.
- **Cost.** Each placeholder costs one `asb` process (~5 ms) instead of an
  in-process lookup.

## Tests

```sh
node --test integrations/pi-extension/test/*.test.mjs
```

These cover the text rules (redaction, expansion, opaque-field handling). They do
not load Pi; the shim is wired through the same CLI the Rust integration tests
exercise.
