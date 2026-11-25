# Adapters

Everything below talks to the daemon. No adapter reads `vault.asb` or the passphrase (the owner CLI does, and that is its job).

```
agent ──MCP──► asb-mcp ─┐
Pi    ──ext──► integrations/pi-extension/secret-broker.ts ─┼──unix socket──► asbd ──► vault.asb
script/CI ───► asb exec ───────────────────────────────────┘          (policy, audit)
```

## Wire protocol

One JSON object per connection, one response, then the daemon closes. Socket: `<ASB_HOME>/daemon.sock` (override with `ASB_SOCKET`), mode `0600` inside a `0700` directory.

```json
{"v":1,"op":"resolve","name":"app-token","token":"<caller token>"}
→ {"ok":true,"value":"…","kind":"registered"}
→ {"ok":false,"code":"denied"}

{"v":1,"op":"list","token":"…"}
→ {"ok":true,"names":[{"name":"app-token","kind":"registered","expires_at":null}]}

{"v":1,"op":"ping"}
→ {"ok":true,"pong":true}
```

Codes: `denied` (unknown caller, bad token, wrong peer uid, or a name outside the policy), `expired`, `unknown`, `unavailable` (no daemon, unreadable vault, unwritable audit log), `bad-request`. Requests are capped at 16 KiB; a connection is dropped after 5 s of silence. Refusals never carry a value or an interpolated message.

Client helper: `asb_core::client` (`request`, `resolve`, `list`, `ping`). New adapters should use it rather than hand-rolling a socket.

## MCP adapter (the portable one)

```sh
ASB_TOKEN_FILE=$HOME/.config/asb/callers/claude.token asb-mcp
```

Stdio transport, newline-delimited JSON-RPC 2.0. Tools:

| Tool | Arguments | Result |
| --- | --- | --- |
| `secret_list` | none | JSON array of `{name, kind, expires_at}`, filtered by policy. Never values. |
| `secret_resolve` | `{name}` | The value as text. A refusal is `isError: true` with `refused: <code>`. |

Both tools carry `readOnlyHint: true`. The server holds no credentials of its own: it forwards the caller token from `ASB_TOKEN_FILE` and nothing else. If the daemon is down it returns `refused: unavailable` — it never falls back to the vault (there is a test for exactly that).

Examples; check your client's docs for exact key names, they move.

Claude Code:

```sh
claude mcp add secret-broker \
  -e ASB_TOKEN_FILE=$HOME/.config/asb/callers/claude.token \
  -- /usr/local/bin/asb-mcp
```

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.secret-broker]
command = "/usr/local/bin/asb-mcp"
env = { ASB_TOKEN_FILE = "/home/you/.config/asb/callers/codex.token" }
```

Pi: either register the shim below, or configure `asb-mcp` as an MCP server like any other client.

Any other MCP client: spawn `asb-mcp` as a stdio server with `ASB_TOKEN_FILE` in its environment. Give each client its **own** caller id and token file, so the audit log names it and its globs stay narrow.

An MCP agent still has to be told to ask for the value rather than to read the file. `secret_resolve` is only as safe as the tool descriptions the client shows and the prompt the agent runs.

## Pi extension shim

`integrations/pi-extension/secret-broker.ts`, plus its own [README](../integrations/pi-extension/README.md). It is TypeScript because Pi loads extensions in-process as JavaScript — the only TypeScript in the project.

What it does, all through the `asb` CLI and therefore through the daemon:

- **Session start:** `asb names --json`, then `asb resolve --name` per allowed name. Those values live only in the Pi process.
- **`input` and `message_end`:** values are replaced with `[ASB_SECRET:<name>]` before the prompt is stored or sent, and before an assistant message is persisted. Opaque provider fields (`signature`, `encrypted_content`, …) and identity metadata (`id`, `sessionId`, `path`, …) are never rewritten: altering ciphertext breaks resume, and a secret matching a session id is a coincidence rather than a leak.
- **`tool_result`:** the same redaction, so a value that came back from a tool does not land in the transcript.
- **`tool_call`:** each `[ASB_SECRET:<name>]` in the arguments is resolved with `asb resolve --name` *at that moment* and substituted in place. A refusal or an expired entry blocks the tool call instead of passing a placeholder or a stale value through.
- Commands: `/asb-list` (names and lifetimes), `/asb-reload` (re-resolve after a `set`, `rm` or `rotate`).

What is lost compared with the previous in-process extension: format detection and auto-capture, provider-payload redaction, and in-process lookup speed (each placeholder costs one `asb` process, ~5 ms). Details in the shim's README.

## CLI

```sh
asb exec --env APP_TOKEN=app-token --env DB_PASSWORD=db-password -- ./deploy.sh
```

Decrypts once, injects the entries as environment variables, runs the command with its own stdio, and exits with the command's status. If any name is missing or expired it exits 1 **without running the command**, so a deploy cannot half-run with an empty variable. `VAR=NAME` maps an entry onto a shell-safe variable name when the entry name contains characters a shell cannot reference.

`asb rotate NAME` is the other command that emits a value, once, for you to install wherever it is consumed.

## Adding another adapter

1. Pick an identity: `asb caller add <id> --allow 'glob'...`; note the token file path.
2. Talk to the daemon through `asb_core::client` (`request(home, &RequestPayload::Resolve { name }, token, socket, timeout)`), not the vault.
3. Map refusals to something the agent cannot mistake for a value: a thrown error, an `isError` tool result, a blocked call. Never substitute an empty string, and never fall back to reading the vault.
4. If the adapter renders or stores text the agent produced, redact values you resolved — and expand placeholders at the last possible moment so expiry and revocation apply.
5. Add a test that (a) lists and resolves through the daemon, (b) refuses when the daemon is absent though the vault is readable, and (c) never writes a value into its output or log. `crates/asb-it/tests/integration.rs::the_mcp_adapter_lists_and_resolves_through_the_daemon_only` is the template.

Rules of thumb: resolve as late as possible, hold values in memory only as long as the adapter needs them, and give every caller its own id rather than a shared "default".
