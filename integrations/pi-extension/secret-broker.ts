/**
 * Pi adapter for agent-secret-broker.
 *
 * Pi loads extensions in-process as JavaScript, so this is the one piece of
 * TypeScript in the project: a thin shim that keeps a redaction mapping in
 * memory and shells out to the `asb` CLI for values. It never opens the vault,
 * never sees the passphrase, and holds no policy of its own — the daemon decides
 * what it may resolve.
 *
 * This is a convenience layer for one harness. MCP (`asb-mcp`) is the portable
 * path and needs no per-harness code.
 */
import { execFileSync } from "node:child_process";

export const PLACEHOLDER_PREFIX = "[ASB_SECRET:";
export const PLACEHOLDER_SUFFIX = "]";

export type HeldSecret = { name: string; value: string; placeholder: string };

const PLACEHOLDER_PATTERN = /\[ASB_SECRET:[A-Za-z0-9_.-]+\]/g;

// Provider-owned ciphertext and signatures are not plaintext: one changed byte
// breaks their integrity or transport encoding.
const OPAQUE_FIELDS = new Set([
  "encrypted_content", "encryptedContent", "signature", "thinkingSignature",
  "thoughtSignature", "thought_signature",
]);

// Identity/session metadata is control data; rewriting it would break resume,
// and a secret matching it is a coincidence rather than a leak.
const IDENTITY_FIELDS = new Set([
  "id", "sessionId", "session_id", "parentId", "parent_id", "cwd", "path",
  "filePath", "file_path", "uuid", "timestamp", "type", "role", "name",
]);

export function placeholderFor(name: string): string {
  return `${PLACEHOLDER_PREFIX}${name}${PLACEHOLDER_SUFFIX}`;
}

/** Replace known values with placeholders, leaving existing placeholders alone. */
export function redactText(text: string, secrets: HeldSecret[]): string {
  const ordered = [...secrets].filter((secret) => secret.value.length > 0).sort((a, b) => b.value.length - a.value.length);
  if (!ordered.length) return text;
  const outside = (input: string, fn: (part: string) => string): string => {
    let result = "";
    let cursor = 0;
    for (const match of input.matchAll(PLACEHOLDER_PATTERN)) {
      result += fn(input.slice(cursor, match.index)) + match[0];
      cursor = match.index! + match[0].length;
    }
    return result + fn(input.slice(cursor));
  };
  let result = text;
  for (const secret of ordered) result = outside(result, (part) => part.split(secret.value).join(secret.placeholder));
  return result;
}

/** One pass: a value that itself contains a placeholder stays literal data. */
export function expandText(text: string, secrets: HeldSecret[]): { text: string; missing: string[] } {
  const byName = new Map(secrets.map((secret) => [secret.name, secret]));
  const missing: string[] = [];
  const expanded = text.replace(PLACEHOLDER_PATTERN, (reference) => {
    const name = reference.slice(PLACEHOLDER_PREFIX.length, -PLACEHOLDER_SUFFIX.length);
    const secret = byName.get(name);
    if (!secret) {
      missing.push(name);
      return reference;
    }
    return secret.value;
  });
  return { text: expanded, missing };
}

export function transformText(value: unknown, fn: (text: string) => string): unknown {
  if (typeof value === "string") return fn(value);
  if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer) return value;
  if (Array.isArray(value)) return value.map((item) => transformText(item, fn));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [
      key, OPAQUE_FIELDS.has(key) || IDENTITY_FIELDS.has(key) ? item : transformText(item, fn),
    ]));
  }
  return value;
}

/** Tool arguments are data, not provider control metadata: no field is exempt. */
export function transformArguments(value: unknown, fn: (text: string) => string): unknown {
  if (typeof value === "string") return fn(value);
  if (Array.isArray(value)) return value.map((item) => transformArguments(item, fn));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, transformArguments(item, fn)]));
  }
  return value;
}

// --- CLI boundary ----------------------------------------------------------

const ASB_BINARY = process.env.ASB_BIN ?? "asb";

function asb(args: string[]): string | undefined {
  try {
    return execFileSync(ASB_BINARY, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 10_000 });
  } catch {
    // A refusal, an expired entry and a missing daemon all land here: the shim
    // must not distinguish them to the agent, and must never invent a value.
    return undefined;
  }
}

export type NameMeta = { name: string; kind: "registered" | "detected"; expires_at: number | null };

export function listNames(): NameMeta[] | undefined {
  const output = asb(["names", "--json"]);
  if (output === undefined) return undefined;
  try {
    const parsed: unknown = JSON.parse(output);
    return Array.isArray(parsed) ? (parsed as NameMeta[]) : undefined;
  } catch {
    return undefined;
  }
}

export function resolveName(name: string): string | undefined {
  const output = asb(["resolve", "--name", name]);
  if (output === undefined) return undefined;
  return output.replace(/\r?\n$/, "") || undefined;
}

async function loadHeldSecrets(): Promise<{ secrets: HeldSecret[]; refused: number }> {
  const names = listNames();
  if (!names) return { secrets: [], refused: 0 };
  const secrets: HeldSecret[] = [];
  let refused = 0;
  for (const meta of names) {
    const value = resolveName(meta.name);
    if (value === undefined) refused += 1;
    else secrets.push({ name: meta.name, value, placeholder: placeholderFor(meta.name) });
  }
  return { secrets, refused };
}

// --- Pi wiring -------------------------------------------------------------

type PiContext = { ui: { notify: (message: string, level?: "info" | "warning" | "error") => void } };
type PiApi = {
  on: (event: string, handler: (event: any, ctx: PiContext) => unknown) => void;
  registerCommand: (name: string, definition: { description: string; handler: (args: string, ctx: PiContext) => unknown }) => void;
};

export default function secretBroker(pi: PiApi): void {
  let secrets: HeldSecret[] = [];

  const refresh = async (ctx?: PiContext) => {
    const loaded = await loadHeldSecrets();
    secrets = loaded.secrets;
    if (!ctx) return;
    if (!secrets.length && !loaded.refused) {
      ctx.ui.notify("asb: no secrets (daemon down, caller not configured, or policy empty)", "warning");
      return;
    }
    ctx.ui.notify(`asb: ${secrets.length} secret(s) available for redaction${loaded.refused ? `, ${loaded.refused} refused` : ""}`, "info");
  };

  pi.on("session_start", async (_event: unknown, ctx: PiContext) => { await refresh(ctx); });

  pi.registerCommand("asb-reload", {
    description: "Re-resolve secrets from the asb daemon",
    handler: async (_args: string, ctx: PiContext) => { await refresh(ctx); },
  });

  pi.registerCommand("asb-list", {
    description: "List secret names and lifetimes this caller may use (never values)",
    handler: async (_args: string, ctx: PiContext) => {
      const names = listNames();
      if (!names) {
        ctx.ui.notify("asb: list refused (daemon down, caller not configured, or vault unreadable)", "error");
        return;
      }
      const text = names.length
        ? names.map((meta) => `• ${meta.name} (${meta.kind === "detected" ? `detected, expires ${new Date(meta.expires_at!).toISOString()}` : "registered, permanent"})`).join("\n")
        : "asb: no secrets";
      ctx.ui.notify(text, "info");
    },
  });

  // Prompt and transcript boundaries: values must not reach storage or a model.
  pi.on("input", (event: { text?: string; images?: unknown }) => {
    const text = redactText(event.text ?? "", secrets);
    if (text === event.text) return { action: "continue" as const };
    return { action: "transform" as const, text, ...(event.images ? { images: event.images } : {}) };
  });

  pi.on("message_end", (event: { message?: { role?: string; content?: unknown } }) => {
    if (event.message?.role !== "assistant") return;
    return { message: transformText(event.message, (text) => redactText(text, secrets)) };
  });

  pi.on("tool_result", (event: { content?: unknown; structuredContent?: unknown; details?: unknown }) => ({
    content: transformText(event.content, (text) => redactText(text, secrets)),
    structuredContent: event.structuredContent === undefined ? undefined : transformText(event.structuredContent, (text) => redactText(text, secrets)),
    details: transformText(event.details, (text) => redactText(text, secrets)),
  }));

  // Expansion asks the CLI per placeholder, so expiry and policy are enforced at
  // use time rather than at session start.
  pi.on("tool_call", (event: { input?: unknown }) => {
    const references = new Set<string>();
    transformArguments(event.input, (text) => {
      for (const match of text.matchAll(PLACEHOLDER_PATTERN)) references.add(match[1] ?? "");
      return text;
    });
    if (!references.size) return;

    const values: HeldSecret[] = [];
    for (const name of references) {
      const value = resolveName(name);
      if (value === undefined) {
        return { block: true, reason: `asb: cannot resolve placeholder '${name}' (refused or expired); the tool call was blocked` };
      }
      values.push({ name, value, placeholder: placeholderFor(name) });
    }
    let missing: string[] = [];
    const expanded = transformArguments(event.input, (text) => {
      const result = expandText(text, values);
      missing = [...missing, ...result.missing];
      return result.text;
    });
    if (missing.length) return { block: true, reason: `asb: unknown placeholder ${missing.join(", ")}; the tool call was blocked` };
    // Pi keeps the original argument object; replace its fields in place.
    Object.assign(event.input as object, expanded as object);
    return;
  });
}
