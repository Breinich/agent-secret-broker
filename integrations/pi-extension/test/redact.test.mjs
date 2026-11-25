import { test } from "node:test";
import assert from "node:assert/strict";
import { expandText, placeholderFor, redactText, transformArguments, transformText } from "../secret-broker.ts";

const SECRET = {
  name: "app-token",
  value: "synthetic-value-for-the-app-token",
  placeholder: placeholderFor("app-token"),
};

test("a value is replaced by a stable placeholder", () => {
  const text = `token=${SECRET.value} again ${SECRET.value}`;
  const redacted = redactText(text, [SECRET]);
  assert.equal(redacted, `token=${SECRET.placeholder} again ${SECRET.placeholder}`);
  assert.equal(redactText(redacted, [SECRET]), redacted, "re-redaction is idempotent");
});

test("the longer value wins when values overlap", () => {
  const short = { name: "short", value: "abc123", placeholder: placeholderFor("short") };
  const long = { name: "long", value: "abc123def456", placeholder: placeholderFor("long") };
  assert.equal(redactText("x abc123def456 y", [short, long]), `x ${long.placeholder} y`);
});

test("expansion resolves known placeholders and reports unknown ones", () => {
  assert.deepEqual(expandText(`echo ${SECRET.placeholder}`, [SECRET]), { text: `echo ${SECRET.value}`, missing: [] });
  assert.deepEqual(expandText(`echo ${placeholderFor("revoked")}`, [SECRET]).missing, ["revoked"]);
});

test("opaque provider fields and identity metadata are never rewritten", () => {
  const payload = { id: SECRET.value, signature: SECRET.value, content: [{ type: "text", text: SECRET.value }] };
  const result = transformText(payload, (text) => redactText(text, [SECRET]));
  assert.equal(result.id, SECRET.value, "identity metadata is control data");
  assert.equal(result.signature, SECRET.value, "ciphertext must keep its bytes");
  assert.equal(result.content[0].text, SECRET.placeholder);
});

test("tool arguments are data and are fully redacted", () => {
  const result = transformArguments({ command: `curl -H 'auth: ${SECRET.value}'` }, (text) => redactText(text, [SECRET]));
  assert.equal(result.command, `curl -H 'auth: ${SECRET.placeholder}'`);
});
