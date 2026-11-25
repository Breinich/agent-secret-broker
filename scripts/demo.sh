#!/usr/bin/env bash
# End-to-end demo with synthetic values in a throwaway ASB_HOME.
# Touches no real vault, no keyring entry and no network.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
root=$(mktemp -d)
daemon_pid=""
cleanup() {
  if [[ -n "$daemon_pid" ]]; then kill "$daemon_pid" 2>/dev/null || true; fi
  rm -rf "$root"
}
trap cleanup EXIT

echo "building (debug profile)..."
cargo build --quiet --workspace --manifest-path "$repo/Cargo.toml"
bin="$repo/target/debug"

export ASB_HOME="$root/asb"
export ASB_PASSPHRASE_FILE="$root/passphrase"
printf 'demo-passphrase-%s\n' "${RANDOM}${RANDOM}" > "$ASB_PASSPHRASE_FILE"
chmod 600 "$ASB_PASSPHRASE_FILE"

asb() { "$bin/asb" "$@"; }

echo "demo home: $ASB_HOME (temporary)"
echo
echo "== init (Argon2id + XChaCha20-Poly1305)"
asb init
echo
echo "== store two synthetic secrets (values read from stdin, never argv)"
printf 'synthetic-demo-value-for-the-app-token\n' | asb set app-token
printf 'synthetic-demo-value-for-the-other-token\n' | asb set other-token
echo
echo "== asb list (owner view: names and lifetimes only)"
asb list
echo
echo "== register a caller allowed only 'app-*'"
asb caller add demo --allow 'app-*'
export ASB_TOKEN_FILE="$ASB_HOME/callers/demo.token"
echo
echo "== start the resolver daemon"
"$bin/asbd" &
daemon_pid=$!
for _ in $(seq 1 200); do
  [[ -S "$ASB_HOME/daemon.sock" ]] && break
  sleep 0.05
done
[[ -S "$ASB_HOME/daemon.sock" ]] || { echo "daemon did not start"; exit 1; }
echo
echo "== as the caller: names"
asb names
echo
echo "== as the caller: resolve an allowed name"
asb resolve --name app-token
echo
echo "== as the caller: resolve a name outside its globs (expect a refusal)"
asb resolve --name other-token || true
echo
echo "== audit log (written before the answer; no values)"
asb audit --tail 4
echo
echo "== the value never appears in list/names/audit output; only 'asb rotate'"
echo "   ever prints a stored value."
