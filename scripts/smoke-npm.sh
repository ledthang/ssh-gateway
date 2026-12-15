#!/usr/bin/env bash
set -euo pipefail
artifact="$(realpath "$1")"
(cd "$artifact" && sha512sum -c SHA512SUMS)
shopt -s nullglob
packages=("$artifact"/*.tgz)
test "${#packages[@]}" = 1
root="$(mktemp -d)"
pid=""
cleanup() {
  if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  rm -rf -- "$root"
}
trap cleanup EXIT
npm install --global --prefix "$root/install" --ignore-scripts --omit=dev --no-audit --no-fund "${packages[0]}"
cli="$root/install/bin/ssh-gateway"
cd "$root"
export DATA_DIR="$root/data" BIND=127.0.0.1 MCP_BIND=127.0.0.1 PORT=3018 MCP_PORT=3019
"$cli" --help | grep -q 'Usage: ssh-gateway'
"$cli" reset-admin --help | grep -q -- '--confirm USER'
version="$(node -p "require(process.argv[1]).version" "$root/install/lib/node_modules/@ledthang/ssh-gateway/package.json")"
test "$("$cli" --version)" = "$version"
test ! -e "$DATA_DIR"
if "$cli" invalid-command >/dev/null 2>&1; then exit 1; fi
test ! -e "$DATA_DIR"
"$cli" start > "$root/gateway.log" 2>&1 &
pid=$!
ready=0
for _ in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:3018/healthz | grep -q '"ok":true'; then ready=1; break; fi
  kill -0 "$pid" 2>/dev/null || break
  sleep 1
done
test "$ready" = 1
curl -fsS http://127.0.0.1:3019/healthz | grep -q '"ok":true'
curl -fsSL http://127.0.0.1:3018/ | grep -q 'Sign in'
for asset in /assets/workspace/main.mjs /assets/styles/main.css /vendor/xterm.js /vendor/xterm.css /vendor/fit.js /vendor/qrcode.mjs /licenses/project.txt; do
  curl -fsS -o /dev/null "http://127.0.0.1:3018$asset"
done
test "$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:3018/mcp)" = 404
test "$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:3019/mcp)" = 401
kill "$pid";wait "$pid";pid=""
"$cli" audit-retention --days 90 | grep -q '"dry_run":true'
# Exercise the installed CLI against the stopped synthetic database. Do not log the generated password.
if "$cli" reset-admin --reset-mfa --user admin --confirm other >/dev/null 2>&1; then exit 1; fi
"$cli" reset-admin --reset-mfa --user admin --confirm admin > "$root/recovery-receipt"
grep -q 'Account recovery completed' "$root/recovery-receipt"
rm -f "$root/recovery-receipt"
test -f "$DATA_DIR/gateway.sqlite"
echo "Packed native gateway smoke passed on Node $(node -v)."
