#!/usr/bin/env bash
# Start the engine + UI. Extra args pass through to the binary.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/bin/wp-cobacoba"
[ -x "$BIN" ] || (cd "$ROOT/engine" && go build -ldflags="-s -w" -o "$BIN" .)
exec "$BIN" -mode serve -port "${PORT:-8787}" -static "$ROOT" "$@"
