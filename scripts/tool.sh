#!/usr/bin/env bash
# launch the terminal menu (builds first if needed)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/bin/wp-cobacoba"
[ -x "$BIN" ] || (cd "$ROOT/engine" && go build -ldflags="-s -w" -o "$BIN" .)
cd "$ROOT"
exec "$BIN"
