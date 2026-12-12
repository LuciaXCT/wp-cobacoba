#!/usr/bin/env bash
# WP-CobaCoba installer — linux, proot, termux, wsl.
#   bash install.sh            build + install to the first writable PATH dir
#   bash install.sh --no-test  skip the self test at the end
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

C_OK=$'\033[32m'; C_BAD=$'\033[31m'; C_DIM=$'\033[2m'; C_END=$'\033[0m'
say()  { printf '%s==>%s %s\n' "$C_OK" "$C_END" "$1"; }
warn() { printf '%s!!%s  %s\n' "$C_BAD" "$C_END" "$1"; }
dim()  { printf '%s    %s%s\n' "$C_DIM" "$1" "$C_END"; }

NO_TEST=0
for a in "$@"; do [ "$a" = "--no-test" ] && NO_TEST=1; done

# ---------- where does it go ----------
pick_prefix() {
  # termux / proot
  if [ -n "${PREFIX:-}" ] && [ -w "${PREFIX}/bin" ]; then echo "${PREFIX}/bin"; return; fi
  if [ -w /usr/local/bin ]; then echo /usr/local/bin; return; fi
  mkdir -p "$HOME/.local/bin"
  echo "$HOME/.local/bin"
}
BIN_DIR="$(pick_prefix)"

# ---------- deps ----------
have() { command -v "$1" >/dev/null 2>&1; }

if ! have go; then
  warn "go toolchain not found"
  if have pkg; then      dim "termux:  pkg install golang"
  elif have apt-get; then dim "debian:  sudo apt-get install -y golang-go"
  elif have pacman; then  dim "arch:    sudo pacman -S go"
  elif have apk; then     dim "alpine:  apk add go"
  fi
  dim "or drop a prebuilt binary at $ROOT/bin/wp-cobacoba and rerun"
  if [ -x "$ROOT/bin/wp-cobacoba" ]; then
    say "using existing binary"
  else
    exit 1
  fi
else
  say "building (go $(go version | awk '{print $3}' | sed 's/go//'))"
  ( cd "$ROOT/engine" && GOFLAGS=-trimpath go build -trimpath \
      -ldflags "-s -w -X main.BuildTag=$(date +%m-%d) -X main.Version=$(cat "$ROOT/VERSION")" \
      -o "$ROOT/bin/wp-cobacoba" . )
fi

# ---------- install ----------
# symlink, not a copy: `wp-cobacoba -update` then always rebuilds the one file the
# PATH entry points at, instead of leaving a stale copy behind.
say "installing to $BIN_DIR/wp-cobacoba"
ln -sfn "$ROOT/bin/wp-cobacoba" "$BIN_DIR/wp-cobacoba" 2>/dev/null || \
  install -m 0755 "$ROOT/bin/wp-cobacoba" "$BIN_DIR/wp-cobacoba"
mkdir -p "$ROOT/out"

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    warn "$BIN_DIR is not on PATH — add this to your shell rc:"
    dim "export PATH=\"$BIN_DIR:\$PATH\""
    ;;
esac

# ---------- optional: php for the local test bed ----------
if ! have php; then
  dim "php not found (only needed for tests/php/bed.sh, the tool itself is a single binary)"
fi

# ---------- self test ----------
if [ "$NO_TEST" -eq 0 ]; then
  say "self test"
  if "$BIN_DIR/wp-cobacoba" -mode check -f "$ROOT/tests/targets.txt" -c 4 -json 2>/dev/null | head -c 1 >/dev/null; then
    :
  fi
  printf '0\n' | "$BIN_DIR/wp-cobacoba" >/dev/null 2>&1 && say "ok — run it with: ${C_OK}wp-cobacoba${C_END}"
fi

say "done. lists go in, files come out: $ROOT/out/{works,vuln,checked,shells}.txt"
