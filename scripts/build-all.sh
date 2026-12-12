#!/usr/bin/env bash
# cross-compile every release target locally (same set the workflow builds)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VER="$(cat "$ROOT/VERSION")"
SHA="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo dev)"
OUT="$ROOT/dist"
mkdir -p "$OUT"
cd "$ROOT/engine"

build() { # os arch arm suffix
  local os="$1" arch="$2" arm="$3" suf="$4"
  local stage="$OUT/stage-$suf"
  rm -rf "$stage"; mkdir -p "$stage/assets/payloads"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" GOARM="$arm" \
    go build -trimpath -ldflags "-s -w -X main.Version=$VER -X main.BuildTag=$SHA" \
    -o "$stage/wp-cobacoba" .
  cp -f "$ROOT/README.md" "$ROOT/LICENSE" "$stage/" 2>/dev/null || true
  cp -f "$ROOT"/assets/payloads/* "$stage/assets/payloads/" 2>/dev/null || true
  ( cd "$stage" && tar -czf "$OUT/wp-cobacoba-$suf.tar.gz" . )
  ( cd "$OUT" && sha256sum "wp-cobacoba-$suf.tar.gz" > "wp-cobacoba-$suf.tar.gz.sha256" )
  printf '  %-16s %s\n' "$suf" "$(stat -c%s "$OUT/stage-$suf/wp-cobacoba") bytes"
}

# old flat files from earlier runs
rm -f "$OUT"/wp-cobacoba-linux-* "$OUT"/wp-cobacoba-macos-* 2>/dev/null || true

build linux  amd64 "" linux-amd64
build linux  arm64 "" linux-arm64
build linux  arm   7  linux-armv7
build darwin amd64 "" macos-amd64
build darwin arm64 "" macos-arm64
echo "dist/ ready ($VER)"
