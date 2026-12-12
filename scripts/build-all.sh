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
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" GOARM="$arm" \
    go build -trimpath -ldflags "-s -w -X main.Version=$VER -X main.BuildTag=$SHA" \
    -o "$OUT/wp-cobacoba-$suf" . 
  ( cd "$OUT" && tar -czf "wp-cobacoba-$suf.tar.gz" "wp-cobacoba-$suf" \
      && sha256sum "wp-cobacoba-$suf.tar.gz" > "wp-cobacoba-$suf.tar.gz.sha256" )
  printf '  %-16s %s\n' "$suf" "$(stat -c%s "$OUT/wp-cobacoba-$suf") bytes"
}

build linux  amd64 "" linux-amd64
build linux  arm64 "" linux-arm64
build linux  arm   7  linux-armv7
build darwin amd64 "" macos-amd64
build darwin arm64 "" macos-arm64
echo "dist/ ready ($VER)"
