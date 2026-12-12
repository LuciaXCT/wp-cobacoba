#!/usr/bin/env bash
# WP-CobaCoba test bed control.
#   bash tests/php/bed.sh start     start the vulnerable php target on :8900
#   bash tests/php/bed.sh stop
#   bash tests/php/bed.sh reset     wipe state (users, uploaded shells, deface flag)
#   bash tests/php/bed.sh test      start + run every module against it + report
#   bash tests/php/bed.sh state     what the bed has been through
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BED="$ROOT/tests/php"
BIN="$ROOT/bin/wp-cobacoba"
PORT="${PORT:-8900}"
URL="http://127.0.0.1:$PORT"

start_bed() {
  fuser -k -n tcp "$PORT" >/dev/null 2>&1
  sleep 0.4
  ( cd "$ROOT" && setsid nohup php -S "127.0.0.1:$PORT" -t "$BED" "$BED/router.php" \
      > /tmp/wp-cobacoba-bed.log 2>&1 & )
  for _ in $(seq 1 40); do
    if curl -s -o /dev/null "$URL/wp-json/"; then
      echo "bed up on $URL"
      return 0
    fi
    sleep 0.25
  done
  echo "bed did NOT start — see /tmp/wp-cobacoba-bed.log" >&2
  return 1
}

stop_bed() { fuser -k -n tcp "$PORT" >/dev/null 2>&1 && echo "bed stopped"; }

reset_bed() {
  rm -rf "$BED/state"/*
  mkdir -p "$BED/state"/{uploads,plugins,ccx,cache}
  echo "bed state wiped"
}

run_module() { # $1=menu number  $2=extra input lines
  printf '%s\n%s\n0\n' "$1" "$2" | timeout 90 "$BIN" 2>&1
}

test_all() {
  [ -x "$BIN" ] || { echo "build first: cd engine && go build -o ../bin/wp-cobacoba ." >&2; exit 1; }
  start_bed || exit 1
  reset_bed
  pass=0; fail=0
  check() { # $1=label $2=output
    if grep -qE "\[\+\] SHELL|logged in|\[VULN \]" <<<"$2"; then
      printf '  \033[32mPASS\033[0m  %s\n' "$1"; pass=$((pass+1))
    else
      printf '  \033[31mFAIL\033[0m  %s\n' "$1"
      sed -n '1,6p' <<<"$2" | sed 's/^/        /'
      fail=$((fail+1))
    fi
  }
  check "vuln scan finds all five"   "$(run_module 3 "$URL"$'\nn\n20')"
  check "CVE-2021-25094 tatsu"       "$(run_module 4 "$URL"$'\nn\n1\nid')"
  check "CVE-2024-27956 wp automatic" "$(run_module 5 "$URL"$'\nn\n1')"
  check "CCX 0day backdoor"          "$(run_module 6 "$URL"$'\nn\n1')"
  check "breeze cache sideload"      "$(run_module 7 "$URL"$'\nn\n1\n'"$URL/wp-content/plugins/breeze/readme.txt")"
  check "CVE-2026-4257 supsystic"    "$(run_module 8 "$URL"$'\nn\n1\nid\n'"$URL/contact/")"
  check "authenticated shell upload" "$(run_module 9 "$URL"$'\nadmin:Cobacoba2026!')"
  check "CVE-2026-1830 quick playground" "$(run_module 12 "$URL"$'\nn\n1\nid')"
  check "CVE-2026-1405 slider future"    "$(run_module 13 "$URL"$'\nn\n1\nid\n')"
  check "CVE-2025-7441 storychief"       "$(run_module 14 "$URL"$'\nn\n1\nid')"
  check "CVE-2026-85097 bricksforge"     "$(run_module 15 "$URL"$'\nn\n1\nid')"
  check "CVE-2026-143966 nik voice"      "$(run_module 16 "$URL"$'\nn\n1\nid')"
  echo
  printf 'pass=%d fail=%d\n' "$pass" "$fail"
  [ "$fail" -eq 0 ]
}

case "${1:-}" in
  start) start_bed ;;
  stop)  stop_bed ;;
  reset) reset_bed ;;
  state) curl -s "$URL/status"; echo ;;
  test)  test_all ;;
  *) sed -n '2,8p' "$0"; exit 1 ;;
esac
