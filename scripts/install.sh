#!/usr/bin/env sh
set -eu

ROOT="${IDE_SEC_ROOT:-$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)}"
OUT="${1:-$ROOT/scan-report.json}"

node "$ROOT/bin/ide-sec.js" scan --all --out "$OUT"
printf '%s\n' "Scan report written to $OUT"
printf '%s\n' "Open the dashboard with: node $ROOT/bin/ide-sec.js dashboard"
