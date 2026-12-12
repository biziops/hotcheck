#!/bin/sh
set -eu
cd "$(dirname "$0")"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
lean -DwarningAsError=true --run Reuse.lean > "$tmp" || { cat "$tmp" >&2; exit 1; }
if [ "${1:-}" = --write ]; then
  cp "$tmp" ../planner/reuse.bin
fi
cmp "$tmp" ../planner/reuse.bin
