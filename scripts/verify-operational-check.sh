#!/bin/sh
set -eu

lab_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
fixture_dir="$lab_dir/fixtures/incremental-evidence-ledger"
workspace=$(mktemp -d /private/tmp/odin-store-operational-check-XXXXXX)
trap 'rm -rf "$workspace"' EXIT INT TERM
fixture_binary="$workspace/odin-store-operational-fixture"
inspect_binary="$workspace/odin-store-inspect"
store_root="$workspace/incremental-evidence.odin-store"
check_output="$workspace/check.txt"

odin build "$lab_dir/cmd/odin-store-operational-fixture" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$fixture_binary"
odin build "$lab_dir/cmd/odin-store-inspect" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$inspect_binary"

"$fixture_binary" "$store_root" "$fixture_dir" >/dev/null
"$inspect_binary" check "$store_root" > "$check_output"

rg -qx 'verified=true' "$check_output"
rg -qx 'format=1\.0' "$check_output"
rg -qx 'generation= 4' "$check_output"
rg -qx 'operational-ledger= true' "$check_output"
rg -qx 'extents semantic=1 projections=4 operational=1 indexes=2' "$check_output"
rg -qx 'operational-indexes q6=1 q7=1' "$check_output"
rg -qx 'operational documents=2 locators=3 chunks=4 attempts=2 evidence-links=2 reviews=1' "$check_output"

echo "operational check passed: selected S6 Head reopened and independently verified before reporting its closure"
