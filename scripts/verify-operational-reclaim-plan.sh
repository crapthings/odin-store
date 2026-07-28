#!/bin/sh
set -eu

lab_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
fixture_dir="$lab_dir/fixtures/incremental-evidence-ledger"
workspace=$(mktemp -d /private/tmp/odin-store-operational-reclaim-plan-XXXXXX)
trap 'rm -rf "$workspace"' EXIT INT TERM
fixture_binary="$workspace/odin-store-operational-fixture"
plan_binary="$workspace/odin-store-reclaim-plan"
store_root="$workspace/incremental-evidence.odin-store"
zero_output="$workspace/keep-zero.txt"
two_output="$workspace/keep-two.txt"

odin build "$lab_dir/cmd/odin-store-operational-fixture" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$fixture_binary"
odin build "$lab_dir/cmd/odin-store-reclaim-plan" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$plan_binary"

"$fixture_binary" "$store_root" "$fixture_dir" >/dev/null
before=$("$fixture_binary" status "$store_root")
"$plan_binary" "$store_root" 0 > "$zero_output"
"$plan_binary" "$store_root" 2 > "$two_output"
after=$("$fixture_binary" status "$store_root")
test "$after" = "$before"

rg -qx 'verified=true' "$zero_output"
rg -qx 'mode=dry-run-reclaim-plan' "$zero_output"
rg -qx 'writer-lock-held=true' "$zero_output"
rg -qx 'selected-generation= 4' "$zero_output"
rg -qx 'retain-previous-generations= 0' "$zero_output"
rg -qx 'retained-closures= 1' "$zero_output"
rg -qx 'retained-extents= 8' "$zero_output"
rg -x 'retained generation=4 manifest=[0-9a-f]{32} semantic=1 projections=4 operational=1 indexes=2' "$zero_output" >/dev/null
rg -qx 'reclaim-allowed= false' "$zero_output"

rg -qx 'retain-previous-generations= 2' "$two_output"
rg -qx 'retained-closures= 3' "$two_output"
rg -qx 'retained-extents= 24' "$two_output"
rg -x 'retained generation=4 manifest=[0-9a-f]{32} semantic=1 projections=4 operational=1 indexes=2' "$two_output" >/dev/null
rg -x 'retained generation=3 manifest=[0-9a-f]{32} semantic=1 projections=4 operational=1 indexes=2' "$two_output" >/dev/null
rg -x 'retained generation=2 manifest=[0-9a-f]{32} semantic=1 projections=4 operational=1 indexes=2' "$two_output" >/dev/null
rg -qx 'reclaim-allowed= false' "$two_output"

echo "operational reclaim plan passed: explicit retention ancestry was inventoried under writer lock without mutating the Store"
