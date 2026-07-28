#!/bin/sh
set -eu

lab_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
fixture_dir="$lab_dir/fixtures/incremental-evidence-ledger"
workspace=$(mktemp -d /private/tmp/odin-store-operational-retention-XXXXXX)
trap 'rm -rf "$workspace"' EXIT INT TERM
fixture_binary="$workspace/odin-store-operational-fixture"
inspect_binary="$workspace/odin-store-inspect"
store_root="$workspace/incremental-evidence.odin-store"
retention_output="$workspace/retention.txt"

odin build "$lab_dir/cmd/odin-store-operational-fixture" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$fixture_binary"
odin build "$lab_dir/cmd/odin-store-inspect" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$inspect_binary"

"$fixture_binary" "$store_root" "$fixture_dir" >/dev/null
before=$("$fixture_binary" status "$store_root")
"$inspect_binary" retention "$store_root" > "$retention_output"
after=$("$fixture_binary" status "$store_root")
test "$after" = "$before"

rg -qx 'verified=true' "$retention_output"
rg -qx 'mode=dry-run-retention' "$retention_output"
rg -qx 'selected-generation= 4' "$retention_output"
rg -qx 'local-snapshot-pins= 0' "$retention_output"
rg -qx 'pinned-closures= 0' "$retention_output"
rg -qx 'reachable files=[1-9][0-9]* bytes=[1-9][0-9]* extents=8 extent-bytes=[1-9][0-9]*' "$retention_output"
rg -qx 'unreferenced-extents candidates=[1-9][0-9]* bytes=[1-9][0-9]*' "$retention_output"
rg -qx 'manifests entries=[1-9][0-9]* unreferenced-candidates=[1-9][0-9]* unreferenced-bytes=[1-9][0-9]*' "$retention_output"
rg -qx 'staging entries=0 regular-bytes=0' "$retention_output"
rg -qx 'reclaim-allowed= false' "$retention_output"

echo "operational retention report passed: selected closure and unreachable candidates observed without mutating the Store"
