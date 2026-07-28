#!/bin/sh
set -eu

lab_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
fixture_dir="$lab_dir/fixtures/incremental-evidence-ledger"
workspace=$(mktemp -d /private/tmp/odin-store-operational-reclaim-XXXXXX)
trap 'rm -rf "$workspace"' EXIT INT TERM
fixture_binary="$workspace/odin-store-operational-fixture"
reclaim_binary="$workspace/odin-store-reclaim"
inspect_binary="$workspace/odin-store-inspect"
normal_root="$workspace/normal.odin-store"
normal_output="$workspace/normal.txt"
retention_output="$workspace/retention.txt"

odin build "$lab_dir/cmd/odin-store-operational-fixture" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$fixture_binary"
odin build "$lab_dir/cmd/odin-store-reclaim" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$reclaim_binary"
odin build "$lab_dir/cmd/odin-store-inspect" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$inspect_binary"

"$fixture_binary" "$normal_root" "$fixture_dir" >/dev/null
expected=$("$fixture_binary" status "$normal_root")
"$reclaim_binary" "$normal_root" 0 > "$normal_output"
after_normal=$("$fixture_binary" status "$normal_root")
test "$after_normal" = "$expected"
"$inspect_binary" retention "$normal_root" > "$retention_output"

rg -qx 'verified=true' "$normal_output"
rg -qx 'generation= 4' "$normal_output"
rg -qx 'extent-candidates= [1-9][0-9]*' "$normal_output"
rg -qx 'manifest-candidates= [1-9][0-9]*' "$normal_output"
rg -qx 'extents-removed= [1-9][0-9]*' "$normal_output"
rg -qx 'manifests-removed= [1-9][0-9]*' "$normal_output"
rg -qx 'unknown-entries-skipped= 0' "$normal_output"
rg -qx 'unreferenced-extents candidates=0 bytes=0' "$retention_output"
rg -qx 'manifests entries=1 unreferenced-candidates=0 unreferenced-bytes=0' "$retention_output"
rg -qx 'reclaim-allowed= false' "$retention_output"

points='s7-before-reclaim-delete s7-after-reclaim-delete s7-after-reclaim-directory-sync'
for point in $points; do
  root="$workspace/$point.odin-store"
  "$fixture_binary" "$root" "$fixture_dir" >/dev/null
  before=$("$fixture_binary" status "$root")
  set +e
  "$reclaim_binary" crash "$point" "$root" 0 >/dev/null 2>&1
  exit_code=$?
  set -e
  test "$exit_code" -eq 86
  recovered=$("$fixture_binary" status "$root")
  test "$recovered" = "$before"
  "$inspect_binary" check "$root" >/dev/null
done

faults='s7-reclaim-remove-failure s7-reclaim-directory-sync-failure'
for fault in $faults; do
  root="$workspace/$fault.odin-store"
  "$fixture_binary" "$root" "$fixture_dir" >/dev/null
  before=$("$fixture_binary" status "$root")
  set +e
  "$reclaim_binary" fault "$fault" "$root" 0 >/dev/null 2>&1
  exit_code=$?
  set -e
  test "$exit_code" -eq 1
  recovered=$("$fixture_binary" status "$root")
  test "$recovered" = "$before"
  "$inspect_binary" check "$root" >/dev/null
  "$reclaim_binary" "$root" 0 >/dev/null
  completed=$("$fixture_binary" status "$root")
  test "$completed" = "$before"
done

echo "operational reclaim passed: explicit unretained closure files removed; crash and injected remove/sync failures preserved the verified S6 snapshot"
