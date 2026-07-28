#!/bin/sh
set -eu

lab_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
fixture_dir="$lab_dir/fixtures/incremental-evidence-ledger"
workspace=$(mktemp -d /private/tmp/odin-store-operational-backup-XXXXXX)
trap 'rm -rf "$workspace"' EXIT INT TERM
fixture_binary="$workspace/odin-store-operational-fixture"
backup_binary="$workspace/odin-store-backup"
inspect_binary="$workspace/odin-store-inspect"
source_root="$workspace/source.odin-store"
backup_root="$workspace/backup.odin-store"
backup_output="$workspace/backup.txt"
check_output="$workspace/check.txt"

odin build "$lab_dir/cmd/odin-store-operational-fixture" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$fixture_binary"
odin build "$lab_dir/cmd/odin-store-backup" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$backup_binary"
odin build "$lab_dir/cmd/odin-store-inspect" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$inspect_binary"

"$fixture_binary" "$source_root" "$fixture_dir" >/dev/null
expected=$("$fixture_binary" status "$source_root")
"$backup_binary" "$source_root" "$backup_root" > "$backup_output"
reopened=$("$fixture_binary" status "$backup_root")
test "$reopened" = "$expected"
"$inspect_binary" check "$backup_root" > "$check_output"

rg -qx 'verified=true' "$backup_output"
rg -qx 'generation= 4' "$backup_output"
rg -qx 'files= 13' "$backup_output"
rg -qx 'verified=true' "$check_output"
rg -qx 'selected-head= HEAD.A' "$check_output"
rg -qx 'generation= 4' "$check_output"
rg -qx 'extents semantic=1 projections=4 operational=1 indexes=2' "$check_output"
rg -qx 'operational-indexes q6=1 q7=1' "$check_output"

echo "operational backup passed: one snapshot-pinned S6 manifest closure copied, hash-checked, and fresh-open verified"
