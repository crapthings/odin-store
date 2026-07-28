#!/bin/sh
set -eu

lab_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
fixture_dir="$lab_dir/fixtures/incremental-evidence-ledger"
workspace=$(mktemp -d /private/tmp/odin-store-operational-restore-XXXXXX)
trap 'rm -rf "$workspace"' EXIT INT TERM
fixture_binary="$workspace/odin-store-operational-fixture"
backup_binary="$workspace/odin-store-backup"
restore_binary="$workspace/odin-store-restore"
inspect_binary="$workspace/odin-store-inspect"
source_root="$workspace/source.odin-store"
backup_root="$workspace/backup.odin-store"
candidate_root="$workspace/candidate.odin-store"
live_root="$workspace/live.odin-store"
restore_output="$workspace/restore.txt"
check_output="$workspace/check.txt"

odin build "$lab_dir/cmd/odin-store-operational-fixture" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$fixture_binary"
odin build "$lab_dir/cmd/odin-store-backup" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$backup_binary"
odin build "$lab_dir/cmd/odin-store-restore" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$restore_binary"
odin build "$lab_dir/cmd/odin-store-inspect" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$inspect_binary"

"$fixture_binary" "$source_root" "$fixture_dir" >/dev/null
expected=$("$fixture_binary" status "$source_root")
"$backup_binary" "$source_root" "$backup_root" >/dev/null
"$restore_binary" "$backup_root" "$candidate_root" > "$restore_output"
reopened=$("$fixture_binary" status "$candidate_root")
test "$reopened" = "$expected"
"$inspect_binary" check "$candidate_root" > "$check_output"

rg -qx 'verified=true' "$restore_output"
rg -qx 'candidate-ready=true' "$restore_output"
rg -qx 'generation= 4' "$restore_output"
rg -qx 'activation=operator-required' "$restore_output"
rg -qx 'verified=true' "$check_output"
rg -qx 'generation= 4' "$check_output"
rg -qx 'operational documents=2 locators=3 chunks=4 attempts=2 evidence-links=2 reviews=1' "$check_output"

"$fixture_binary" bootstrap "$live_root"
before_live=$("$fixture_binary" status "$live_root")
set +e
"$restore_binary" "$backup_root" "$live_root" >/dev/null 2>&1
exit_code=$?
set -e
test "$exit_code" -eq 1
after_live=$("$fixture_binary" status "$live_root")
test "$after_live" = "$before_live"

echo "operational restore passed: W1–W8 closure restored into a verified candidate without overwriting a live Store"
