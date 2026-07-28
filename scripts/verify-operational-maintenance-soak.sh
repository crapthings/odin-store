#!/bin/sh
set -eu

lab_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
fixture_dir="$lab_dir/fixtures/incremental-evidence-ledger"
workspace=$(mktemp -d /private/tmp/odin-store-operational-maintenance-soak-XXXXXX)
trap 'rm -rf "$workspace"' EXIT INT TERM
fixture_binary="$workspace/odin-store-operational-fixture"
reclaim_binary="$workspace/odin-store-reclaim"
backup_binary="$workspace/odin-store-backup"
restore_binary="$workspace/odin-store-restore"
inspect_binary="$workspace/odin-store-inspect"
round=1
rounds=10

odin build "$lab_dir/cmd/odin-store-operational-fixture" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$fixture_binary"
odin build "$lab_dir/cmd/odin-store-reclaim" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$reclaim_binary"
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

while [ "$round" -le "$rounds" ]; do
  source_root="$workspace/source-$round.odin-store"
  backup_root="$workspace/backup-$round.odin-store"
  candidate_root="$workspace/candidate-$round.odin-store"
  "$fixture_binary" "$source_root" "$fixture_dir" >/dev/null
  expected=$("$fixture_binary" status "$source_root")
  "$reclaim_binary" "$source_root" 0 >/dev/null
  reclaimed=$("$fixture_binary" status "$source_root")
  test "$reclaimed" = "$expected"
  "$inspect_binary" check "$source_root" >/dev/null
  "$backup_binary" "$source_root" "$backup_root" >/dev/null
  "$restore_binary" "$backup_root" "$candidate_root" >/dev/null
  restored=$("$fixture_binary" status "$candidate_root")
  test "$restored" = "$expected"
  "$inspect_binary" check "$candidate_root" >/dev/null
  round=$((round + 1))
done

echo "operational maintenance soak passed: $rounds fixture/reclaim/backup/restore/fresh-check rounds retained identical S6 status"
