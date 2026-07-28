#!/bin/sh
set -eu

lab_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
fixture_dir="$lab_dir/fixtures/incremental-evidence-ledger"
workspace=$(mktemp -d /private/tmp/odin-store-incremental-fixture-XXXXXX)
trap 'rm -rf "$workspace"' EXIT INT TERM
binary="$workspace/odin-store-operational-fixture"
store_root="$workspace/incremental-evidence.odin-store"

test -f "$fixture_dir/documents/policy-v1.txt"
test -f "$fixture_dir/documents/policy-v2.txt"

odin build "$lab_dir/cmd/odin-store-operational-fixture" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$binary"

"$binary" "$store_root" "$fixture_dir"
