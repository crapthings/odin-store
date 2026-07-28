#!/bin/sh
set -eu

lab_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
fixture_dir="$lab_dir/fixtures/incremental-evidence-ledger"
workspace=$(mktemp -d /private/tmp/odin-store-s6-crash-matrix-XXXXXX)
trap 'rm -rf "$workspace"' EXIT INT TERM
binary="$workspace/odin-store-operational-fixture"

test -f "$fixture_dir/documents/policy-v1.txt"
test -f "$fixture_dir/documents/policy-v2.txt"

odin build "$lab_dir/cmd/odin-store-operational-fixture" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$binary"

old_root="$workspace/expected-old.odin-store"
"$binary" bootstrap "$old_root"
expected_old=$("$binary" status "$old_root")

new_root="$workspace/expected-new.odin-store"
"$binary" bootstrap "$new_root"
"$binary" w1 "$new_root" "$fixture_dir" >/dev/null
expected_new=$("$binary" status "$new_root")

points='s6-after-content-blob-staged s6-after-ledger-prepared s6-after-quad-and-index-staged s6-after-commit-record-durable'

for point in $points; do
  root="$workspace/$point.odin-store"
  "$binary" bootstrap "$root"
  set +e
  "$binary" crash-w1 "$point" "$root" "$fixture_dir" >/dev/null 2>&1
  exit_code=$?
  set -e
  test "$exit_code" -eq 86
  recovered=$("$binary" status "$root")
  case "$point" in
    s6-after-commit-record-durable)
      test "$recovered" = "$expected_new"
      ;;
    *)
      test "$recovered" = "$expected_old"
      ;;
  esac
done

echo "incremental evidence ledger crash matrix passed: 4 W8 phases; old-only before Head, full-new after durable Head"
