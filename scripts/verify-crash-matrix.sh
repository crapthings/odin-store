#!/bin/sh
set -eu

lab_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
workspace=$(mktemp -d /private/tmp/odin-store-crash-matrix-XXXXXX)
trap 'rm -rf "$workspace"' EXIT INT TERM
binary="$workspace/odin-store-native"

odin build "$lab_dir/cmd/odin-store-native" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$binary"

points='extent-before-write extent-after-write extent-after-file-sync extent-after-rename extent-after-directory-sync projection-before-write projection-after-write projection-after-file-sync projection-after-rename projection-after-directory-sync manifest-before-write manifest-after-write manifest-after-file-sync manifest-after-rename manifest-after-directory-sync head-before-write head-after-write head-after-file-sync head-after-rename head-after-directory-sync'

old_root="$workspace/expected-old.odin-store"
"$binary" init "$old_root" >/dev/null
"$binary" assert-demo "$old_root" >/dev/null
expected_old=$("$binary" status "$old_root")

new_root="$workspace/expected-new.odin-store"
"$binary" init "$new_root" >/dev/null
"$binary" assert-demo "$new_root" >/dev/null
"$binary" retract-demo "$new_root" >/dev/null
expected_new=$("$binary" status "$new_root")

for point in $points; do
  root="$workspace/$point.odin-store"
  "$binary" init "$root" >/dev/null
  "$binary" assert-demo "$root" >/dev/null
  set +e
  "$binary" crash-retract "$point" "$root" >/dev/null 2>&1
  status=$?
  set -e
  test "$status" -eq 86
  recovered=$("$binary" status "$root")
  case "$point" in
    head-after-rename)
      case "$recovered" in
        "$expected_old"|"$expected_new") ;;
        *) echo "unexpected recovery result at $point: $recovered" >&2; exit 1 ;;
      esac ;;
    head-after-directory-sync)
      test "$recovered" = "$expected_new" ;;
    *)
      test "$recovered" = "$expected_old" ;;
  esac
done

echo "crash matrix passed: 20 publish points, every reopen matched its permitted S2-proven semantic digest pair"
