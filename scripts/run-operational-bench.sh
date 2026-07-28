#!/bin/sh
set -eu

# Materialize the S6-aware deterministic corpus outside Git, then retain raw
# fresh/warm Q1–Q7 samples.  It intentionally does not aggregate to a single
# score: P6 needs every result count and latency before deciding whether a C1
# or R1 result says anything useful.

usage() {
  echo "usage: $0 <smoke|c1> OUTPUT_DIRECTORY [fresh-repetitions] [warm-repetitions]" >&2
  echo "  smoke: 5 documents / 105 RDF quads; c1: 10,000 / 1,030,000" >&2
}

if [ "$#" -lt 2 ] || [ "$#" -gt 4 ]; then
  usage
  exit 2
fi

profile=$1
output_directory=$2
fresh_repetitions=${3:-10}
warm_repetitions=${4:-10}

case "$profile" in
  smoke)
    document_index=2
    chunks_per_document=3
    label_cardinality=8
    ;;
  c1)
    document_index=5000
    chunks_per_document=10
    label_cardinality=1024
    ;;
  *)
    usage
    exit 2
    ;;
esac

case "$fresh_repetitions:$warm_repetitions" in
  *[!0-9:]* | 0:* | *:0)
    echo "repetitions must be positive integers" >&2
    exit 2
    ;;
esac

if [ -e "$output_directory" ]; then
  echo "refusing to overwrite existing output directory: $output_directory" >&2
  exit 1
fi
mkdir "$output_directory"
store_root="$output_directory/$profile.odin-store"

lab_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
workspace=$(mktemp -d /private/tmp/odin-store-operational-bench-XXXXXX)
trap 'rm -rf "$workspace"' EXIT INT TERM
corpus_binary="$workspace/odin-store-operational-corpus"
rdf_bench_binary="$workspace/odin-store-rdf-bench"
operational_bench_binary="$workspace/odin-store-operational-bench"
measure_binary="$workspace/odin-store-rdf-measure"
inspect_binary="$workspace/odin-store-inspect"

odin build "$lab_dir/cmd/odin-store-operational-corpus" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -o:speed \
  -out:"$corpus_binary"
odin build "$lab_dir/cmd/odin-store-rdf-bench" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -o:speed \
  -out:"$rdf_bench_binary"
odin build "$lab_dir/cmd/odin-store-operational-bench" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -o:speed \
  -out:"$operational_bench_binary"
odin build "$lab_dir/cmd/odin-store-rdf-measure" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -o:speed \
  -out:"$measure_binary"
odin build "$lab_dir/cmd/odin-store-inspect" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -o:speed \
  -out:"$inspect_binary"

"$corpus_binary" "$profile" "$store_root" > "$output_directory/materialization.txt"
"$inspect_binary" check "$store_root" > "$output_directory/operational-check.txt"
"$measure_binary" "$store_root" > "$output_directory/storage-denominator.json"
"$rdf_bench_binary" compare "$store_root" "$document_index" "$chunks_per_document" "$label_cardinality" > "$output_directory/sparql-differential-q1-q5.jsonl"

# Keep the actual machine evidence with raw numbers. This record describes the
# host that produced this run; it does not silently promote it to the protocol
# baseline or assert an unobserved storage-medium property.
{
  echo 'odin-store operational benchmark environment'
  echo 'compiler_flags=-o:speed'
  echo 'compression=disabled'
  echo 'encryption=disabled'
  echo 'storage_medium=not-asserted; inspect filesystem/device record below'
  echo '--- odin ---'
  odin version
  echo '--- uname ---'
  uname -a
  echo '--- operating system ---'
  sw_vers
  echo '--- cpu / ram ---'
  echo 'hw.model:'
  sysctl -n hw.model 2>&1 || true
  echo 'hw.ncpu:'
  sysctl -n hw.ncpu 2>&1 || true
  echo 'hw.memsize:'
  sysctl -n hw.memsize 2>&1 || true
  echo '--- filesystem ---'
  stat -f 'type=%T block_size=%k' "$store_root"
  df -h "$store_root"
} > "$output_directory/environment.txt"

fresh_output="$output_directory/fresh.jsonl"
warm_output="$output_directory/warm.jsonl"
: > "$fresh_output"
: > "$warm_output"

# Every fresh sample is a distinct process. Q1–Q5 include verified open,
# Snapshot clone, custom_view construction and scan. Q6 does the same through
# the persisted document index. Q7 also resolves its opaque chunk-ID probe via
# Q6 before timing the exact retry lookup; that setup is explicit in the
# measurement manifest below.
run=1
while [ "$run" -le "$fresh_repetitions" ]; do
  for query_id in q1 q2 q3 q4 q5; do
    "$rdf_bench_binary" once "$store_root" "$query_id" "$document_index" "$chunks_per_document" "$label_cardinality" >> "$fresh_output"
  done
  "$operational_bench_binary" once "$store_root" q6 "$document_index" >> "$fresh_output"
  "$operational_bench_binary" once "$store_root" q7 "$document_index" >> "$fresh_output"
  run=$((run + 1))
done

# Warm Q1–Q5 share one verified Snapshot/custom_view. Warm Q6/Q7 share one
# verified Snapshot; the Q7 chunk-ID probe resolves once before all samples.
"$rdf_bench_binary" warm "$store_root" "$document_index" "$chunks_per_document" "$label_cardinality" "$warm_repetitions" >> "$warm_output"
"$operational_bench_binary" warm "$store_root" "$document_index" "$warm_repetitions" >> "$warm_output"

if [ "$profile" = smoke ]; then
  rg -qx 'semantic terms=82 triples=105 memberships=105 evidence=15' "$output_directory/operational-check.txt"
  rg -qx 'operational documents=5 locators=5 chunks=15 attempts=15 evidence-links=15 reviews=5' "$output_directory/operational-check.txt"
  rg -q '"query_id":"q6".*"result_count":3}' "$fresh_output"
  rg -q '"query_id":"q7".*"result_count":1}' "$fresh_output"
fi

store_apparent_bytes=$(find "$store_root" -type f -exec wc -c {} + | awk 'END { print $1 }')
store_allocated_bytes=$(du -sk "$store_root" | awk '{ print $1 * 1024 }')
printf '{\n  "profile": "%s",\n  "store_root": "%s",\n  "probe_document": %s,\n  "chunks_per_document": %s,\n  "label_cardinality": %s,\n  "fresh_repetitions": %s,\n  "warm_repetitions": %s,\n  "store_apparent_bytes": %s,\n  "store_allocated_bytes": %s,\n  "fresh_q1_q5_timing": "fresh process: open + verified snapshot + custom_view + scan",\n  "fresh_q6_timing": "fresh process: open + verified snapshot + Q6 document-index scan",\n  "fresh_q7_timing": "fresh process: open + verified snapshot + Q6 opaque-chunk probe + Q7 exact retry lookup",\n  "warm_q1_q5_timing": "one verified snapshot/custom_view, scan only",\n  "warm_q6_q7_timing": "one verified snapshot; Q7 probe resolved before timed samples"\n}\n' \
  "$profile" "$store_root" "$document_index" "$chunks_per_document" "$label_cardinality" "$fresh_repetitions" "$warm_repetitions" "$store_apparent_bytes" "$store_allocated_bytes" > "$output_directory/measurement-manifest.json"

echo "operational raw measurements written to: $output_directory"
echo "  corpus:  $store_root.operational-corpus-manifest.json"
echo "  check:   $output_directory/operational-check.txt"
echo "  fresh:   $fresh_output"
echo "  warm:    $warm_output"
echo "  storage: $output_directory/storage-denominator.json"
echo "  environment: $output_directory/environment.txt"
echo "  Q1-Q5 custom_view differential: $output_directory/sparql-differential-q1-q5.jsonl"
