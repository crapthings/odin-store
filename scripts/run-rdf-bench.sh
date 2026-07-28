#!/bin/sh
set -eu

# Materialize the deterministic authored C1 (or small smoke) corpus outside
# Git, then emit raw fresh and warm Q1–Q5 samples. No summary statistic is
# computed here: retaining every JSON line prevents a convenient average from
# hiding a regression or an invalid result count.

usage() {
  echo "usage: $0 <smoke|c1> OUTPUT_DIRECTORY [fresh-repetitions] [warm-repetitions]" >&2
  echo "  smoke: 200 documents / 4,200 RDF quads; c1: 10,000 / 1,030,000" >&2
}

if [ "$#" -lt 2 ] || [ "$#" -gt 4 ]; then
  usage
  exit 2
fi

profile=$1
output_directory=$2
fresh_repetitions=${3:-5}
warm_repetitions=${4:-20}

case "$profile" in
  smoke)
    document_index=100
    chunks_per_document=3
    label_cardinality=64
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

mkdir -p "$output_directory"
store_root="$output_directory/$profile.odin-store"
if [ -e "$store_root" ] || [ -e "$store_root.corpus-manifest.json" ]; then
  echo "refusing to overwrite existing corpus: $store_root" >&2
  exit 1
fi

lab_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
workspace=$(mktemp -d /private/tmp/odin-store-rdf-bench-XXXXXX)
trap 'rm -rf "$workspace"' EXIT INT TERM
corpus_binary="$workspace/odin-store-corpus"
bench_binary="$workspace/odin-store-rdf-bench"
measure_binary="$workspace/odin-store-rdf-measure"

odin build "$lab_dir/cmd/odin-store-corpus" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -o:speed \
  -out:"$corpus_binary"
odin build "$lab_dir/cmd/odin-store-rdf-bench" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -o:speed \
  -out:"$bench_binary"
odin build "$lab_dir/cmd/odin-store-rdf-measure" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -o:speed \
  -out:"$measure_binary"

"$corpus_binary" "$profile" "$store_root" | tee "$output_directory/materialization.txt"
"$measure_binary" "$store_root" > "$output_directory/storage-denominator.json"
store_apparent_bytes=$(find "$store_root" -type f -exec wc -c {} + | awk 'END { print $1 }')
store_allocated_bytes=$(du -sk "$store_root" | awk '{ print $1 * 1024 }')
"$bench_binary" compare "$store_root" "$document_index" "$chunks_per_document" "$label_cardinality" > "$output_directory/sparql-differential.jsonl"

fresh_output="$output_directory/fresh.jsonl"
warm_output="$output_directory/warm.jsonl"
: > "$fresh_output"
: > "$warm_output"

# Every fresh sample is a new process and includes reopen + verification +
# Snapshot clone + one custom_view scan. Keep query ids in their raw order.
run=1
while [ "$run" -le "$fresh_repetitions" ]; do
  for query_id in q1 q2 q3 q4 q5; do
    "$bench_binary" once "$store_root" "$query_id" "$document_index" "$chunks_per_document" "$label_cardinality" >> "$fresh_output"
  done
  run=$((run + 1))
done

# Warm samples share precisely one verified Snapshot and custom_view per run.
"$bench_binary" warm "$store_root" "$document_index" "$chunks_per_document" "$label_cardinality" "$warm_repetitions" > "$warm_output"

printf '{\n  "profile": "%s",\n  "store_root": "%s",\n  "probe_document": %s,\n  "chunks_per_document": %s,\n  "label_cardinality": %s,\n  "fresh_repetitions": %s,\n  "warm_repetitions": %s,\n  "store_apparent_bytes": %s,\n  "store_allocated_bytes": %s,\n  "fresh_timing": "fresh process: open + verified snapshot + custom_view + scan",\n  "warm_timing": "one verified snapshot/custom_view, scan only"\n}\n' \
  "$profile" "$store_root" "$document_index" "$chunks_per_document" "$label_cardinality" "$fresh_repetitions" "$warm_repetitions" "$store_apparent_bytes" "$store_allocated_bytes" > "$output_directory/measurement-manifest.json"

echo "RDF scan samples written to: $output_directory"
echo "  corpus: $store_root.corpus-manifest.json"
echo "  fresh:  $fresh_output"
echo "  warm:   $warm_output"
echo "  storage denominator: $output_directory/storage-denominator.json"
echo "  SPARQL differential: $output_directory/sparql-differential.jsonl"
