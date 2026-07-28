#!/bin/sh
set -eu

# Retain raw bounded one-document durable-commit samples. Each sample receives
# a new Store so it begins from the same S6 bootstrap; the native command closes
# it and independently fresh-reopens/verifies the complete closure afterward.

usage() {
  echo "usage: $0 OUTPUT_DIRECTORY [samples]" >&2
  echo "  workload: one document, 100 chunks, 20 candidate quads/chunk, 2,003 active RDF quads" >&2
}

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  usage
  exit 2
fi

output_directory=$1
samples=${2:-100}
case "$samples" in
  *[!0-9]* | 0)
    echo "samples must be a positive integer" >&2
    exit 2
    ;;
esac

if [ -e "$output_directory" ]; then
  echo "refusing to overwrite existing output directory: $output_directory" >&2
  exit 1
fi
mkdir "$output_directory"

lab_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
workspace=$(mktemp -d /private/tmp/odin-store-operational-commit-bench-XXXXXX)
trap 'rm -rf "$workspace"' EXIT INT TERM
bench_binary="$workspace/odin-store-operational-commit-bench"
raw_output="$output_directory/commit-samples.jsonl"

odin build "$lab_dir/cmd/odin-store-operational-commit-bench" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -o:speed \
  -out:"$bench_binary"

: > "$raw_output"
sample=0
while [ "$sample" -lt "$samples" ]; do
  store_root="$workspace/sample-$sample.odin-store"
  "$bench_binary" "$store_root" "$sample" 100 20 1024 >> "$raw_output"
  sample=$((sample + 1))
done

line_count=$(wc -l < "$raw_output" | tr -d ' ')
if [ "$line_count" != "$samples" ]; then
  echo "expected $samples raw commit samples, found $line_count" >&2
  exit 1
fi
rg -vx '.*"result_quads":2003,"result_chunks":100,"generation":1,"fresh_reopen_verified":true,.*' "$raw_output" && exit 1 || true

printf '{\n  "samples": %s,\n  "documents_per_commit": 1,\n  "chunks_per_document": 100,\n  "quads_per_chunk": 20,\n  "expected_dataset_quads": 2003,\n  "label_cardinality": 1024,\n  "timing": "begin operational transaction through document/chunk/attempt/evidence/review admission and durable commit; bootstrap and post-timing fresh reopen excluded",\n  "fresh_reopen": "every raw sample independently closes and verifies the selected closure before emitting JSON",\n  "aggregation": "none; calculate median/p95/p99 from commit-samples.jsonl without discarding result counts"\n}\n' \
  "$samples" > "$output_directory/commit-measurement-manifest.json"

echo "operational commit samples written to: $raw_output"
echo "  every sample: 100 chunks / 2,003 quads / independently fresh-reopened"
