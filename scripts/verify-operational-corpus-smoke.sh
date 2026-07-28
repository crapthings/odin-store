#!/bin/sh
set -eu

lab_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
workspace=$(mktemp -d /private/tmp/odin-store-operational-corpus-smoke-XXXXXX)
trap 'rm -rf "$workspace"' EXIT INT TERM
corpus_binary="$workspace/odin-store-operational-corpus"
inspect_binary="$workspace/odin-store-inspect"
first_root="$workspace/first.odin-store"
second_root="$workspace/second.odin-store"

odin build "$lab_dir/cmd/odin-store-operational-corpus" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$corpus_binary"
odin build "$lab_dir/cmd/odin-store-inspect" \
  -collection:odin-rdf="$lab_dir/../odin-rdf" \
  -collection:odin-sparql="$lab_dir/../odin-sparql" \
  -out:"$inspect_binary"

"$corpus_binary" smoke "$first_root" > "$workspace/first.materialize.txt"
"$corpus_binary" smoke "$second_root" > "$workspace/second.materialize.txt"
"$inspect_binary" check "$first_root" > "$workspace/first.check.txt"
"$inspect_binary" check "$second_root" > "$workspace/second.check.txt"

for report in "$workspace/first.check.txt" "$workspace/second.check.txt"; do
  rg -qx 'verified=true' "$report"
  rg -qx 'generation= 1' "$report"
  rg -qx 'operational-ledger= true' "$report"
  rg -qx 'semantic terms=82 triples=105 memberships=105 evidence=15' "$report"
  rg -qx 'operational documents=5 locators=5 chunks=15 attempts=15 evidence-links=15 reviews=5' "$report"
done

rg '^(dataset|ledger|operational)-sha256=' "$workspace/first.check.txt" > "$workspace/first.digests.txt"
rg '^(dataset|ledger|operational)-sha256=' "$workspace/second.check.txt" > "$workspace/second.digests.txt"
cmp -s "$workspace/first.digests.txt" "$workspace/second.digests.txt"

for manifest in "$first_root.operational-corpus-manifest.json" "$second_root.operational-corpus-manifest.json"; do
	node -e 'JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8"))' "$manifest"
	  rg -qx '  "source_retention": "references-only",' "$manifest"
  rg -qx '  "q8_status": "excluded-no-normalization-contract",' "$manifest"
  rg -qx '  "expected_dataset_quads": 105,' "$manifest"
  rg -qx '  "expected_chunks": 15,' "$manifest"
  rg -qx '  "expected_attempts": 15,' "$manifest"
  rg -qx '  "expected_evidence_links": 15,' "$manifest"
  rg -qx '  "expected_reviews": 5,' "$manifest"
done

echo "operational corpus smoke passed: deterministic S6 admission/review corpus fresh-reopened twice"
