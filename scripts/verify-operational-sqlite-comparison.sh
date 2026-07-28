#!/bin/sh
set -eu

lab_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
workspace=$(mktemp -d /private/tmp/odin-store-operational-sqlite-comparison-XXXXXX)
trap 'rm -rf "$workspace"' EXIT INT TERM
native_report="$workspace/qualification-report.json"
sqlite_manifest="$workspace/sqlite-c1.manifest.json"

node --input-type=module - "$native_report" "$sqlite_manifest" <<'NODE'
import { writeFileSync } from 'node:fs';

const query = (result_count) => ({ result_count, samples: 10, median_ms: 1, p95_ms: 2, p99_ms: 3 });
const queries = {
  q1: query(10), q2: query(3), q3: query(1), q4: query(100),
  q5: query(107), q6: query(10), q7: query(1),
};
const sqliteQuery = (result_count) => ({ result_count, median_ms: 1, p95_ms: 2, p99_ms: 3 });
const sqliteQueries = {
  q1: sqliteQuery(10), q2: sqliteQuery(3), q3: sqliteQuery(1), q4: sqliteQuery(100),
  q5: sqliteQuery(107), q6: sqliteQuery(1), q7: sqliteQuery(1), q8: sqliteQuery(98),
};
writeFileSync(process.argv[2], `${JSON.stringify({
  profile: 'c1', q8_status: 'excluded-no-normalization-contract',
  corpus: { documents: 10000, chunks: 100000, attempts: 100000, evidence_links: 100000, reviews: 10000, active_quads: 1030000, terms: 231277 },
  materialization: { commit_batch_documents: 10000, commits: 1, elapsed_ms: 10000, bulk_quads_per_second: 103000 },
  query_samples: { fresh: queries, warm: queries },
  storage: { canonical_nquads_bytes: 1000000, apparent_bytes: 2000000, allocated_bytes: 3000000 },
}, null, 2)}\n`);
writeFileSync(process.argv[3], `${JSON.stringify({
  lab: 'odin-store-lab', layout: 'c', committed_documents: 10000,
  config: { documents: 10000, chunks_per_document: 10, quads_per_chunk: 10, label_cardinality: 1024, generator_seed: 'odin-store-lab-v1', profile_version: 'skos-example-v1', extractor_config_sha256: 'fixture-config-v1' },
  row_counts: { term: 231278, document_version: 10000, chunk: 100000, extraction_attempt: 100000, quad: 1030000, normalized_label: 100000, review_decision: 10000 },
  import_seconds: 10, bulk_quads_per_second: 103000, database_bytes: 2000000,
  warm_queries: sqliteQueries, fresh_process_queries: sqliteQueries,
}, null, 2)}\n`);
NODE

report=$(node "$lab_dir/scripts/compare-operational-to-sqlite.mjs" "$native_report" "$sqlite_manifest")
node --input-type=module - "$report" <<'NODE'
import { readFileSync } from 'node:fs';
const report = JSON.parse(readFileSync(process.argv[2], 'utf8'));
if (report.logical_corpus.status !== 'matched') throw new Error('logical C1 match was not reported');
if (!report.logical_corpus.term_count_status.startsWith('matched after SQLite')) throw new Error('SQLite default-graph term convention was lost');
if (report.queries.q6.cardinality_status !== 'semantic-presence-matched; row-cardinality-not-comparable') throw new Error('Q6 contract boundary was lost');
if (report.q8.status !== 'excluded-from-native-comparison') throw new Error('Q8 boundary was lost');
if (!report.storage.status.startsWith('not-normalized:')) throw new Error('storage denominator boundary was lost');
NODE

echo "operational SQLite comparison verifier passed: C1 logical match plus Q6/Q8/storage boundaries"
