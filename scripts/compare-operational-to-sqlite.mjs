#!/usr/bin/env node
// Compare a qualified native C1 report to the retained SQLite Layout-C C1
// control.  This is deliberately fail-closed about logical shape, but it does
// not manufacture a cross-engine winner from different query contracts,
// commit boundaries, or physical-byte denominators.

import { readFileSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';

const fail = (message) => {
  process.stderr.write(`compare-operational-to-sqlite: ${message}\n`);
  process.exit(1);
};

const readJson = (path) => {
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    fail(`cannot read JSON ${path}: ${error.message}`);
  }
};

const isPositiveNumber = (value) => Number.isFinite(value) && value > 0;

const requireObject = (value, name) => {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) fail(`${name} must be an object`);
  return value;
};

const requireEqual = (actual, expected, name) => {
  if (actual !== expected) fail(`${name} is ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)}`);
};

const requireTiming = (query, name) => {
  requireObject(query, name);
  for (const key of ['median_ms', 'p95_ms', 'p99_ms']) {
    if (!isPositiveNumber(query[key])) fail(`${name}.${key} must be a positive number`);
  }
};

const queryIds = ['q1', 'q2', 'q3', 'q4', 'q5', 'q6', 'q7'];
const sameRowContract = new Map([
  ['q1', 10],
  ['q2', 3],
  ['q3', 1],
  ['q4', 100],
  ['q7', 1],
]);

const [nativeArgument, sqliteArgument, sqliteCommitArgument] = process.argv.slice(2);
if (!nativeArgument || !sqliteArgument || process.argv.length > 5) {
  fail('usage: node scripts/compare-operational-to-sqlite.mjs NATIVE_QUALIFICATION_REPORT SQLITE_C1_MANIFEST [SQLITE_COMMIT_MANIFEST]');
}

const nativePath = resolve(nativeArgument);
const sqlitePath = resolve(sqliteArgument);
const native = requireObject(readJson(nativePath), 'native qualification report');
const sqlite = requireObject(readJson(sqlitePath), 'SQLite C1 manifest');

requireEqual(native.profile, 'c1', 'native.profile');
const nativeCorpus = requireObject(native.corpus, 'native.corpus');
for (const [key, expected] of Object.entries({
  documents: 10_000,
  chunks: 100_000,
  attempts: 100_000,
  evidence_links: 100_000,
  reviews: 10_000,
  active_quads: 1_030_000,
  terms: 231_277,
})) requireEqual(nativeCorpus[key], expected, `native.corpus.${key}`);
requireEqual(native.q8_status, 'excluded-no-normalization-contract', 'native.q8_status');

const nativeMaterialization = requireObject(native.materialization, 'native.materialization');
requireEqual(nativeMaterialization.commit_batch_documents, 10_000, 'native.materialization.commit_batch_documents');
requireEqual(nativeMaterialization.commits, 1, 'native.materialization.commits');
for (const key of ['elapsed_ms', 'bulk_quads_per_second']) {
  if (!isPositiveNumber(nativeMaterialization[key])) fail(`native.materialization.${key} must be a positive number`);
}

const nativeStorage = requireObject(native.storage, 'native.storage');
for (const key of ['canonical_nquads_bytes', 'apparent_bytes', 'allocated_bytes']) {
  if (!isPositiveNumber(nativeStorage[key])) fail(`native.storage.${key} must be a positive number`);
}

requireEqual(sqlite.lab, 'odin-store-lab', 'sqlite.lab');
requireEqual(sqlite.layout, 'c', 'sqlite.layout');
const config = requireObject(sqlite.config, 'sqlite.config');
for (const [key, expected] of Object.entries({
  documents: 10_000,
  chunks_per_document: 10,
  quads_per_chunk: 10,
  label_cardinality: 1024,
  generator_seed: 'odin-store-lab-v1',
  profile_version: 'skos-example-v1',
  extractor_config_sha256: 'fixture-config-v1',
})) requireEqual(config[key], expected, `sqlite.config.${key}`);
requireEqual(sqlite.committed_documents, 10_000, 'sqlite.committed_documents');
const rowCounts = requireObject(sqlite.row_counts, 'sqlite.row_counts');
for (const [key, expected] of Object.entries({
  term: 231_278,
  document_version: 10_000,
  chunk: 100_000,
  extraction_attempt: 100_000,
  quad: 1_030_000,
  normalized_label: 100_000,
  review_decision: 10_000,
})) requireEqual(rowCounts[key], expected, `sqlite.row_counts.${key}`);
if (!isPositiveNumber(sqlite.database_bytes)) fail('sqlite.database_bytes must be a positive number');
if (!isPositiveNumber(sqlite.import_seconds) || !isPositiveNumber(sqlite.bulk_quads_per_second)) fail('SQLite bulk measurements must be positive');

const nativeSamples = requireObject(native.query_samples, 'native.query_samples');
const queryComparison = {};
for (const mode of ['fresh', 'warm']) {
  const nativeQueries = requireObject(nativeSamples[mode], `native.query_samples.${mode}`);
  const sqliteQueries = requireObject(sqlite[mode === 'fresh' ? 'fresh_process_queries' : 'warm_queries'], `sqlite.${mode}_queries`);
  for (const id of queryIds) {
    const nativeQuery = nativeQueries[id];
    const sqliteQuery = sqliteQueries[id];
    requireTiming(nativeQuery, `native.${mode}.${id}`);
    requireTiming(sqliteQuery, `sqlite.${mode}.${id}`);
    if (!Number.isInteger(nativeQuery.samples) || nativeQuery.samples !== 10) fail(`native.${mode}.${id}.samples must be 10`);
    if (!Number.isInteger(nativeQuery.result_count) || !Number.isInteger(sqliteQuery.result_count)) fail(`${id} result counts must be integers`);
    const entry = queryComparison[id] ?? {
      native_row_contract: id === 'q6' ? 'one row per chunk/attempt evidence link' : 'same observable result rows as SQLite control',
      sqlite_row_contract: id === 'q6' ? 'one document row for evidence lookup' : 'same observable result rows as native',
      modes: {},
    };
    if (sameRowContract.has(id)) {
      const expected = sameRowContract.get(id);
      requireEqual(nativeQuery.result_count, expected, `native.${mode}.${id}.result_count`);
      requireEqual(sqliteQuery.result_count, expected, `sqlite.${mode}.${id}.result_count`);
      entry.cardinality_status = 'matched';
    } else if (id === 'q5') {
      if (nativeQuery.result_count <= 0 || sqliteQuery.result_count <= 0 || nativeQuery.result_count !== sqliteQuery.result_count) {
        fail(`${mode}.q5 raw-label cardinality differs (native ${nativeQuery.result_count}, SQLite ${sqliteQuery.result_count})`);
      }
      entry.cardinality_status = 'matched';
    } else {
      requireEqual(nativeQuery.result_count, 10, `native.${mode}.q6.result_count`);
      requireEqual(sqliteQuery.result_count, 1, `sqlite.${mode}.q6.result_count`);
      entry.cardinality_status = 'semantic-presence-matched; row-cardinality-not-comparable';
    }
    entry.modes[mode] = {
      native: nativeQuery,
      sqlite: sqliteQuery,
      timing_status: 'diagnostic-only; hosts and timed operations are not proven identical',
    };
    queryComparison[id] = entry;
  }
}

const sqliteQ8 = requireObject(requireObject(sqlite.warm_queries, 'sqlite.warm_queries').q8, 'sqlite.warm_queries.q8');
if (!Number.isInteger(sqliteQ8.result_count) || sqliteQ8.result_count <= 0) fail('SQLite Q8 control result must be a positive integer');
requireTiming(sqliteQ8, 'sqlite.warm.q8');

const report = {
  comparison: 'native-c1-to-sqlite-layout-c',
  status: 'logical-C1-compatible-with-explicit-scope-and-methodology-limits',
  inputs: {
    native_qualification_report: basename(nativePath),
    sqlite_c1_manifest: basename(sqlitePath),
  },
  logical_corpus: {
    status: 'matched',
    active_rdf_quads: nativeCorpus.active_quads,
    documents: nativeCorpus.documents,
    chunks: nativeCorpus.chunks,
    attempts: nativeCorpus.attempts,
    evidence_links: nativeCorpus.evidence_links,
    reviews: nativeCorpus.reviews,
    native_rdf_terms: nativeCorpus.terms,
    sqlite_term_rows: rowCounts.term,
    term_count_status: 'matched after SQLite\'s one unused default-graph term; native does not allocate a term for the absent default graph',
    sqlite_normalized_labels: rowCounts.normalized_label,
  },
  queries: queryComparison,
  q8: {
    status: 'excluded-from-native-comparison',
    native_contract: native.q8_status,
    sqlite_control_result_count: sqliteQ8.result_count,
    reason: 'native format has no caller-supplied normalization/profile-scope contract',
  },
  materialization: {
    native: nativeMaterialization,
    sqlite: {
      commit_batch_documents: sqlite.commit_batch_documents ?? 'not-declared',
      import_seconds: sqlite.import_seconds,
      bulk_quads_per_second: sqlite.bulk_quads_per_second,
    },
    status: 'not-performance-comparable: native has one 10,000-document immutable-checkpoint commit; SQLite batch boundary is different or not declared',
  },
  storage: {
    native: nativeStorage,
    sqlite_database_bytes: sqlite.database_bytes,
    status: 'not-normalized: SQLite C1 manifest does not retain a canonical N-Quads byte denominator; physical bytes are engine-format diagnostics only',
  },
  recovery: {
    native: 'ten fresh-reopen query samples per Q1-Q7 are retained in the qualification report',
    sqlite: 'fresh-process query summaries are retained in the C1 manifest',
    status: 'not a crash-recovery comparison: the SQLite C1 manifest carries no matching crash/recovery artifact',
  },
};

if (sqliteCommitArgument) {
  const sqliteCommitPath = resolve(sqliteCommitArgument);
  const sqliteCommit = requireObject(readJson(sqliteCommitPath), 'SQLite commit manifest');
  const nativeCommit = requireObject(native.single_document_commit, 'native.single_document_commit');
  const nativeWorkload = requireObject(nativeCommit.workload, 'native.single_document_commit.workload');
  const nativeTiming = requireObject(nativeCommit.timing, 'native.single_document_commit.timing');
  requireEqual(nativeWorkload.documents, 1, 'native commit workload documents');
  requireEqual(nativeWorkload.chunks, 100, 'native commit workload chunks');
  requireEqual(nativeWorkload.active_quads, 2003, 'native commit workload active_quads');
  requireTiming(nativeTiming, 'native single-document commit timing');
  requireEqual(sqliteCommit.lab, 'odin-store-lab', 'sqlite commit lab');
  requireEqual(sqliteCommit.layout, 'c', 'sqlite commit layout');
  const sqliteCommitConfig = requireObject(sqliteCommit.config, 'sqlite commit config');
  requireEqual(sqliteCommitConfig.documents, 100, 'sqlite commit documents');
  requireEqual(sqliteCommitConfig.chunks_per_document, 100, 'sqlite commit chunks_per_document');
  requireEqual(sqliteCommitConfig.quads_per_chunk, 20, 'sqlite commit quads_per_chunk');
  requireEqual(sqliteCommit.commit_batch_documents, 1, 'sqlite commit batch documents');
  const sqliteTiming = requireObject(sqliteCommit.single_document_commit, 'sqlite single-document commit');
  requireTiming(sqliteTiming, 'sqlite single-document commit timing');
  report.single_document_commit = {
    native: nativeCommit,
    sqlite: sqliteTiming,
    status: 'diagnostic-only: both workloads have 100 chunks / 2,003 active quads, but their persistent-store state and timing boundaries are not proven identical',
  };
  report.inputs.sqlite_commit_manifest = basename(sqliteCommitPath);
}

const reportPath = join(dirname(nativePath), 'sqlite-layout-c-comparison.json');
writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`);
process.stdout.write(`${reportPath}\n`);
