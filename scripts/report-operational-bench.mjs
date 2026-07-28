#!/usr/bin/env node
// Convert retained operational benchmark JSONL into an auditable summary. It
// rejects incomplete samples or unstable result counts instead of producing a
// flattering aggregate from a partial run.

import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const fail = (message) => {
  process.stderr.write(`report-operational-bench: ${message}\n`);
  process.exit(1);
};

const readJson = (path) => {
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    fail(`cannot read JSON ${path}: ${error.message}`);
  }
};

const readJsonl = (path) => {
  let lines;
  try {
    lines = readFileSync(path, 'utf8').trim().split('\n').filter(Boolean);
  } catch (error) {
    fail(`cannot read JSONL ${path}: ${error.message}`);
  }
  if (lines.length === 0) fail(`no samples in ${path}`);
  return lines.map((line, index) => {
    try {
      return JSON.parse(line);
    } catch (error) {
      fail(`invalid JSONL ${path}:${index + 1}: ${error.message}`);
    }
  });
};

const nearestRank = (values, percentile) => {
  const ordered = [...values].sort((a, b) => a - b);
  return ordered[Math.max(0, Math.ceil(ordered.length * percentile) - 1)];
};

const summarize = (samples) => {
  const milliseconds = samples.map((sample) => sample.elapsed_ms);
  if (milliseconds.some((value) => !Number.isFinite(value) || value < 0)) fail('sample has invalid elapsed_ms');
  return {
    samples: milliseconds.length,
    median_ms: nearestRank(milliseconds, 0.5),
    p95_ms: nearestRank(milliseconds, 0.95),
    p99_ms: nearestRank(milliseconds, 0.99),
  };
};

const groupQueries = (samples, expectedRepetitions, corpus) => {
  const groups = new Map();
  for (const sample of samples) {
    if (!['q1', 'q2', 'q3', 'q4', 'q5', 'q6', 'q7'].includes(sample.query_id)) fail(`unknown query id ${sample.query_id}`);
    if (!Number.isInteger(sample.result_count) || sample.result_count < 0) fail(`invalid result count for ${sample.query_id}`);
    const existing = groups.get(sample.query_id) ?? [];
    existing.push(sample);
    groups.set(sample.query_id, existing);
  }
  const expectedCounts = {
    q1: corpus.chunks_per_document,
    q2: 3,
    q3: 1,
    q4: corpus.chunks_per_document * corpus.quads_per_chunk,
    q6: corpus.chunks_per_document,
    q7: 1,
  };
  const report = {};
  for (const id of ['q1', 'q2', 'q3', 'q4', 'q5', 'q6', 'q7']) {
    const group = groups.get(id) ?? [];
    if (group.length !== expectedRepetitions) fail(`${id} has ${group.length} samples, expected ${expectedRepetitions}`);
    const counts = new Set(group.map((sample) => sample.result_count));
    if (counts.size !== 1) fail(`${id} result count is unstable`);
    const resultCount = group[0].result_count;
    if (id in expectedCounts && resultCount !== expectedCounts[id]) fail(`${id} result count ${resultCount}, expected ${expectedCounts[id]}`);
    if (id === 'q5' && resultCount === 0) fail('q5 returned no label matches');
    report[id] = { result_count: resultCount, ...summarize(group) };
  }
  return report;
};

const [outputArgument, commitArgument] = process.argv.slice(2);
if (!outputArgument) fail('usage: node scripts/report-operational-bench.mjs OUTPUT_DIRECTORY [COMMIT_OUTPUT_DIRECTORY]');
const outputDirectory = resolve(outputArgument);
const corpus = readJson(join(outputDirectory, 'c1.odin-store.operational-corpus-manifest.json'));
const measurement = readJson(join(outputDirectory, 'measurement-manifest.json'));
const storage = readJson(join(outputDirectory, 'storage-denominator.json'));
const fresh = readJsonl(join(outputDirectory, 'fresh.jsonl'));
const warm = readJsonl(join(outputDirectory, 'warm.jsonl'));
const differentials = readJsonl(join(outputDirectory, 'sparql-differential-q1-q5.jsonl'));

if (corpus.profile !== 'c1') fail(`profile ${corpus.profile}; expected c1`);
if (corpus.expected_dataset_quads !== 1_030_000 || corpus.documents !== 10_000 || corpus.chunks_per_document !== 10 || corpus.quads_per_chunk !== 10) fail('corpus does not match the fixed operational C1 shape');
if (corpus.source_retention !== 'references-only' || corpus.q8_status !== 'excluded-no-normalization-contract') fail('source/Q8 boundary differs from the C1 design');
if (corpus.batch_documents !== 10_000 || corpus.commits !== 1) fail('C1 bulk materialization must declare one 10,000-document commit');
if (!Number.isFinite(corpus.elapsed_ms) || corpus.elapsed_ms <= 0) fail('corpus has invalid materialization elapsed_ms');
if (corpus.terms !== 231_277) fail(`C1 native RDF term count ${corpus.terms}, expected 231277`);
if (storage.dataset_quads !== corpus.expected_dataset_quads) fail(`storage denominator has ${storage.dataset_quads} quads, expected ${corpus.expected_dataset_quads}`);
if (measurement.fresh_repetitions !== 10 || measurement.warm_repetitions !== 10) fail('C1 requires ten fresh and ten warm samples per query');
if (differentials.length !== 5 || differentials.some((value) => value.matches !== true)) fail('Q1–Q5 custom_view differential is incomplete or mismatched');

const report = {
  profile: corpus.profile,
  generation: corpus.generation,
  dataset_sha256: corpus.dataset_sha256,
  ledger_sha256: corpus.ledger_sha256,
  operational_sha256: corpus.operational_sha256,
  corpus: {
    documents: corpus.documents,
    chunks: corpus.expected_chunks,
    attempts: corpus.expected_attempts,
    evidence_links: corpus.expected_evidence_links,
    reviews: corpus.expected_reviews,
    active_quads: corpus.expected_dataset_quads,
    terms: corpus.terms,
  },
  materialization: {
    commit_batch_documents: corpus.batch_documents,
    commits: corpus.commits,
    elapsed_ms: corpus.elapsed_ms,
    bulk_quads_per_second: corpus.expected_dataset_quads / (corpus.elapsed_ms / 1000),
  },
  query_samples: {
    fresh: groupQueries(fresh, measurement.fresh_repetitions, corpus),
    warm: groupQueries(warm, measurement.warm_repetitions, corpus),
  },
  storage: {
    canonical_nquads_bytes: storage.canonical_nquads_bytes,
    apparent_bytes: measurement.store_apparent_bytes,
    allocated_bytes: measurement.store_allocated_bytes,
    apparent_to_nquads: measurement.store_apparent_bytes / storage.canonical_nquads_bytes,
    allocated_to_nquads: measurement.store_allocated_bytes / storage.canonical_nquads_bytes,
  },
  q1_q5_custom_view_differential: 'passed',
  q8_status: corpus.q8_status,
};

if (commitArgument) {
  const commitDirectory = resolve(commitArgument);
  const commitManifest = readJson(join(commitDirectory, 'commit-measurement-manifest.json'));
  const commits = readJsonl(join(commitDirectory, 'commit-samples.jsonl'));
  if (commitManifest.samples !== commits.length || commitManifest.expected_dataset_quads !== 2003 || commitManifest.chunks_per_document !== 100) fail('commit manifest does not match its bounded workload');
  if (commits.some((sample) => sample.result_quads !== 2003 || sample.result_chunks !== 100 || sample.generation !== 1 || sample.fresh_reopen_verified !== true)) fail('one or more commit samples lacks its complete fresh-reopen postcondition');
  report.single_document_commit = {
    workload: {
      documents: 1,
      chunks: commitManifest.chunks_per_document,
      active_quads: commitManifest.expected_dataset_quads,
      timing_boundary: 'begin-through-durable-commit; bootstrap and fresh-reopen validation excluded',
    },
    timing: summarize(commits),
  };
}

const reportPath = join(outputDirectory, 'qualification-report.json');
writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`);
process.stdout.write(`${reportPath}\n`);
