import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { OdinStore, OdinStoreError } from '../src/index.js';

const DIGEST = 'a'.repeat(64);

function frame(value) {
  const body = Buffer.from(JSON.stringify(value), 'utf8');
  const header = Buffer.allocUnsafe(4);
  header.writeUInt32BE(body.length);
  return Buffer.concat([header, body]);
}

async function daemon(socketPath, respond) {
  const server = net.createServer((socket) => {
    let input = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      input = Buffer.concat([input, chunk]);
      if (input.length < 4) return;
      const length = input.readUInt32BE(0);
      if (input.length !== length + 4) return;
      const request = JSON.parse(input.subarray(4, length + 4).toString('utf8'));
      socket.end(frame(respond(request)));
    });
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(socketPath, resolve); });
  return server;
}

function status() {
  return { protocol_version: 'odin-store-daemon/v1', ok: true, error: '', format_major: 1, format_minor: 0, operational_ledger: true, generation: 7, dataset_digest: DIGEST, ledger_digest: DIGEST, operational_digest: DIGEST };
}

test('open derives the private project runtime and reads verified status', async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'odin-store-js-sdk-'));
  const storePath = path.join(directory, 'store');
  const runtime = path.join(directory, 'runtime');
  await mkdir(runtime);
  const socketPath = path.join(runtime, 'store.sock');
  let statusRequests = 0;
  const server = await daemon(socketPath, (request) => {
    assert.deepEqual(request, { protocol_version: 'odin-store-daemon/v1', operation: 'status' });
    statusRequests += 1;
    return status();
  });
  try {
    const store = await OdinStore.open({ path: storePath });
    assert.equal(store.path, storePath);
    assert.deepEqual(await store.status(), { format: { major: 1, minor: 0 }, operational: true, generation: 7, datasetDigest: DIGEST, ledgerDigest: DIGEST, operationalDigest: DIGEST });
    assert.equal(statusRequests, 2);
    await store.close();
    await assert.rejects(() => store.status(), (error) => error instanceof OdinStoreError && error.code === 'closed');
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await rm(directory, { recursive: true, force: true });
  }
});

test('read exposes facts from exactly one daemon snapshot response', async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'odin-store-js-sdk-'));
  const runtime = path.join(directory, 'runtime');
  await mkdir(runtime);
  const server = await daemon(path.join(runtime, 'store.sock'), (request) => {
    if (request.operation === 'status') return status();
    assert.deepEqual(request, { protocol_version: 'odin-store-daemon/v1', operation: 'snapshot_scan', graph: 'urn:canonical', subjects: ['urn:concept:one'], max_facts: 8 });
    return { protocol_version: 'odin-store-daemon/v1', ok: true, error: '', generation: 8, dataset_digest: DIGEST, ledger_digest: DIGEST, operational_digest: DIGEST, graph: 'urn:canonical', facts: [{ subject: { kind: 'iri', value: 'urn:concept:one', language: '', datatype: '' }, predicate: { kind: 'iri', value: 'urn:label', language: '', datatype: '' }, object: { kind: 'literal', value: 'One', language: 'en', datatype: 'http://www.w3.org/1999/02/22-rdf-syntax-ns#langString' } }] };
  });
  try {
    const store = await OdinStore.open({ path: path.join(directory, 'store') });
    const fact = await store.read({ graph: 'urn:canonical', subjects: ['urn:concept:one'], maxFacts: 8 }, (snapshot) => {
      assert.equal(snapshot.generation, 8);
      assert.equal(snapshot.facts.length, 1);
      return snapshot.facts[0];
    });
    assert.equal(fact.object.value, 'One');
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await rm(directory, { recursive: true, force: true });
  }
});

test('open reports an unavailable local runtime without exposing a socket option', async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'odin-store-js-sdk-'));
  try {
    await assert.rejects(() => OdinStore.open({ path: path.join(directory, 'store') }), (error) => error instanceof OdinStoreError && error.code === 'runtime_unavailable');
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
