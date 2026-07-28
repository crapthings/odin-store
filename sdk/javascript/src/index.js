import net from 'node:net';
import path from 'node:path';

const PROTOCOL_VERSION = 'odin-store-daemon/v1';
const MAX_FRAME_BYTES = 64 * 1024;
const MAX_SCAN_FACTS = 1_000;

export class OdinStoreError extends Error {
  constructor(code, message, cause) {
    super(message, cause ? { cause } : undefined);
    this.name = 'OdinStoreError';
    this.code = code;
  }
}

function nonBlankString(value, label) {
  if (typeof value !== 'string' || value.trim().length === 0 || value.includes('\0')) {
    throw new OdinStoreError('invalid_argument', `${label} must be a non-empty string without NUL bytes`);
  }
  return value;
}

function positiveInteger(value, label, maximum) {
  if (!Number.isSafeInteger(value) || value <= 0 || value > maximum) {
    throw new OdinStoreError('invalid_argument', `${label} must be an integer from 1 to ${maximum}`);
  }
  return value;
}

function digest(value, label) {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) {
    throw new OdinStoreError('invalid_response', `${label} must be a lowercase SHA-256 digest`);
  }
  return value;
}

function object(value, label) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new OdinStoreError('invalid_response', `${label} must be an object`);
  }
  return value;
}

function localPaths(options) {
  if (options === undefined) options = {};
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new OdinStoreError('invalid_argument', 'open options must be an object');
  }
  for (const key of Object.keys(options)) {
    if (key !== 'path') throw new OdinStoreError('invalid_argument', `unsupported open option: ${key}`);
  }
  const storePath = path.resolve(options.path === undefined ? path.join('.odin', 'store') : nonBlankString(options.path, 'path'));
  const dataRoot = path.dirname(storePath);
  return { storePath, socketPath: path.join(dataRoot, 'runtime', 'store.sock') };
}

function encodeFrame(request) {
  let body;
  try { body = Buffer.from(JSON.stringify(request), 'utf8'); }
  catch (error) { throw new OdinStoreError('invalid_argument', `request cannot be encoded as JSON: ${error.message}`, error); }
  if (body.length === 0 || body.length > MAX_FRAME_BYTES) {
    throw new OdinStoreError('invalid_argument', 'request is outside the daemon frame limit');
  }
  const header = Buffer.allocUnsafe(4);
  header.writeUInt32BE(body.length);
  return Buffer.concat([header, body]);
}

function decodeFrame(chunks) {
  const response = Buffer.concat(chunks);
  if (response.length < 4) throw new OdinStoreError('invalid_response', 'daemon response has no frame header');
  const length = response.readUInt32BE(0);
  if (length === 0 || length > MAX_FRAME_BYTES || response.length !== length + 4) {
    throw new OdinStoreError('invalid_response', 'daemon response has an invalid frame length');
  }
  try { return JSON.parse(response.subarray(4).toString('utf8')); }
  catch (error) { throw new OdinStoreError('invalid_response', `daemon response is not JSON: ${error.message}`, error); }
}

function call(socketPath, request) {
  const frame = encodeFrame(request);
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ path: socketPath });
    const chunks = [];
    let received = 0;
    let settled = false;
    const fail = (error) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      if (error instanceof OdinStoreError) reject(error);
      else reject(new OdinStoreError('runtime_unavailable', `local Odin Store runtime is unavailable: ${error.code ?? error.message}`, error));
    };
    socket.setTimeout(15_000, () => fail(new OdinStoreError('timeout', 'local Odin Store runtime timed out')));
    socket.on('error', fail);
    socket.on('data', (chunk) => {
      received += chunk.length;
      if (received > MAX_FRAME_BYTES + 4) { fail(new OdinStoreError('invalid_response', 'daemon response exceeds the frame limit')); return; }
      chunks.push(chunk);
    });
    socket.on('connect', () => socket.write(frame));
    socket.on('end', () => {
      if (settled) return;
      settled = true;
      try { resolve(decodeFrame(chunks)); }
      catch (error) { reject(error); }
    });
  });
}

function statusFrom(response) {
  const value = object(response, 'status response');
  if (value.protocol_version !== PROTOCOL_VERSION) throw new OdinStoreError('unsupported_protocol', 'daemon returned an unsupported protocol version');
  if (value.ok !== true) throw new OdinStoreError('store_rejected', `Store rejected status: ${typeof value.error === 'string' ? value.error : 'unknown error'}`);
  if (!Number.isSafeInteger(value.format_major) || value.format_major < 1 || !Number.isSafeInteger(value.format_minor) || value.format_minor < 0 || typeof value.operational_ledger !== 'boolean' || !Number.isSafeInteger(value.generation) || value.generation < 0) {
    throw new OdinStoreError('invalid_response', 'daemon status has an invalid compatibility shape');
  }
  return Object.freeze({
    format: Object.freeze({ major: value.format_major, minor: value.format_minor }),
    operational: value.operational_ledger,
    generation: value.generation,
    datasetDigest: digest(value.dataset_digest, 'status response.dataset_digest'),
    ledgerDigest: digest(value.ledger_digest, 'status response.ledger_digest'),
    operationalDigest: digest(value.operational_digest, 'status response.operational_digest'),
  });
}

function term(value, label) {
  const item = object(value, label);
  if (!['iri', 'blank_node', 'literal'].includes(item.kind) || typeof item.value !== 'string' || typeof item.language !== 'string' || typeof item.datatype !== 'string') {
    throw new OdinStoreError('invalid_response', `${label} is not an RDF term`);
  }
  return Object.freeze({ kind: item.kind, value: item.value, language: item.language, datatype: item.datatype });
}

function scanFrom(response, request) {
  const value = object(response, 'snapshot scan response');
  if (value.protocol_version !== PROTOCOL_VERSION) throw new OdinStoreError('unsupported_protocol', 'daemon returned an unsupported protocol version');
  if (value.ok !== true) throw new OdinStoreError('store_rejected', `Store rejected snapshot scan: ${typeof value.error === 'string' ? value.error : 'unknown error'}`);
  if (value.graph !== request.graph || !Number.isSafeInteger(value.generation) || value.generation < 0 || !Array.isArray(value.facts)) {
    throw new OdinStoreError('invalid_response', 'daemon snapshot scan has an invalid shape');
  }
  const facts = value.facts.map((fact, index) => {
    const triple = object(fact, `snapshot scan fact ${index}`);
    return Object.freeze({ subject: term(triple.subject, `snapshot scan fact ${index}.subject`), predicate: term(triple.predicate, `snapshot scan fact ${index}.predicate`), object: term(triple.object, `snapshot scan fact ${index}.object`) });
  });
  return Object.freeze({
    generation: value.generation,
    datasetDigest: digest(value.dataset_digest, 'snapshot scan response.dataset_digest'),
    ledgerDigest: digest(value.ledger_digest, 'snapshot scan response.ledger_digest'),
    operationalDigest: digest(value.operational_digest, 'snapshot scan response.operational_digest'),
    graph: value.graph,
    facts: Object.freeze(facts),
  });
}

function scanRequest(request) {
  if (request === null || typeof request !== 'object' || Array.isArray(request)) throw new OdinStoreError('invalid_argument', 'read request must be an object');
  const graph = nonBlankString(request.graph, 'read request.graph');
  const subjects = request.subjects === undefined ? [] : request.subjects;
  if (!Array.isArray(subjects) || subjects.some((subject) => typeof subject !== 'string' || subject.length === 0 || subject.includes('\0'))) {
    throw new OdinStoreError('invalid_argument', 'read request.subjects must be an array of non-empty IRIs');
  }
  const uniqueSubjects = [...new Set(subjects)];
  if (uniqueSubjects.length !== subjects.length) throw new OdinStoreError('invalid_argument', 'read request.subjects must be distinct');
  const maxFacts = positiveInteger(request.maxFacts === undefined ? MAX_SCAN_FACTS : request.maxFacts, 'read request.maxFacts', MAX_SCAN_FACTS);
  return { protocol_version: PROTOCOL_VERSION, operation: 'snapshot_scan', graph, subjects: uniqueSubjects, max_facts: maxFacts };
}

export class OdinStore {
  #socketPath;
  #storePath;
  #closed = false;

  constructor({ socketPath, storePath }) {
    this.#socketPath = socketPath;
    this.#storePath = storePath;
  }

  static async open(options) {
    const paths = localPaths(options);
    const instance = new OdinStore(paths);
    await instance.status();
    return instance;
  }

  get path() { return this.#storePath; }

  async status() {
    this.#assertOpen();
    return statusFrom(await call(this.#socketPath, { protocol_version: PROTOCOL_VERSION, operation: 'status' }));
  }

  async read(request, project = (snapshot) => snapshot) {
    this.#assertOpen();
    if (typeof project !== 'function') throw new OdinStoreError('invalid_argument', 'read project must be a function');
    const wire = scanRequest(request);
    const snapshot = scanFrom(await call(this.#socketPath, wire), wire);
    return project(snapshot);
  }

  async close() { this.#closed = true; }

  #assertOpen() {
    if (this.#closed) throw new OdinStoreError('closed', 'Odin Store client is closed');
  }
}
