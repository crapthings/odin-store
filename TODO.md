# odin-store development TODO

## Guiding rule

Build a durable storage layer only from an explicit operational promise. Reuse
`odin-graph` Dataset semantics; never create a second RDF term model, a second
blank-node identity rule, or a parallel SPARQL Dataset contract.

An unchecked item is a decision or proof obligation, not permission to fill in
the feature speculatively.

## P0 — approve the first operational contract

- [ ] Confirm the first caller really needs persistence across process restart.
- [ ] Choose one initial deployment model: local directory, single process,
  single writer. Record the supported operating systems and filesystem
  assumptions.
- [ ] Decide the guarantee after an unclean termination: no guarantee, retain
  previous commit, or recover the latest acknowledged commit.
- [ ] Define what `commit` means: visibility only, data flushed to the OS, or
  data durably flushed to storage.
- [ ] Set initial resource limits: max snapshot bytes, quads, terms, lexical
  bytes, open handles, and temporary-write space.
- [ ] Write the failure/error taxonomy for invalid path, I/O failure, full
  disk, corrupt data, unsupported format, resource limit, and interrupted
  commit.
- [ ] Add the approved choices to ADR 0001.

**Exit gate:** a caller can state exactly what survives clean shutdown and
unclean termination, and what a successful `commit` promises.

## P1 — prove the boundary with a thin spike

- [ ] Pin the exact sibling revisions used for the spike in a reproducible
  local verification command.
- [ ] Define a minimal Store API around lifecycle, read-only snapshot access,
  and one replacement-style write operation. Keep it private/experimental.
- [ ] Demonstrate one owned `odin-graph` snapshot crossing the boundary without
  changing quad identity, default/named graph scope, or blank-node behavior.
- [ ] Adapt the reopened snapshot to `odin-sparql:dataset.custom_view` and
  compare SELECT, ASK, and CONSTRUCT results with the original snapshot.
- [ ] Add one Garden fixture that persists, reopens, and executes those same
  queries using only public boundaries.
- [ ] Measure copy count, peak memory, and open/reopen time for a representative
  fixture. Do not promise zero-copy unless measured and owned lifetimes allow
  it.

**Exit gate:** an experimental storage boundary has cross-project evidence and
does not redefine `odin-graph` or SPARQL semantics.

## P2 — define a versioned on-disk format

- [ ] Select a format based on the P0 recovery promise: snapshot file plus
  manifest, append log, or another documented design.
- [ ] Specify byte order, framing, string/term encoding, graph-name encoding,
  blank-node persistence identity, checksums, and format version fields.
- [ ] Specify atomic publication and cleanup of incomplete temporary files.
- [ ] Define forward/backward compatibility and the behavior for an unsupported
  version.
- [ ] Add deterministic round-trip fixtures covering default graph, named
  graph, IRIs, literals, language tags, datatypes, and blank nodes.
- [ ] Add malformed/truncated/corrupt input tests that fail safely without
  exposing a partial snapshot.

**Exit gate:** every persisted byte has a documented owner and validation rule;
round-trip and corruption behavior are deterministic.

## P3 — implement the narrow single-writer store

- [ ] Implement open/create, read-only snapshot acquisition, replace/commit,
  close, and destroy/cleanup according to the approved P0 contract.
- [ ] Guarantee that readers observe either the previous complete snapshot or
  the next complete snapshot—never an in-memory mixture.
- [ ] Preserve `odin-graph` resource-limit and ownership errors without
  concealing I/O/storage errors.
- [ ] Test clean reopen, failed commit, full-disk simulation where practical,
  interrupted-write fixtures, corrupt-format rejection, and repeated open/
  close cycles.
- [ ] Run the Garden persistence-to-SPARQL fixture against pinned revisions.

**Exit gate:** the narrow contract is implemented and demonstrated end to end.

## P4 — reconsider recovery and concurrency only with evidence

- [ ] Decide whether the real caller requires acknowledged-commit crash
  durability. If yes, add a dedicated recovery design and fault-injection
  tests before choosing WAL/journaling mechanics.
- [ ] Decide whether there is a real second writer. If yes, write isolation,
  conflict, lock, timeout, and process-crash requirements before adding any
  transaction API.
- [ ] Decide whether backup/export, compaction, replication, or network access
  is needed as a separately funded feature.

**Exit gate:** each added operational feature has a named caller, an explicit
failure model, and an end-to-end test.

## Explicit exclusions until a later approved requirement

- [ ] No multi-writer transactions, MVCC, locks, or WAL by default.
- [ ] No SPARQL Update implementation.
- [ ] No RDF parser or serializer fork.
- [ ] No RDFS/OWL materialization embedded in storage.
- [ ] No HTTP server, replication protocol, authentication, or cloud backend.
