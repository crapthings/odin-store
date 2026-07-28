# JavaScript SDK v1 design

Status: design contract with an initial read-only alpha package. This document
defines the public JavaScript semantics before choosing a native binding or
extending the experimental local daemon.

The initial package now lives in [`../sdk/javascript`](../sdk/javascript). It
implements the read-only `open`, `status`, and one-response `read` alpha
described below. It deliberately attaches to an already managed local daemon;
shipping platform binaries and automatic runtime startup remain separate work.

## Goal

An application opens an Odin Store, reads a consistent view, and writes one
atomic generation without knowing whether the SDK uses an in-process binding,
a supervised local daemon, or another local transport.

```ts
import { OdinStore } from "@odin/store";

const store = await OdinStore.open();
```

The target `open()` resolves the project-local `.odin/store` and creates an
operational Store when that path is absent. An explicit path is optional:

```ts
const store = await OdinStore.open({ path: "/data/catalog" });
```

Opening an existing Store always verifies its selected immutable closure. An
unknown, corrupt, or unsupported Store fails; the SDK never creates a second
empty Store beside an invalid one and never performs an implicit migration.

The current read-only alpha resolves the same Store and private runtime paths,
but only attaches to an already managed `odin-stored` process. It fails with a
distinct `runtime_unavailable` error when no runtime is present. Automatic
initialization and startup require the platform-binary distribution milestone.

## Public surface

The v1 surface has five verbs:

```ts
const store = await OdinStore.open(options?);

const status = await store.status();

const result = await store.read(async (snapshot) => {
  return snapshot.scan({ graph, subjects });
});

const receipt = await store.write(async (tx) => {
  // assert RDF facts and submit operational-ledger inputs
});

await store.close();
```

### `open`

`open` means "open a Store", not "connect to a local daemon". The local
directory is part of the Store identity; the daemon socket, executable path,
collection paths, and process lifecycle are transport details owned by the
SDK. Normal applications do not set an endpoint environment variable.

`OdinStore.connect(...)` is deliberately absent in v1. If a future remote
protocol is justified, it is an explicit separate operation, not a second
meaning of `open`.

### `read`

`read` opens one immutable Snapshot, executes the callback against it, and
releases it when the callback settles. A Snapshot exposes Store-level reads:

- `scan(pattern)` for exact RDF Dataset scans;
- `status()` for generation and dataset, ledger, and operational digests;
- bounded, provenance-preserving operational reads when their request and
  response shape have become public Store contracts.

All results produced inside one `read` callback identify the same Snapshot.
The SDK must not silently combine pages from different generations. If a
future bounded scan needs pagination, its continuation carries and verifies
the Snapshot identity rather than returning a best-effort moving head.

### `write`

`write` represents exactly one atomic Store transaction. The SDK collects the
operations issued by the callback into a validated transaction plan, submits
that plan once, and returns a receipt containing the committed generation and
digests. If the callback throws or the Store rejects the plan, no partial
generation becomes visible.

The transaction offers the existing schema-neutral Store primitives:

- RDF `assert` and `retract`;
- document-version and ordered-chunk admission;
- extraction-attempt and evidence-link admission;
- append-only review application.

The SDK may use local transaction references while it builds a plan, so an
application can attach evidence to a membership created earlier in the same
`write` callback without round-tripping numeric internal IDs. Numeric IDs,
extent layout, projections, and index files remain Store implementation
details.

`write` is not a general database transaction API. It cannot add arbitrary
tables, run SQL, use SPARQL Update, or bypass Store validation.

### `status` and `close`

`status()` returns only stable Store identity and compatibility information:
generation, the three digests, Store format version, and supported SDK/daemon
protocol version. It is the basis for a future `odin-store doctor` command.

`close()` releases SDK-owned resources. If the SDK started a private local
daemon, it stops that daemon only when no SDK client it owns remains. It never
terminates an externally managed daemon.

## Domain boundary

The SDK does not expose `publishSkosConcept`, `importMarkdown`, model calls,
text indexing, or an inferred final review status. A SKOS application derives
its own candidate and canonical RDF facts, then submits them through `write`.
It derives its Wiki view from RDF facts returned by `read`.

This preserves the current Store boundary: durable RDF snapshots and
provenance belong to `odin-store`; vocabulary policy and application views do
not.

## Error contract

The SDK maps Store outcomes to stable machine-readable codes, for example:

```ts
try {
  await OdinStore.open();
} catch (error) {
  if (error instanceof OdinStoreError && error.code === "unsupported_format") {
    // Backup or explicitly migrate; do not overwrite the Store.
  }
}
```

At minimum, v1 preserves `missing`, `corruption`, `unsupported_format`,
`writer_busy`, `readers_pinned`, `durability`, and `invalid_transaction`.
Transport failures are distinct from Store failures; a lost local daemon must
not be reported as data corruption.

## Implementation sequence

1. Add a versioned, schema-neutral daemon write operation that accepts one
   validated transaction plan and returns a commit receipt. Migrate the
   application importer and review bridge to `write`.
2. Add Snapshot-identity-preserving bounded pagination before a Wiki can
   outgrow the daemon's current 1,000-fact response limit.
3. Ship platform binaries and automatic local runtime startup so `open()` can
   create or attach to the default Store without a separately managed daemon.
4. Add `odin-store doctor` and make the SDK surface format/protocol mismatch
   errors before application work begins.

Until step 2 is complete, the current private importer and review bridges
remain application adapters, not a JavaScript SDK.
