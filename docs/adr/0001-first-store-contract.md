# ADR 0001: define a narrow first durable-store contract

- Status: proposed
- Date: 2026-07-25

## Context

`odin-graph` now supplies a bounded, owned in-memory RDF Dataset with
default/named graph set semantics, immutable indexed views, and a public
SPARQL read adapter. It intentionally excludes persistence and operational
transaction behavior.

We need a separate place to decide whether and how one such Dataset survives
a process restart. The existing reasoner Store is not a general RDF Dataset:
it is triple-only, default-graph scoped, and contains reasoner-specific fact
identity, inference, and provenance concerns. It cannot be mechanically
renamed or extracted as `odin-store`.

## Proposed decision

Start with one local-directory Store instance, one process, one writer, and
read-only immutable snapshots. A write prepares a complete replacement
snapshot and commits it atomically according to a separately approved crash
guarantee.

The Store may use `odin-graph` as its in-memory Dataset representation. It
must preserve that component's RDF term, blank-node, default/named graph,
ownership, and read-scan semantics. It must expose storage failures separately
from graph admission failures.

## Decisions still required

The following are deliberately unresolved. They must be decided before P1
implementation:

| Topic | Choices to settle |
| --- | --- |
| Crash behavior | clean shutdown only; previous complete snapshot; latest acknowledged commit |
| Commit strength | visible in-process; flushed to OS; durable media acknowledgement |
| First backend | directory + immutable snapshot; manifest + files; append/recovery log |
| Snapshot reads | borrowed while Store is open; independently owned; reference-counted |
| File compatibility | experimental/no promise; versioned forward-only; versioned migration path |
| Capacity | required bounds and behavior on insufficient temporary disk space |

## Consequences

### Positive

- Persistence and recovery are designed from observable promises rather than
  accidental filesystem behavior.
- `odin-graph` remains a reusable in-memory kernel.
- SPARQL and Reasoner keep their respective semantic responsibilities.

### Costs

- No storage implementation begins until the crash/durability choice is made.
- A simple clean-reopen demo must not be described as crash-safe.
- Later multi-writer work will require a new ADR and test suite.

## Acceptance evidence

The first implementation must prove, through a Garden fixture, that an RDF
Dataset containing default and named graphs survives its approved lifecycle;
the reopened immutable view must yield the same SELECT, ASK, and CONSTRUCT
answers as the pre-commit view. Corrupt, truncated, and interrupted data must
produce the documented failure rather than a partial RDF Dataset.
