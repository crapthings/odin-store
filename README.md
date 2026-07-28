# odin-store

> **Status:** `v0.1.0-alpha.1`; local, single-writer, macOS-only durability
> alpha.
>
> **Role:** durable local RDF Dataset snapshots and schema-neutral operational
> provenance.
>
> **Not:** a general database, network service, SPARQL Update engine, or SKOS
> workflow.

`odin-store` is a durable, local RDF Dataset and provenance ledger for the
[Odin semantic ecosystem](https://github.com/crapthings/odin-garden).

It stores immutable RDF snapshots, atomically publishes complete generations,
and independently verifies a selected closure before exposing it to callers.
The public package is deliberately small: [`store/api.odin`](store/api.odin).
Directory layout, manifests, extents, numeric IDs, and derived projections are
implementation details.

**Start here:** [quick start](#quick-start) ·
[alpha scope](docs/alpha-scope.md) · [SDK design](docs/javascript-sdk-v1.md) ·
[JavaScript alpha](sdk/javascript/README.md) ·
[development](#development)

## Status

This is **v0.1.0-alpha.1**. It is supported on **macOS (Darwin) only** because
the single-writer lock currently uses Darwin `flock`. The alpha is useful for
local, single-writer workflows; it is not a promise of cross-platform support,
multi-writer isolation, replication, network serving, SPARQL Update, or a
general database transaction API.

Every open verifies the selected immutable closure. Corrupt, unknown, or
unsupported format state is rejected; the Store never attempts a best-effort
repair or automatic migration.

## Scope

- RDF Dataset mutation and immutable Snapshot reads.
- Atomic local directory commits with dual Head publication and fresh-reopen
  verification.
- Exact RDF scans and a borrowed `odin-sparql` Dataset view.
- Document versions, ordered chunks, extraction attempts, evidence links, and
  append-only review events.
- Rebuildable Q6/Q7/Q9 operational indexes; Q9 accelerates exact
  candidate/provenance reads without becoming authority.
- Read-only inspection, backup/restore candidates, and retention planning.

Read [`docs/alpha-scope.md`](docs/alpha-scope.md) before treating an API or
format feature as an alpha contract.

## Operational-ledger boundary

The operational ledger is schema-neutral infrastructure, not a SKOS or LLM
workflow. Callers supply already-validated document identities, chunk metadata,
RDF facts, evidence links, and review inputs; Store never reads source files,
parses a domain vocabulary, calls a model, normalizes labels, merges entities,
or chooses a final review status. Source bytes, prompts, raw model output, and
application policy remain outside Store. The cross-project workload boundary is
documented by Garden in its Store operational workload contract; this alpha is
not yet a release-qualified ecosystem baseline.

## Privacy boundary

The Store retains RDF terms and provenance references: document hashes and byte
counts, caller-chosen source locators, chunk digests/ranges, configuration
digests, attempt/profile metadata, evidence links, and review inputs. It does
**not** retain source bytes, source quotes, prompts, credentials, or raw model
output. Applications must choose non-sensitive source locators and retain their
source archive separately; see [`docs/source-retention.md`](docs/source-retention.md).

## Quick start

The alpha uses sibling `odin-rdf` and `odin-sparql` checkouts. The pinned
revisions and override variables are in [`docs/dependencies.md`](docs/dependencies.md).

```sh
mkdir odin-workspace && cd odin-workspace
git clone https://github.com/crapthings/odin-store.git
git clone https://github.com/crapthings/odin-rdf.git
git clone https://github.com/crapthings/odin-sparql.git
cd odin-store
sh scripts/test-alpha.sh
```

## Development

The required Odin compiler release is `dev-2026-07`. CI runs the format,
reference, native, and public-consumer gates on macOS; the larger C1 corpus is
deliberately kept as a scheduled/manual correctness measurement, not a
pull-request timing gate.

## Local daemon

[`cmd/odin-stored`](cmd/odin-stored) is an experimental Unix-domain-socket
boundary for applications that should not start a new bridge process for every
request. It keeps Store ownership in Odin and intentionally exposes no TCP
port. Its v1 protocol supports verified Snapshot status and bounded raw RDF
named-graph scans; see
[`docs/daemon-v1.md`](docs/daemon-v1.md) before using it.

## Format and operations

- [`docs/format-v1.md`](docs/format-v1.md) — immutable on-disk format and
  fail-closed verification.
- [`docs/source-retention.md`](docs/source-retention.md) — source-content
  ownership and restore boundary.
- [`docs/retention.md`](docs/retention.md) — dry-run retention; automatic
  deletion is disabled.
- [`ROADMAP.md`](ROADMAP.md) — alpha scope and deliberately deferred work.

## Ecosystem boundary

`odin-rdf` owns RDF terms and syntax, `odin-sparql` owns SPARQL parsing and
execution, `odin-reasoner` owns inference, and `odin-store` owns durable local
snapshots and operational provenance. It does not replace those components.

## License

[MIT](LICENSE)
