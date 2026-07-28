# Public alpha scope

Status: `v0.1.0-alpha.1` public alpha.

`odin-store` is a local durability layer for RDF Datasets and operational
provenance. Its purpose is to make a completely written generation visible, or
leave the preceding generation visible; it does not expose a partially committed
state.

| Area | Alpha contract | Not promised |
| --- | --- | --- |
| Platform | macOS (Darwin), local filesystem, one writer | Linux/Windows, network filesystems, multi-writer coordination |
| Durability | immutable generations, dual Head publication, reopen verification | distributed consensus, replication, automatic repair |
| RDF | mutation through the public Store API, immutable Snapshot reads, exact scans | an arbitrary RDF database feature set |
| Queries | borrowed `odin-sparql` Dataset view | SPARQL Update or query-planner/index stability |
| Provenance | document metadata, chunks, attempts, evidence, review events, and a Snapshot operational digest | source bytes, prompts, credentials, raw model output |
| Indexes | Q6/Q7/Q9 are rebuildable accelerators | index files as authoritative data |
| Maintenance | inspection, backup/restore candidates, dry-run retention | automatic deletion or migration |

## Public surface

Import [`../odin-store/api.odin`](../odin-store/api.odin). The on-disk layout,
manifest encoding, numeric identifiers, extent arrangement, and derived
projections are internal implementation details unless the format document says
otherwise.

Every open validates the selected immutable closure and fails closed for an
unknown, corrupt, or unsupported state. Consumers must keep a separate backup
and restoration process; the Store intentionally does not guess how to repair
data.

## Compatibility posture

`v0.1.0-alpha.1` permits breaking changes before beta. A format reader must
reject a newer or unsupported format rather than reinterpret it. When a future
migration is designed, it will be an explicit, testable operation—not an
implicit open-time side effect.
