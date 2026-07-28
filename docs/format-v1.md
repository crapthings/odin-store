# Odin Store format v1

Status: `v0.1.0-alpha.1` protocol reference. The implementation is deliberately
backward-readable: a v1 semantic-only container remains a valid Store, but
cannot accept S6 workflow writes without an explicit format migration.

## Compatibility boundary

The existing mandatory v1 feature bits remain `0x1f`.  S6 reserves the next
required feature bit, `0x20` (`OPERATIONAL_LEDGER`).  A container with that bit
has the same byte order, object framing, checksums, immutable extent naming,
and alternating Head publication protocol as S5.  It additionally requires:

- a nonzero operational digest in the selected Head;
- one `OPERATIONAL_ROOT` manifest record;
- an operational checkpoint closure (including Generation 0); and
- the complete declared Q6/Q7 index set, plus Q9 on newly written
  Generations. Legacy Q6/Q7 closures remain readable during the Q9 migration.
  Q8 has a reserved descriptor but is absent until a caller supplies
  normalized-label suggestion records.

Old containers retain an all-zero operational digest and cannot accidentally
be misread as an S6 workflow container. Native S6 mutation APIs must return a
format/migration error rather than silently writing partial operational data to
such a store.

## Root and extent records

The existing 184-byte `MANIFEST_ROOT` remains semantic-only and unchanged.
S6 adds an immediately following `0x43 OPERATIONAL_ROOT` record:

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 8 | Generation (must equal MANIFEST_ROOT) |
| 8 | 8 × 6 | next Document, Locator, Chunk, Attempt, Evidence-Link, Review IDs |
| 56 | 32 | SHA-256 operational-state digest |
| 88 | 8 | reserved zero |

Operational records occupy their own immutable extents, never the semantic
extent.  The records are append-only and preserve exactly the reference-oracle
identities:

| Type | Record |
| ---: | --- |
| `0x20` | Document Version `(id, SHA-256, bytes, from)` |
| `0x21` | Source Locator `(id, document, locator, from)` |
| `0x22` | Chunk `(id, document, ordinal, digest, offsets, from)` |
| `0x23` | Extraction Attempt `(id, chunk, profile, config digest, candidate graph term ID, from)` |
| `0x24` | Evidence Link `(id, generic Evidence ID, Membership ID, document, locator, chunk, attempt, from)` |
| `0x25` | Review Decision `(id, key, candidate graph term ID, canonical graph term ID, action, reviewed-at, from)` |
| `0x26` | Review–candidate Membership link |
| `0x27` | Review–Evidence-Link link |
| `0x28` | Review–canonical Membership link |
| `0x29` | Operational checkpoint anchor (the required nonempty Generation-0 base record) |

All references are to records in the same selected semantic/operational
Generation closure.  A verifier rejects an unknown ID, a chunk owned by the
wrong document, an attempt owned by the wrong chunk, a generic Evidence record
attached to another Membership, a default graph for an attempt/review, or a
duplicate exact key.

## Manifest ordering and derived indexes

After `MANIFEST_ROOT` and `OPERATIONAL_ROOT`, the manifest keeps its existing
semantic extent refs and four RDF projection refs. It then carries operational
extent refs and operational-index refs. Each index descriptor binds its source
Generation and operational digest, and is rebuilt/verified from the
authoritative operational records.

`Q6_DOCUMENT` maps document digest to its one version, ordered chunks, and
attempt IDs. `Q7_ATTEMPT` maps the exact `(chunk, profile, config digest)` key
to one attempt. `Q8_LABEL` is reserved and cannot exist unless its source
records and caller-owned normalization contract are implemented; it has no
effect on RDF or entity identity. `Q9_CANDIDATE_PROVENANCE` maps a live
`(candidate graph term ID, subject term ID)` to Membership IDs, Memberships to
Evidence-Link IDs, and Membership/Evidence-Link IDs to append-only Review IDs.
It stores no source text and is rebuilt from semantic Membership/Triple and
operational evidence/review authority.

The concrete v1 manifest order is strict:

```text
0x40 MANIFEST_ROOT
0x43 OPERATIONAL_ROOT                 (S6 only)
0x41 SEMANTIC_EXTENT_REF *
0x42 RDF_PROJECTION_REF × 4
0x44 OPERATIONAL_EXTENT_REF +          (checkpoint, then deltas only)
0x45 OPERATIONAL_INDEX_REF(Q6)
0x45 OPERATIONAL_INDEX_REF(Q7)
0x45 OPERATIONAL_INDEX_REF(Q9)         (newly written closures)
```

At Generation 0, the semantic extent and RDF projection portions are empty:
the manifest instead carries the required operational checkpoint plus empty
Q6/Q7/Q9 index headers. A pre-Q9 Q6/Q7 closure remains readable. This is the
only permitted no-projection S6 closure. At
Generation 1 and later all four RDF projections are mandatory. It avoids
inventing derived Gen-0 projections, whose source-generation format is
intentionally nonzero.

`OPERATIONAL_INDEX_REF` is 136 bytes: the normal 88-byte immutable extent
descriptor, followed by `u16 kind`, `u16 version (=1)`, four zero bytes,
`u64 source Generation`, and the 32-byte operational digest.  Its extent has
`Object_Kind = Operational_Index`, source Generation equal to the manifest,
and record sequences starting at one.  Q8 has an enum value but is rejected in
this version: an absent caller-owned source contract must not be represented by
an empty or speculative label index.

Every index extent starts with its 48-byte `0x80` header: `u16 kind`, `u16
version (=1)`, four zero bytes, source Generation, and operational digest.

| Index | Row types | Required canonical order |
| --- | --- | --- |
| Q6 document | `0x81` `(document ID, document SHA-256)`; `0x82` `(document ID, chunk ID, ordinal)`; `0x83` `(document ID, chunk ID, attempt ID)` | all document rows by document digest; all chunk rows by document digest then ordinal; all attempt rows by document digest, chunk ordinal, then attempt ID |
| Q7 attempt | `0x84` `(attempt ID, chunk ID, config SHA-256, profile field)` | chunk ID, profile bytes, config digest |
| Q9 candidate provenance | `0x85` `(candidate graph term ID, subject term ID, live Membership ID)`; `0x86` `(Membership ID, Evidence-Link ID)`; `0x87` `(Membership ID, Review ID)`; `0x88` `(Evidence-Link ID, Review ID)` | `0x85`: graph, subject, Membership; `0x86`: Membership, Evidence-Link; `0x87`: Membership, Review; `0x88`: Evidence-Link, Review |

Q6 emits a document row even when its version has no chunks, and a chunk row
even when it has no attempts. Thus row equality, not a count shortcut, proves
that both indexes are complete and contain no invented IDs.

Every S6 logical commit writes and verifies all authoritative semantic and
operational extents plus their required derived projections before manifest and
Head publication. A crash therefore exposes either the prior whole
Generation or the new whole Generation, never a partially admitted document.

## Required verification sequence

1. Parse Format and selected Head; select legacy or operational mode from the
   required feature bit, not from a best-effort record guess.
2. Verify object framing/digests and manifest order/addresses.
3. Replay the semantic closure exactly as S5, then replay the operational
   closure against that semantic state and the operational high waters.
4. Recompute the S2 Dataset and semantic-ledger digests, then the S6
   operational digest; all three must match manifest/Head.
5. Rebuild Q6/Q7 and, when declared, Q9; compare ordered rows and source
   bindings to every persisted index extent. Q8 is unavailable in this
   protocol version.

The native loader may build RAM lookup maps only after this independent
verification succeeds. Those maps are not persistent authority.

## Implemented verification boundary

The format package now has `verify_operational_container`, a separate
read-only full-closure verifier. It verifies the selected Head and manifest,
semantic extent closure and all four RDF projections, operational replay and
operational digest, then exact Q6/Q7 and declared-Q9 index reconstruction. Its differential
vector drives the same two-generation document/admission/evidence/review flow
through `reference/` and the binary record sequence; their operational digests
are equal. It also rejects validly checksummed but semantically impossible
review payloads, invented index IDs, wrong retry-key bytes, malformed Q9
provenance/review rows, and Q6/Q7/Q9 manifest-order reversal.

The older `verify_container`, `verify_semantic_container`, and
`verify_projection_container` deliberately still return `Feature` for an S6
container: their call signatures cannot receive all required operational and
index extents. A native loader must call the full S6 closure verifier instead;
this prevents a partial inspector from certifying an operational store.

The native kernel uses that verifier for the anchor-only Generation-0 S6
bootstrap, the deterministic nonempty Generation-1 fixture, and every S6
transaction before Head publication. An S6 commit currently materializes full
semantic and operational checkpoints, four RDF projections, and Q6/Q7/Q9 index
extents, then switches Head only after the proposed whole closure verifies.
`Store` and `Snapshot` own the decoded ledger metadata/records plus owned
decoded Q6/Q7/Q9 index rows. The private candidate/evidence and review-history
reader uses Q9's canonical ranges only after the independent verifier accepts
the full closure; a legacy Q6/Q7 container explicitly retains the direct
authority-scan path. All index rows are loaded only after the independent
full-closure verifier accepts their source extent bytes. The legacy RDF-only
transaction API remains rejected for S6 stores; callers must use the atomic
S6 admission/review transaction boundary.
