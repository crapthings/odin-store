# Source retention and restore boundary

Status: `v0.1.0-alpha.1` policy. It defines the source-retention boundary of
the public Store; it does not introduce a blob store or application-owned
source-content semantics.

## Decision

S6 persists a durable *source identity and evidence ledger*, not source-byte
storage. A document version contains its SHA-256 digest, byte count, approved
locator records, ordered chunk spans/digests, attempts, and evidence links.
The caller retains the original bytes and is responsible for retrieving or
archiving them. The Store never follows a locator, scans a directory, or
silently copies application content into its directory.

This is the right boundary for the planned knowledge-base application: its
scanner/chunker can use an ordinary file tree or a content-addressed archive;
the durable RDF/ledger engine receives explicit immutable inputs. It also keeps
source-content access control, deletion rules, and storage cost under the
application owner's policy instead of making them hidden RDF semantics.

## What a Store backup proves

The backup command reproduces one selected manifest closure: RDF Dataset,
operational ledger, declared Q6/Q7/Q9 indexes, digests, and every source
*reference*. It
pins the selected Snapshot, excludes unreachable work, hashes each copied
file, and fresh-opens the destination. The restore command materializes that
closure only into a new verified candidate directory; an operator must make a
separate, explicit live-path swap. After restore, the engine still proves which
digest, chunk, and attempt grounded each Membership and runs all ledger/RDF
queries.

It does **not** reconstruct `documents/policy-v1.txt` or any other caller
bytes. A restored locator can be unavailable without corrupting the Store; it
only means the application cannot display or re-chunk the retained source until
its own archive supplies bytes that match the recorded document digest.

## Application responsibilities

1. Archive source bytes according to its own retention/deletion policy, ideally
   under their SHA-256 identity.
2. Before reprocessing a recovered source, verify its SHA-256 and byte count
   against the admitted document-version record.
3. Back up and restore the source archive separately from the Store closure.
4. Treat a locator as provenance/a retrieval hint, never as an authority that
   may overwrite an immutable document version.

## Explicit non-feature

`after_content_blob_staged` in Garden W8 names a logical application boundary.
For this external-source policy it maps to “the complete source-grounded S6
closure has been encoded and verified, before the first authority extent is
published.” It does not claim that a blob file exists in the Store.

If a future product needs Store-owned content-addressed blobs, it requires a
new record/manifest feature, independent verification, backup/GC rules,
privacy/deletion semantics, and new crash points. It must not be smuggled into
an operational extent as an implementation detail.
