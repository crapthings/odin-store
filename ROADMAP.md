# odin-store roadmap

## v0.1.0-alpha.1 — current

The first public alpha validates a deliberately narrow local-store contract:

- immutable RDF Dataset snapshots with atomic generation publication;
- fail-closed reopening and selected-closure verification;
- exact scans and the borrowed `odin-sparql` Dataset view;
- document, chunk, extraction-attempt, evidence, and review-event provenance;
- rebuildable Q6/Q7/Q9 indexes, with Q9 used only as an acceleration layer;
- inspection, backup/restore candidates, and dry-run retention planning.

This release is macOS-only, single-writer, and local-directory based. See
[`docs/alpha-scope.md`](docs/alpha-scope.md) for the compatibility boundary.

## Before beta

- Add Linux and Windows writer-lock implementations with a platform test
  matrix.
- Publish a versioned package/dependency distribution story instead of sibling
  checkouts.
- Harden crash, backup, restore, and operational-index compatibility tests for
  external users.
- Decide whether an embeddable query/index API belongs in the stable surface.

## Explicitly deferred

- network serving, replication, clustering, and multi-writer coordination;
- SPARQL Update and a general-purpose transaction API;
- automatic source-content retention or deletion;
- LLM ingestion, prompt storage, credentials, raw model output, and any
  application-specific SKOS workflow;
- format migration or best-effort recovery of unsupported/corrupt state.

Those are separate layers or future design decisions, not implied alpha
commitments.
