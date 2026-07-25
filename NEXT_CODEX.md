# Handoff for the next Codex session

## What exists

This is a newly initialized local Git repository. It contains planning only:

- [`README.md`](README.md): component boundary;
- [`TODO.md`](TODO.md): staged, gated work;
- [`docs/adr/0001-first-store-contract.md`](docs/adr/0001-first-store-contract.md):
  proposed v0.1 decisions that require confirmation.

There is no remote configured and no implementation to preserve. Check
`git status --short --branch` before editing; make the initial commit only
after the planning files are reviewed or adjusted by the user.

## First-session checklist

1. Read this file, the README, TODO, and ADR in full.
2. Inspect current sibling repository state rather than relying on old commit
   IDs:

   ```sh
   for repo in ../odin-rdf ../odin-graph ../odin-sparql ../odin-reasoner ../odin-garden; do
     git -C "$repo" status --short --branch
     git -C "$repo" log -1 --oneline
   done
   ```

3. Ask for or confirm the P0 choices before implementing any persistence code.
   The most important question is the unclean-termination guarantee.
4. Once P0 is accepted, record it in the ADR, pin the actual sibling revisions,
   and create a small experimental API plus end-to-end test—not a broad database
   framework.

## Recommended first question

“For the first `odin-store`, after a machine/process crash immediately after a
successful commit, must we retain the previous complete snapshot, recover the
new commit, or is clean-shutdown persistence sufficient?”

That answer determines whether a simple snapshot/manifest spike is valid or a
recovery protocol is required.

## Do not do these yet

- Do not move `odin-graph` code into this repository.
- Do not force `odin-reasoner`'s internal fact IDs or provenance indexes into
  the Dataset storage schema.
- Do not add WAL, MVCC, multi-process locks, SPARQL Update, or networking until
  a named caller needs them and P4 is completed.
