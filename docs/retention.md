# Retention and dry-run reachability policy

Status: `v0.1.0-alpha.1` policy. It exposes physical reachability but
deliberately does not reclaim any file.

## Current rule

The selected Head's closure is the only currently published authority. A
dry-run inventory reports its `FORMAT`, both Head slots, selected manifest, and
all referenced semantic/projection/operational/index extents. Any other extent
or manifest is reported as *unreferenced from the selected Head*.

“Unreferenced” does not mean “safe to delete.” In the current full-checkpoint
writer, previous generations intentionally leave manifests and extents behind.
They are useful diagnostic/history material until a later retention policy and
reclaimer are qualified. Staging entries are likewise merely observed; they
are never promoted to authority or removed by the report.

## Pin and retention rule

An in-process `Snapshot` pins its selected closure. `retention_status` reports
that Store's local pin count so an embedded caller can see why reclaim must not
begin. The command-line report opens a fresh Store and therefore normally shows
zero local pins; it cannot make a claim about another process because
cross-process reader pins are intentionally unsupported.

For this slice, `reclaim-allowed` is always `false`, including when the count
is zero. Before that can change, the engine needs all of the following:

1. a declared multi-Generation retention window and an operator-visible way to
   select/inspect retained generations;
2. a reclaimer that proves a candidate is outside every retained closure and
   has no local Snapshot pin;
3. crash, permission, ENOSPC, sync-failure, and restore evidence for every
   destructive transition; and
4. a compaction design that preserves Dataset, ledger, operational digest, and
   Q6/Q7 results across the new checkpoint closure.

## Operator command

```sh
odin-store-inspect retention STORE_PATH
```

It first opens the Store through the normal independent S6 verifier, then
reports selected generation, local pins, reachable files/bytes, unreferenced
extent/manifest candidates, staging observations, and `reclaim-allowed=false`.
It neither follows source locators nor writes, moves, deletes, repairs, or
compacts a Store.
