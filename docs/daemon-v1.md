# `odin-stored` local daemon v1

Status: experimental local service boundary; not part of the alpha Store API.

`odin-store` remains an embedded library that opens a local Store directory.
`odin-stored` is an Odin executable that owns one such open Store and exposes a
strictly local Unix-domain socket. It does not listen on TCP, accept remote
connections, expose Store paths to clients, or turn the alpha into a
multi-writer database server.

```sh
odin run cmd/odin-stored -- STORE_PATH SOCKET_PATH
```

The daemon refuses to replace an existing filesystem entry at `SOCKET_PATH`.
An operator must inspect and remove a stale socket deliberately before restart.

## Framing and v1 request

Each connection carries exactly one request and one response. Both are UTF-8
JSON prefixed by an unsigned four-byte big-endian byte length. Frames above
64 KiB are rejected.

v1 operations are Snapshot status and a bounded schema-neutral named-graph
scan. Status is:

```json
{"protocol_version":"odin-store-daemon/v1","operation":"status"}
```

The successful response includes the verified format major/minor version,
whether the operational ledger feature is present, the Snapshot generation,
and dataset, ledger, and operational digests. The daemon opens and closes a
Snapshot for this request; it does not return an unpinned mutable Store head.

`snapshot_scan` requires a named graph, an optional distinct IRI subject list,
and `max_facts` from 1 to 1,000:

```json
{
  "protocol_version":"odin-store-daemon/v1",
  "operation":"snapshot_scan",
  "graph":"urn:example:canonical",
  "subjects":[],
  "max_facts":1000
}
```

The response returns raw RDF terms plus the generation and all three digests
from the same Snapshot. It does not recognize SKOS, run a reasoner, infer
relations, build a text index, or choose an application projection. A request
that reaches its fact limit fails without returning a partial result.

## Deliberate next operations

`candidate_review_read` and `publish_thesaurus_review` will be added only after
each has a bounded request shape, response limit, Snapshot identity, and
integration test. Existing bridge executables remain the supported path for
those operations until then.
