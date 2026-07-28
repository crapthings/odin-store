# Dependencies

The public alpha is tested with the following exact source revisions:

| Dependency | Revision | Purpose |
| --- | --- | --- |
| Odin compiler | `dev-2026-07` | compiler and test runner |
| [`crapthings/odin-rdf`](https://github.com/crapthings/odin-rdf) | `eac24a8d3251d03cb3fe700e6ffbda0ad1a47ee4` | RDF terms, syntax, Dataset types |
| [`crapthings/odin-sparql`](https://github.com/crapthings/odin-sparql) | `4150774bfecc23ea027036084b1edbd41dad13e5` | SPARQL parser and execution view |

The checkouts are passed as Odin collections. `scripts/test-alpha.sh` assumes
they are sibling directories, or accepts overrides:

```sh
ODIN_RDF_PATH=/path/to/odin-rdf \
ODIN_SPARQL_PATH=/path/to/odin-sparql \
sh scripts/test-alpha.sh
```

Both dependency repositories are MIT licensed. This repository is also MIT
licensed. No dependency source is vendored in this alpha; a future vendored
distribution must preserve the relevant license notices.
