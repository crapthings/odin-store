# @crapthings/odin-store

> **Status:** read-only alpha for the local `odin-stored` daemon.
>
> **Role:** the JavaScript entry point for opening a project Store without
> exposing its socket locator or daemon protocol.
>
> **Not:** a separate database, a remote client, or a replacement for the
> native `odin-store` API.

```ts
import { OdinStore } from '@crapthings/odin-store';

const store = await OdinStore.open();
const status = await store.status();
```

`open()` resolves `.odin/store` and its private sibling runtime. Passing
`{ path }` changes the Store directory, not the daemon transport. The current
alpha attaches to an already managed local `odin-stored` process; binary
distribution and automatic startup are the next milestone.

## Scope

- verified `status()` with Store format, generation, and digest identity;
- one bounded named-graph `read()` from a single daemon Snapshot response; and
- stable JavaScript errors that distinguish runtime, Store, and wire failures.

## Boundaries

- no endpoint, socket-path, or bridge-binary option in the public API;
- no write API until the daemon has a versioned schema-neutral transaction-plan
  operation; and
- no SKOS, model, source-text, or application-policy API.

## Development

```sh
npm test
```

The package has no runtime dependency. Tests use a temporary Unix-socket daemon
fixture and do not open a real Store.

## License

[MIT](../../LICENSE)
