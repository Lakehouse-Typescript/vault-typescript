# Vault TypeScript — Client and server examples

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md)

## Validate secret fields

To inspect a schema mismatch in the [client example](../README.md#start), add `VaultError` to the imports from `vault-typescript`. Insert this check after the first read and before the `finally` block. The stored port is a number.

```ts
try {
  await kv.readOrThrow("app", { schema: z.object({ port: z.string() }) });
} catch (error) {
  if (!(error instanceof VaultError) || error.code !== "INVALID_DATA") throw error;
  console.log(error.code); // INVALID_DATA
}
```

## A server inside your tests

A development server lives in memory, starts in a few milliseconds and is gone at the end of the block.

```ts
import { VaultClient } from "vault-typescript";
import { startServer } from "vault-typescript/server";

await using server = await startServer({ dev: { listenAddress: "127.0.0.1:0" } });
await using vault = new VaultClient({ address: server.url, token: server.rootToken });

await vault.sys.mounts.enable("transit", { type: "transit" });
await vault.transit().keys.write("orders", { type: "aes256-gcm96" });
const sealed = await vault.transit().encrypt("orders", "4111 1111 1111 1111");
```

## Guides

- [Client](client.md)
- [Server](server.md): configuration, clusters, automatic unsealing, your own engines
- [Command line](cli.md)
- [Compatibility](compatibility.md): what is included, and what this server does in its own way

## Budget an individual call

```js
async function readSettings(vault, signal) {
  return vault.kv("secret").read("app/settings", { timeout: 2000, retries: 1, signal });
}
```

Call options override the scoped client's settings, which inherit the
connection defaults. This read allows a first attempt and one retry within
two seconds total. If the first attempt takes 1,200 ms and backoff takes
300 ms, at most 500 ms remains. The caller's signal can stop the wait
earlier. `attemptTimeout` separately bounds an eligible attempt when
another endpoint is available.

## Handle errors

Import `VaultError` and `isVaultError` from `vault-typescript` or
`vault-typescript/errors`. Use `isVaultError(error, "INVALID_DATA")` to narrow
a decoding failure.

## Development

```sh
npm ci
npm run typecheck
npm test
npm run build
```

[CONTRIBUTING.md](../CONTRIBUTING.md) shows how to compare the server with a real Vault.

### Check storage recovery

The fixture commits 40 keys and reopens an intact copy of the database,
write-ahead log and progress file. It verifies all 40 keys and checks that
startup detects lost log frames.

```sh
node --experimental-strip-types --test test/wal-recovery.test.ts
```
