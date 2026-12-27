# Vault TypeScript — Secrets server, client, and CLI

Manage secrets through the Vault API with a TypeScript server, typed client, and command-line tools. The server targets Vault 2.2.3 and runs with zero runtime dependencies.

Node.js 22.15.0+ · [`vault-typescript` on npm][lh-pkg] · [Ecosystem][lh-hub]

[Quick start](#start) · [Features](https://github.com/Lakehouse-Typescript/vault-typescript/blob/main/FEATURES.md) · [Guides](#guides) · [Development](#development) · [License](#license)

- **Server**: key/value, transit, PKI with ACME, SSH, TOTP, databases and identity. Logins with tokens, AppRole, passwords, JWT/OIDC, TLS certificates, LDAP and Kubernetes. Policies, leases, wrapping, audit, quotas and namespaces.
- **Cluster**: three or more servers with built-in Raft storage, automatic failover and snapshots.
- **Client**: every part of the API with types, for Node, browsers, Deno, Bun and workers.
- **Command line**: `vault` supports the standard Vault commands and flags.

Existing tools keep working: the `vault` command line, Terraform, hvac, node-vault and everything else that talks to Vault over HTTP.

## Start

The installed command is `vault`. Its aliases are `vault-ts` and `vault-typescript`.

Use Node.js 22.15 or newer. This example uses Zod for runtime validation.
Any Standard Schema validator works. Start the in-memory server in one
terminal with the development token `root`.

```sh
npm install vault-typescript zod
npx vault server -dev -dev-root-token-id=root
```

In a second terminal in the same directory, save this as `app.mts` and run
`node --experimental-strip-types app.mts`. The first read has a two-second
time budget and prints `ada`.
The second asks for a string where the stored port is a number, so the
validator reports `INVALID_DATA`.

```ts
import { VaultClient, VaultError } from "vault-typescript";
import { z } from "zod";

const vault = new VaultClient({ address: "http://127.0.0.1:8200", token: "root" });
try {
  const kv = vault.kv("secret");
  const login = z.object({ user: z.string(), port: z.number() });
  await kv.write("app", { user: "ada", port: 5432 });
  const secret = await kv.readOrThrow("app", { schema: login, timeout: 2000 });
  console.log(secret.data.user);

  try {
    await kv.readOrThrow("app", { schema: z.object({ port: z.string() }) });
  } catch (error) {
    if (!(error instanceof VaultError) || error.code !== "INVALID_DATA") throw error;
    console.log(error.code); // INVALID_DATA
  }
} finally {
  await vault.close();
}
```

To read the value you just wrote from the CLI, run this in the second
terminal. It prints `ada`. Stop the local server with Ctrl+C when finished.

```sh
export VAULT_ADDR=http://127.0.0.1:8200
VAULT_TOKEN=root npx vault kv get -field=user secret/app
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

- [Client](docs/client.md)
- [Server](docs/server.md): configuration, clusters, automatic unsealing, your own engines
- [Command line](docs/cli.md)
- [Compatibility](docs/compatibility.md): what is included, and what this server does in its own way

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

[CONTRIBUTING.md](CONTRIBUTING.md) shows how to compare the server with a real Vault.

### Check storage recovery

The fixture commits 40 keys and reopens an intact copy of the database,
write-ahead log and progress file. It verifies all 40 keys and checks that
startup detects lost log frames.

```sh
node --experimental-strip-types --test test/wal-recovery.test.ts
```

## License

Apache-2.0. The code is written from public documentation, standards and observed behaviour, see [NOTICE](NOTICE).

[lh-pkg]: https://www.npmjs.com/package/vault-typescript
[lh-hub]: https://github.com/Lakehouse-Typescript/lakehouse-ecosystem-docs
