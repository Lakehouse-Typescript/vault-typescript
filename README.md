# Vault TypeScript — Secrets management server, client and CLI

Store key-value secrets, validate application settings and manage access through the Vault API. Use the typed client in Node.js or a browser and run the server locally for integration tests.

Node.js 22.15+ · [`vault-typescript` on npm](https://www.npmjs.com/package/vault-typescript) · [Quick start](#quick-start) · [Features](https://github.com/Lakehouse-Typescript/vault-typescript/blob/main/FEATURES.md) · [Client and server examples](docs/usage.md) · [Ecosystem](https://github.com/Lakehouse-Typescript/lakehouse-ecosystem-docs) · [Apache 2.0](LICENSE) · [Notices](NOTICE)

<a id="start"></a>

## Quick start

Start the in-memory development server on loopback. Keep the example token local to this test. For persistent storage, see the [server guide](docs/server.md).

```sh
npm install vault-typescript zod
npx vault server -dev -dev-root-token-id=root
```

In a second terminal, save this as `app.mts` in the same directory and run `node --experimental-strip-types app.mts`. The client writes settings, validates the response with Zod and prints `ada`.

```ts
import { VaultClient } from "vault-typescript";
import { z } from "zod";

const vault = new VaultClient({ address: "http://127.0.0.1:8200", token: "root" });
try {
  const kv = vault.kv("secret");
  const login = z.object({ user: z.string(), port: z.number() });
  await kv.write("app", { user: "ada", port: 5432 });
  const secret = await kv.readOrThrow("app", { schema: login, timeout: 2000 });
  console.log(secret.data.user);
} finally {
  await vault.close();
}
```

Read the same field from the CLI. When you see `ada`, press Ctrl+C in the server terminal.

```sh
export VAULT_ADDR=http://127.0.0.1:8200
VAULT_TOKEN=root npx vault kv get -field=user secret/app
```

## A server inside your tests

Start a [temporary test server](docs/usage.md#a-server-inside-your-tests) on an available port. TypeScript resource management closes the client and server at scope exit.

[Client API](docs/client.md) · [Command line](docs/cli.md) · [Compatibility](docs/compatibility.md) · [Contributing](https://github.com/Lakehouse-Typescript/vault-typescript/blob/main/CONTRIBUTING.md)
