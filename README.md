# Vault TypeScript - Manage secrets with a typed client, CLI and local server

Load settings from Vault and check their types before your application uses them. The package includes a typed client for Node.js and browsers, a CLI for managing access and a local server for integration tests.

Node.js 22.15+ · [`vault-typescript` on npm](https://www.npmjs.com/package/vault-typescript) · [Quick start](#quick-start) · [Install from source](#install-from-source) · [CLI](#command-line) · [Features](https://github.com/Lakehouse-Typescript/vault-typescript/blob/main/FEATURES.md) · [Client and server examples](docs/usage.md) · [Ecosystem](https://github.com/Lakehouse-Typescript/lakehouse-ecosystem-docs) · [Apache 2.0](LICENSE) · [Notices](NOTICE)

<a id="start"></a>

## Quick start

Write a secret through the TypeScript client and read it back with the CLI. In your first terminal, install the client and Zod. Start the in-memory server on `127.0.0.1` using the example root token only for this local test. The [server guide](docs/server.md) covers persistent storage.

```sh
npm install vault-typescript zod
npx vault server -dev -dev-root-token-id=root
```

In a second terminal, save this as `app.mts` in the same directory. The client stores a username and port. On the way back, Zod checks that the username is a string and the port is a number.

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

Run `node --experimental-strip-types app.mts`. It prints `ada`. You can check the same field from the CLI.

```sh
export VAULT_ADDR=http://127.0.0.1:8200
VAULT_TOKEN=root npx vault kv get -field=user secret/app
```

When the CLI also prints `ada`, press Ctrl+C in the server terminal.

## A server inside your tests

Start a [temporary test server](docs/usage.md#a-server-inside-your-tests) on an available port. TypeScript resource management closes the client and server at scope exit.

## Command line

Run `npx vault --help` to see available options. Run `npx vault --version` to check the installed version.

With the local server running, use `npx vault status -format=json` to read its initialization and seal status in a script. Use the same server address as the client example.

[Client API](docs/client.md) · [Command line](docs/cli.md) · [Compatibility](docs/compatibility.md) · [Contributing](https://github.com/Lakehouse-Typescript/vault-typescript/blob/main/CONTRIBUTING.md)

## Install from source

### Run the local CLI

After `npm install` and `npm run build` in the repository root, use these commands to see the options and version for `vault`.

```sh
npm run --silent cli -- --help
npm run --silent cli -- --version
```

### Test the npm archive

Pack the checkout and install the archive in a temporary project. The final command prints the version of `vault` from that project.

```sh
npm install
app=$(mktemp -d)
npm pack --silent --pack-destination "$app"
npm --prefix "$app" install "$app"/*.tgz
"$app/node_modules/.bin/vault" --version
```
