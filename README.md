# vault-typescript

Node.js 22.15.0+ · [npm][lh-pkg] · [Ecosystem][lh-hub]

A secrets server that speaks the API of Vault 2.2.3, a typed client and a command line, all in TypeScript and without a single runtime dependency.

- **Server**: key/value, transit, PKI with ACME, SSH, TOTP, databases and identity. Logins with tokens, AppRole, passwords, JWT/OIDC, TLS certificates, LDAP and Kubernetes. Policies, leases, wrapping, audit, quotas and namespaces.
- **Cluster**: three or more servers with built-in Raft storage, automatic failover and snapshots.
- **Client**: every part of the API with types, for Node, browsers, Deno, Bun and workers.
- **Command line**: `vault-ts` takes the commands and flags of `vault`.

Existing tools keep working: the `vault` command line, Terraform, hvac, node-vault and everything else that talks to Vault over HTTP.

[Start](#start) · [Guides](#guides) · [Development](#development) · [Changelog](CHANGELOG.md) · [License](#license)

## Start

Node.js 22.15 or newer is all you need.

```sh
npm install vault-typescript
npx vault-ts server -dev -dev-root-token-id=root
```

```ts
import { VaultClient } from "vault-typescript";

await using vault = new VaultClient({ address: "http://127.0.0.1:8200", token: "root" });

await vault.kv("secret").write("app", { user: "ada", password: "s3cret" });
const secret = await vault.kv("secret").read<{ user: string; password: string }>("app");
console.log(secret?.data.user);
```

Or without any code:

```sh
export VAULT_ADDR=http://127.0.0.1:8200
npx vault-ts kv get -field=user secret/app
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

## Development

```sh
npm ci
npm run typecheck
npm test
npm run build
```

[CONTRIBUTING.md](CONTRIBUTING.md) shows how to compare the server with a real Vault.

## License

Apache-2.0. The code is written from public documentation, standards and observed behaviour, see [NOTICE](NOTICE).

[lh-pkg]: https://www.npmjs.com/package/vault-typescript
[lh-hub]: https://github.com/Lakehouse-Typescript/lakehouse-ecosystem-docs
