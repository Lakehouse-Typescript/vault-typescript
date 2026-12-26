# The client

The client is the main export of the package. It runs in Node, browsers, Deno, Bun and workers, and it needs no other packages.

```ts
import { VaultClient } from "vault-typescript";

const vault = new VaultClient({ address: "https://vault.example.com:8200" });
await vault.login.approle({ roleId: "…", secretId: "…" });

await vault.kv("secret").write("app", { user: "ada", password: "…" });

const secret = await vault.kv("secret").read<{ user: string; password: string }>("app");
console.log(secret?.data.user);

await vault.close();
```

`close()` revokes the token, ends all leases of the client and closes its connections. With `await using` this happens on its own at the end of the block:

```ts
import { VaultClient } from "vault-typescript";

await using vault = new VaultClient({ address: "https://vault.example.com:8200" });
```

## How it is built

- Everything that can be mounted anywhere is a function that takes its path: `vault.kv("secret")`, `vault.transit()`, `vault.pki("pki_int")`, `vault.auth.approle()`. Without a path you get the usual one.
- Fixed parts of the server are fields: `vault.sys`, `vault.identity`, `vault.cubbyhole`, `vault.auth.token`.
- Names are in camelCase. The client translates them, and it keeps the keys of your secrets and metadata as they are.
- Things with a name share the same methods: `read`, `readOrThrow`, `write`, `list`, `entries` and `delete`.
- `read` gives `undefined` for something that is missing. `readOrThrow` throws an error with the code `NOT_FOUND`.
- Every method takes call options as its last argument: `signal`, `timeout`, `retries`, `token`, `namespace` and `headers`.
- Durations go in as seconds or as text such as `"15m"`. They come back as seconds. Time limits of the client are milliseconds.

Every result has a hidden field `raw` with the whole answer of the server. New fields that the types do not know yet are in the result too.

```ts
const key = await vault.transit().keys.readOrThrow("orders");
console.log(key.latestVersion, key.raw["request_id"]);
```

## Settings

| Option | Meaning | Default |
| --- | --- | --- |
| `address` | Address of the server, or several addresses of one cluster | |
| `token` | A token, or a function that gives one for each call | none |
| `namespace` | Namespace for every call | none |
| `timeout` | Milliseconds for a whole call, repeats included | 60 000 |
| `attemptTimeout` | Milliseconds for one of several addresses before a read moves on | 10 000 |
| `retries` | How often a failed call is repeated where that is safe | 3 |
| `retryDelay` | Shortest and longest wait between repeats | 250 and 5 000 |
| `redirectHosts` | Further hosts that a redirect may lead to with your token | none |
| `readYourWrites` | A standby answers with your own writes | on |
| `bigints` | Whole numbers beyond 2^53 come as `bigint` | off |
| `headers` | Headers for every call | none |
| `transport` | How calls travel | `fetch` |
| `hooks` | Functions that see every call, for logs and metrics | none |

`VaultClient.fromEnv()` reads the usual variables in Node, Bun and Deno: `VAULT_ADDR`, `VAULT_AGENT_ADDR`, `VAULT_TOKEN`, `VAULT_NAMESPACE`, `VAULT_CLIENT_TIMEOUT`, `VAULT_MAX_RETRIES`, `VAULT_CACERT`, `VAULT_CACERT_BYTES`, `VAULT_CAPATH`, `VAULT_CLIENT_CERT`, `VAULT_CLIENT_KEY`, `VAULT_TLS_SERVER_NAME`, `VAULT_SKIP_VERIFY` and `VAULT_PROXY_ADDR`. The same names with `BAO_` work too. Your own options go first.

```ts
import { VaultClient } from "vault-typescript";

const vault = VaultClient.fromEnv();
const team = VaultClient.fromEnv({ namespace: "team-a", timeout: 10_000 });
```

`with()` makes a copy with other settings on the same connections:

```ts
const team = vault.with({ namespace: "team-a" });
const names = await team.kv().list();

const guest = vault.with({ token: null });
console.log(await guest.sys.isInitialized());
```

## Logging in

`vault.login` logs in and keeps the login good. The client uses the new token, renews it after about two thirds of its life, and logs in again when it cannot live longer. When the server refuses the token in between, one new login serves all waiting calls.

```ts
import { readFile } from "node:fs/promises";

const session = await vault.login.kubernetes(async () => ({
  role: "app",
  jwt: await readFile("/var/run/secrets/kubernetes.io/serviceaccount/token", "utf8"),
}));

session.on("login", (info) => console.log("new token with", info.policies));
session.on("failed", (error) => console.warn("the next try comes on its own", error));
console.log(session.expiresAt);
```

There are `approle`, `userpass`, `ldap`, `jwt`, `kubernetes`, `cert`, `token` and `custom`. Credentials are values, or a function that fetches them for each login. `mount` names another path, and `mfa` answers a second factor:

```ts
import { createInterface } from "node:readline/promises";

const terminal = createInterface({ input: process.stdin, output: process.stdout });
await vault.login.userpass({ username: "ada", password: "…" }, {
  mount: "staff",
  mfa: async ({ mfaConstraints }) => {
    const [rule] = Object.values(mfaConstraints);
    return { [rule!.any[0]!.id]: [await terminal.question("Code: ")] };
  },
});
```

A token from elsewhere works with `token`. A function runs for each call, which suits a file that Vault Agent keeps fresh:

```ts
import { readFile } from "node:fs/promises";
import { VaultClient } from "vault-typescript";

const vault = new VaultClient({
  address: "https://vault.example.com:8200",
  token: () => readFile("/run/vault/token", "utf8"),
});
```

## Secrets

`vault.kv()` is the engine with versions, `vault.kvV1()` the one without.

```ts
const kv = vault.kv("secret");

const { version } = await kv.write("app/db", { user: "ada", password: "…" });
await kv.patch("app/db", { user: "grace" });
await kv.write("app/db", { user: "joan" }, { cas: version + 1 });

const old = await kv.read("app/db", { version: 1 });
console.log(old?.data, old?.createdTime);

await kv.delete("app/db");
await kv.undelete("app/db", [3]);
```

`update` reads a secret, changes it and writes it back. When somebody else was faster, it starts over with the new value:

```ts
await vault.kv().update<{ visits: number }>("counter", (now) => ({ visits: (now?.visits ?? 0) + 1 }));
```

The timeout for `update` covers all reads, your function, writes and waits between
conflicts. Your function can run more than once, so keep side effects out of it.
If the call times out or you cancel it while the function is running, the client
ignores its result. A write already sent to the server may still take effect.

`walk` goes through all folders, `entries` through one of them:

```ts
for await (const path of vault.kv().walk("app")) console.log(path);
```

Pass a schema to check a secret and get its type at the same time. Every library with [Standard Schema](https://standardschema.dev) works, such as Zod, Valibot or ArkType:

```ts
import { z } from "zod";

const login = z.object({ user: z.string(), port: z.number() });
const secret = await vault.kv().readOrThrow("app/db", { schema: login });
console.log(secret.data.port + 1);
```

When a secret does not fit, the error has the code `INVALID_DATA`. Its message names the fields. Libraries may quote values in their reasons, so these are in `error.raw`, which logs leave out.

## Secrets that change

`watchSecret` reads a secret and keeps it fresh. It renews a lease as long as it can, and calls your function again when it needs a new one. Certificates are replaced before they end. Secrets without a lease are read again every minute, or as often as `interval` says.

```ts
await using user = await vault.watchSecret(() => vault.database().createCredentials("app"));
console.log(user.value.username, user.value.password);

user.on("change", (next) => console.log("now as", next.username));
user.on("failed", (error) => console.warn("the old one stays for now", error));
```

A watcher is also a loop over the current value and each new one:

```ts
await using config = await vault.watchSecret(() => vault.kv().readOrThrow<{ color: string }>("app"), { interval: 30_000 });
for await (const { data } of config) console.log(data.color);
```

`keepLease` keeps a single lease alive and revokes it at the end:

```ts
const user = await vault.database().createCredentials("report");
await using lease = vault.keepLease(user.lease, { increment: "1h" });
lease.on("expired", () => console.log("time for a new user"));
```

Closing a watcher or a lease ends the secret on the server. This takes a policy with `update` on `sys/leases/revoke`. Without it, the secret ends together with the token.

Timers of sessions and watchers let your process end.

## Encryption

```ts
const transit = vault.transit();
await transit.keys.write("orders", { type: "aes256-gcm96" });

const { ciphertext } = await transit.encrypt("orders", "card 4242", { associatedData: "order 17" });
const text = await transit.decryptText("orders", ciphertext, { associatedData: "order 17" });

const { signature } = await transit.sign("releases", "sha256 of the file");
const good = await transit.verify("releases", "sha256 of the file", signature);
console.log(text, good);
```

Text and bytes both work as input, and base64 is taken care of. `encryptBatch`, `decryptBatch`, `signBatch` and `verifyBatch` handle many items in one call. `transit.keys.import` brings your own key, wrapped on your machine.

## Certificates and SSH

```ts
const pki = vault.pki("pki_int");
await pki.roles.write("web", { allowedDomains: ["example.com"], allowSubdomains: true, maxTtl: "720h" });

const { certificate, privateKey, serialNumber } = await pki.issue("web", { commonName: "www.example.com", ttl: "24h" });
await pki.revoke(serialNumber);

const { signedKey } = await vault.ssh().sign("admin", "ssh-ed25519 AAAA…", { validPrincipals: ["ubuntu"] });
console.log(certificate, privateKey, signedKey);
```

## Handing over a secret

`wrap` puts the answer of any call into a token that works once. The receiver checks where it was made and opens it:

```ts
const wrapped = await vault.wrap("5m", (v) => v.auth.approle().generateSecretId("app"));

const { data } = await vault.sys.wrapping.unwrap<{ secret_id: string }>(wrapped.token, {
  creationPath: "auth/approle/role/app/secret-id",
});
console.log(data.secret_id);
```

## Running a server

```ts
const { sys } = vault;

const { keys, rootToken } = await sys.init({ secretShares: 5, secretThreshold: 3 });
for (const key of keys.slice(0, 3)) await sys.unseal(key);
vault.setToken(rootToken);

await sys.audit.enable("file", { type: "file", options: { file_path: "/var/log/vault.log" } });
await sys.mounts.enable("secret", { type: "kv", options: { version: "2" } });
await sys.policies.write("app", 'path "secret/data/app/*" { capabilities = ["read"] }');
console.log(await sys.capabilities(["secret/data/app/db"]));
```

Snapshots of the built-in storage are streams, so they fit in any memory:

```ts
import { createReadStream, createWriteStream } from "node:fs";
import { pipeline } from "node:stream/promises";

await pipeline(await vault.sys.raft.snapshot(), createWriteStream("vault.snap"));
await vault.sys.raft.restore(createReadStream("vault.snap"));
```

For snapshots, `sys.monitor()` and other streamed responses, `timeout` and
`attemptTimeout` apply until the response headers arrive. Pass a `signal` to
stop a download or monitor after it starts.

## Everything else

`request` reaches every endpoint, with the field names of the server:

```ts
await vault.request("POST", "aws/config/root", { body: { access_key: "…", secret_key: "…" } });
const { data, lease } = await vault.request<{ access_key: string }>("GET", "aws/creds/deploy");
console.log(data.access_key, lease?.duration);
```

## Errors

Every error is a `VaultError`. Its `code` is a string that you can compare:

```ts
import { isVaultError } from "vault-typescript";

try {
  await vault.kv().write("app", { color: "blue" }, { cas: 3 });
} catch (error) {
  if (isVaultError(error, "CAS_MISMATCH")) console.log("somebody else was faster");
  else if (isVaultError(error, "RATE_LIMITED")) console.log("again in", error.retryAfter, "seconds");
  else throw error;
}
```

| Code | Meaning |
| --- | --- |
| `BAD_REQUEST` | The server did not accept the values |
| `CAS_MISMATCH` | The secret changed in between |
| `PERMISSION_DENIED` | The policies of the token do not allow this |
| `INVALID_TOKEN` | The token is unknown or has ended |
| `NOT_FOUND` | There is nothing at this path |
| `UNKNOWN_ROUTE` | No engine is mounted there |
| `UNSUPPORTED_OPERATION` | Choose an endpoint that handles the requested operation. |
| `PRECONDITION_FAILED` | The node does not have your last write yet |
| `TOO_LARGE` | The request is larger than the server allows |
| `RATE_LIMITED` | Too many calls. `retryAfter` holds the seconds to wait |
| `SEALED`, `NOT_INITIALIZED` | The server needs its operators first |
| `UNAVAILABLE`, `SERVER_ERROR` | The server has a problem |
| `TIMEOUT` | The time limit is over |
| `ABORTED` | Your signal stopped the call, or the session is closed |
| `NETWORK` | The connection failed |
| `REDIRECT_REFUSED` | A redirect would take your token to an unknown host |
| `MFA_REQUIRED` | The login needs a second factor |
| `INVALID_RESPONSE` | The answer does not come from a Vault server |
| `INVALID_DATA` | Your schema did not accept the secret |
| `INVALID_ARGUMENT` | A value cannot be sent |

An error also has `status`, `errors` with the texts of the server, `requestId`, `method`, `path` and `cause`. Messages never hold a token.

## Repeats and several addresses

The client repeats a call when that is safe:

- Rate limits are repeated after the time that the server asks for.
- Refused connections are repeated for every call, because nothing was sent.
- Lost connections and the answers 502, 503 and 504 are repeated for calls that have the same effect twice. A write that may have happened runs once, and its error says so.

Give several addresses of a cluster, and the client stays with one that works. A read leaves a silent address after `attemptTimeout`. Before a write the client asks an address for its health first.

```ts
import { VaultClient } from "vault-typescript";

const vault = new VaultClient({
  address: ["https://vault-1.example.com:8200", "https://vault-2.example.com:8200", "https://vault-3.example.com:8200"],
  redirectHosts: ["*.vault.example.com"],
  hooks: { onRetry: ({ path, error }) => console.warn("again:", path, error.code) },
});
```

Redirects to the active node are followed when its host is in `address` or in `redirectHosts`. The token never goes from https to http.

## Certificates, sockets and proxies in Node

`fetch` is the default transport. `nodeTransport` adds own authorities, client certificates, Unix sockets and proxies. `fromEnv()` uses it on its own.

```ts
import { VaultClient } from "vault-typescript";
import { nodeTransport } from "vault-typescript/node";

const vault = new VaultClient({
  address: "https://vault.example.com:8200",
  transport: (address) => nodeTransport({
    address,
    caFile: "/etc/vault/ca.pem",
    certFile: "/etc/vault/client.pem",
    keyFile: "/etc/vault/client.key",
  }),
});
await vault.login.cert();
```

It follows `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`. A socket has an address such as `unix:///run/vault.sock`.

## Browsers

The main entry holds no modules of Node. Allow the page on the server first:

```ts
await vault.sys.config.cors.write({
  allowedOrigins: ["https://admin.example.com"],
  allowedHeaders: ["X-Vault-Namespace", "X-Vault-Wrap-TTL"],
});
```

For the smallest bundle, use a bare connection with the parts you need:

```ts
import { Kv, VaultConnection } from "vault-typescript";

const connection = new VaultConnection({ address: "https://vault.example.com:8200", token: "…" });
const kv = new Kv(connection, "secret");
console.log(await kv.list());
```
