# The client

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](usage.md)

The client is the main export of the package. It runs on platform APIs in Node, browsers, Deno, Bun and workers.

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
- For an absent path, `read` returns `undefined`. Use `readOrThrow` to handle that case with the `NOT_FOUND` error code.
- Every method takes call options as its last argument: `signal`, `timeout`, `retries`, `token`, `namespace` and `headers`.
- Durations go in as seconds or as text such as `"15m"`. They come back as seconds. Time limits of the client are milliseconds.

Each result includes the full server response in a non-enumerable `raw` field. The result also retains new fields beyond the current type declarations.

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

`vault.login` manages the session. The client adopts the token, renews it about two thirds of the way through its lifetime, then signs in again at the renewal limit. If the server rejects a token earlier, all waiting calls share a single new login.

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

Use `vault.kv()` for versioned secrets and `vault.kvV1()` for the KV v1 engine.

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

Schema validation errors use `INVALID_DATA`. The message identifies the fields to check. Validation libraries may quote secret values in their explanations, so those details stay in `error.raw`. Built-in logs omit this field. Treat it as sensitive in your own logging.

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

| Code | What to check |
| --- | --- |
| `BAD_REQUEST` | Validate the request fields against the endpoint’s requirements |
| `CAS_MISMATCH` | Read the current version and reconcile the changes before writing again |
| `PERMISSION_DENIED` | Check the token’s policy for the requested path and operation |
| `INVALID_TOKEN` | Verify that the token is recognized and current |
| `NOT_FOUND` | Confirm that the selected path contains the requested entry |
| `UNKNOWN_ROUTE` | Check the engine’s mount path |
| `UNSUPPORTED_OPERATION` | Choose an endpoint that handles the requested operation. |
| `PRECONDITION_FAILED` | Wait for the node to apply the latest write |
| `TOO_LARGE` | Reduce the request size to fit the server's limit |
| `RATE_LIMITED` | Use `retryAfter` to find the wait time in seconds |
| `SEALED`, `NOT_INITIALIZED` | Ask the operator to check the server's initialization and seal status |
| `UNAVAILABLE`, `SERVER_ERROR` | Check server health and use the request ID, when available, to find the request in the logs |
| `TIMEOUT` | Check the request deadline and whether the operation completed on the server |
| `ABORTED` | Check the caller's abort signal and whether the session is still open |
| `NETWORK` | Verify the address and connectivity from the client |
| `REDIRECT_REFUSED` | A redirect would take your token to an unknown host |
| `MFA_REQUIRED` | The login needs a second factor |
| `INVALID_RESPONSE` | Verify that the configured endpoint returns a Vault response |
| `INVALID_DATA` | Match the secret’s fields and data types to the supplied schema |
| `INVALID_ARGUMENT` | Check the value and its encoding before retrying |

Errors also include `status`, server messages in `errors`, `requestId`, `method`, `path` and `cause`. Error messages omit tokens.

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

The client follows redirects to the active node only for hosts in `address` or `redirectHosts`. It blocks tokens on HTTPS-to-HTTP redirects, including redirects to listed hosts.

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

The browser entry uses standard web APIs. Allow the page on the server first.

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
