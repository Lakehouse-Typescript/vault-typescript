# Compatibility

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](usage.md)

The yardstick is Vault 2.2.3 Community. The same requests went to both servers side by side, and every answer was compared: status, fields, types and texts.

## Included

| Part | What you get |
|---|---|
| Secrets engines | `kv` 1 and 2, `transit`, `pki` with ACME, `ssh`, `totp`, `database`, `identity`, `cubbyhole` |
| Databases | PostgreSQL, MySQL and MariaDB, Redis and Valkey |
| Logins | `token`, `approle`, `userpass`, `jwt`, `oidc`, `cert`, `ldap`, `kubernetes` |
| Second factors | TOTP, Duo, Okta, PingID |
| Server | Policies with parameters and templates, leases, response wrapping, password policies, quotas, lockout, file, socket and syslog audit, metrics |
| Storage | `raft` for one server or a cluster, `file` for one server, `inmem` for tests |
| Seals | Key shares, `transit`, `static`, or your own from code |
| PKI keys | RSA, ECDSA, Ed25519 and ML-DSA (FIPS 204, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`) |
| Clients | `vault` command line, Terraform provider, hvac, node-vault and others over HTTP |

## More than the Community edition

These come from OpenBao or from the paid edition of Vault, and they are part of every installation:

- **Namespaces** with their own mounts, policies, tokens and identities, in several levels, with `X-Vault-Namespace` or as part of the path. They can be locked and unlocked.
- **Pages for lists**: `?limit=100&after=name` on most lists, and `pagination_limit` in policies.
- **`SCAN`**, a list through all folders, with a capability of its own.
- **`detailed-metadata`** for kv version 2: a list with the metadata of every secret.
- **`sys/rotate/root` and `sys/rotate/recovery`** next to the older paths for rekeying.
- **Quotas** by role and group mode.
- **Servers without a vote** in a cluster.

## Listing KV keys

KV lists and scans follow UTF-8 byte order in memory, file storage and Raft.
For a paged `LIST`, pass the last name returned as `after`, including the trailing
`/` for a folder. In KV v2, `exclude_deleted=true` skips deleted, expired and
destroyed versions before counting the keys and folders toward `limit`.

## In its own way

| Topic | This server |
|---|---|
| Data | Has its own storage format. Move secrets with the API, for example with `vault kv` or the client. A cluster consists of vault-typescript servers |
| Snapshots | Belong to this server and carry their own checksums |
| Moving a server | A server that comes back at another cluster address tells the others and goes on |
| Tuning a mount | A refused change leaves all settings of the mount as they were |
| Numbers | Keep every digit, also beyond 2^53 and in `cubbyhole` |
| JSON syntax error | Returns HTTP 400 with the reason |
| `default` policy | Has its own wording with the same rights |
| Help texts | `?help=1` and the OpenAPI document use their own words |
| PKI | An `issuer_ref` belongs into the role or the path. CRLs are built when somebody asks for them, and again right after an issuer changed |
| ML-DSA | Works everywhere in PKI, also for OCSP answers, `sign-self-issued` and `revoke-with-key`. Keys in the long form of OpenSSL are welcome too |
| Paths with a slash at the end | `secret/metadata/a/` is a path of its own next to `secret/metadata/a`, so a policy for the one always holds |
| LDAP | One person in the directory is one identity with the same policies, whatever spelling of the name they log in with |
| Leases of certificates | End together with the certificate, rounded to a second |
| Lifetimes of tokens | `explicit_max_ttl` holds for the whole life of a token, also when a role made it |
| Lease times | `-1` for a mount brings back the default of the server |
| Wrapped answers | Live for at least a second |
| Lockout | Settings given together with a new login method count from the first login on |
| Rotation | `enabled` in `sys/rotate/config` can be changed on its own |
| Clean-ups in PKI | Stop at once when they are cancelled |
| Order of lists | Stays the same from request to request |
| Audit | When a device comes back, the server goes on by itself, also after a start |
| Wrapping and namespaces | `sys/internal/ui/namespaces` shows a caller the namespaces they have rights in |
| Plugins | Engines run inside the server. Your own come from code, see [the server guide](server.md#your-own-engine) |
| Web interface | The API, the client and the command line do its work |
| Metrics | `sys/metrics` in JSON and Prometheus format |
