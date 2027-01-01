# The server

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](usage.md)

[One server](#one-server) · [A cluster](#a-cluster) · [Configure automatic unsealing](#configure-automatic-unsealing) · [Settings](#settings) · [From code](#from-code) · [Good to know](#good-to-know) · [Recovering file storage](#recovering-file-storage)

```sh
vault server -config=vault.hcl
```

Use your existing Vault configuration in HCL or JSON. Supply a single file or a directory of files. Run `vault operator diagnose -config=vault.hcl` to check the configuration before startup.

## One server

```hcl
storage "file" {
  path = "/var/lib/vault"
}

listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/etc/vault/tls/server.crt"
  tls_key_file  = "/etc/vault/tls/server.key"
}

api_addr = "https://vault.example.com:8200"
```

```sh
export VAULT_ADDR=https://vault.example.com:8200
vault operator init
vault operator unseal
```

`operator init` prints the key shares and the first root token once. Give the shares to different people.

## A cluster

Use three or five servers with `raft` storage. They elect a leader and preserve confirmed writes across leadership changes. With a quorum available, another member takes over within seconds. Clients can connect to any member because followers forward requests to the leader.

```hcl
storage "raft" {
  path    = "/var/lib/vault"
  node_id = "vault-1"

  retry_join {
    leader_api_addr = "https://vault-2.example.com:8200"
  }
  retry_join {
    leader_api_addr = "https://vault-3.example.com:8200"
  }
}

listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/etc/vault/tls/server.crt"
  tls_key_file  = "/etc/vault/tls/server.key"
}

api_addr     = "https://vault-1.example.com:8200"
cluster_addr = "https://vault-1.example.com:8201"
```

Initialize one server and unseal it, then unseal the others with the same key shares. The servers talk to each other on the cluster address with certificates they make themselves.

| Task | Command |
|---|---|
| See the members | `vault operator raft list-peers` |
| See their health | `vault operator raft autopilot state` |
| Hand over the leadership | `vault operator step-down` |
| Save everything | `vault operator raft snapshot save backup.snap` |
| Bring it back | `vault operator raft snapshot restore backup.snap` |

| Setting of `storage "raft"` | Meaning | Default |
|---|---|---|
| `path` | Directory of the data | |
| `node_id` | Name of the server | made at the first start |
| `performance_multiplier` | Larger numbers give slow networks more time | 5 |
| `trailing_logs` | Entries kept for members that catch up | 10 000 |
| `max_entry_size` | Largest value in bytes | 1 048 576 |
| `retry_join_as_non_voter` | Joins as a server that only copies the data | off |

<a id="unsealing-without-people"></a>

## Configure automatic unsealing

```hcl
seal "transit" {
  address    = "https://other-vault.example.com:8200"
  key_name   = "unseal"
  mount_path = "transit/"
}
```

`transit` uses the key of another server, and `static` a key from the configuration. Every key service works with a few lines of code:

```ts
import { loadConfig, startServer, type AutoSeal } from "vault-typescript/server";

declare const kms: { encrypt(data: Uint8Array): Promise<Uint8Array>; decrypt(data: Uint8Array): Promise<Uint8Array> };

const autoSeal: AutoSeal = {
  type: "my-kms",
  encrypt: async (plain) => Buffer.from(await kms.encrypt(plain)),
  decrypt: async (box) => Buffer.from(await kms.decrypt(box)),
};
await using server = await startServer({ config: loadConfig(["vault.hcl"]).config, autoSeal });
```

## Settings

| Setting | Meaning | Default |
|---|---|---|
| `api_addr` | Address for clients and other servers | address of the first listener |
| `cluster_addr` | Address for other servers | next port |
| `default_lease_ttl`, `max_lease_ttl` | How long tokens and leases live | 768h |
| `default_max_request_duration` | Longest time for one request | 90s |
| `enable_unauthenticated_access` | Operator endpoints that work without a token, such as `["rekey", "generate-root"]` | none |
| `user_lockout "userpass" { }` | `lockout_threshold`, `lockout_duration`, `lockout_counter_reset`, `disable_lockout` | 5 tries, 15 minutes |
| `log_level`, `log_format`, `log_file`, `log_rotate_bytes`, `log_rotate_duration`, `log_rotate_max_files` | Logging | `info` to standard error |
| `raw_storage_endpoint`, `introspection_endpoint` | Diagnostic endpoints | off |

| Setting of a listener | Meaning |
|---|---|
| `address`, `cluster_address` | Where it listens. `listener "unix"` takes the path of a socket |
| `tls_cert_file`, `tls_key_file`, `tls_client_ca_file` | Certificates. `SIGHUP` reads them again, and `tls_reload_interval` looks for new ones |
| `tls_min_version`, `tls_max_version`, `tls_cipher_suites` | Limits for TLS |
| `tls_require_and_verify_client_cert`, `tls_disable_client_certs` | Certificates of clients |
| `max_request_size`, `max_request_duration`, `max_json_depth`, `max_json_token` and more | Limits for one request |
| `x_forwarded_for_authorized_addrs` and its companions | Addresses and certificates that a proxy passes on |
| `custom_response_headers` | Headers for answers, by status |
| `chroot_namespace` | Makes one namespace the root of this listener |
| `redact_addresses`, `redact_cluster_name`, `redact_version` | Leaves these out of open endpoints |

Environment variables work as with Vault: `VAULT_API_ADDR`, `VAULT_CLUSTER_ADDR`, `VAULT_RAFT_NODE_ID`, `VAULT_RAFT_PATH`, `VAULT_LOG_LEVEL` and those of the seals.

## From code

`startServer` takes the same settings as an object and resolves once the server answers.

```ts
import { startServer } from "vault-typescript/server";

await using server = await startServer({
  config: {
    storage: { type: "file", path: "/var/lib/vault" },
    listeners: [{ address: "127.0.0.1:8200" }],
  },
  onLog: (line) => process.stderr.write(line),
});
console.log(server.url);
```

`close()` hands over the leadership, finishes running requests and ends the server. `await using` does it at the end of the block.

### Your own engine

A secrets engine or a login method is a function that returns its paths. Policies, leases, audit and encrypted storage come for free.

```ts
import { startServer, type BackendType } from "vault-typescript/server";

const greetings: BackendType = {
  factory: ({ storage }) => ({
    help: "Keeps greetings.",
    paths: [
      {
        pattern: "hello/(?<name>\\w+)",
        summary: "Reads and writes a greeting.",
        fields: { name: { type: "string" }, text: { type: "string", description: "What to say." } },
        operations: {
          read: async (_request, data) => ({ data: await storage.getJson<{ text: string }>(data.string("name")) }),
          update: async (_request, data) => storage.putJson(data.string("name"), { text: data.string("text") }),
        },
      },
    ],
  }),
};

await using server = await startServer({ dev: true, secretsEngines: { greetings } });
```

## Good to know

- Audit devices write before the answer leaves. With at least one device enabled, only requests that were written down get an answer, so enable two.
- Data is encrypted with AES-256-GCM before it reaches the disk. `vault operator rotate` starts a new key, and it happens on its own after many writes.
- Put a snapshot in a safe place before you change versions. The seal of the cluster protects it as well.
- `SIGTERM` ends the server cleanly, `SIGHUP` reads certificates, the log level and the log file again.

## Recovering file storage

Keep `vault.db.progress` with the data directory and back up the whole directory after shutdown. Each durable write batch records its generation there before the caller gets a successful response. This adds a local disk flush. An intact crash copy can recover even if the database is ahead of the last receipt.

If SQLite recovers a generation older than the acknowledgement, startup stops. Preserve the full directory, keep the receipt in place and restore a consistent backup before retrying.

The check covers writes recorded by this version. Restoring an entire directory to an older, internally consistent copy also restores its receipt, so that rollback escapes detection. Raft uses its own log for recovery.
