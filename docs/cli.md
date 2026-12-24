# The command line

`vault-ts` takes the commands and flags of `vault`, prints the same output and ends with the same exit codes. It talks to any Vault server, not only to the one in this package.

```sh
export VAULT_ADDR=https://vault.example.com:8200
vault-ts login -method=oidc
vault-ts kv put secret/app user=ada password=@password.txt
vault-ts kv get -field=user secret/app
```

Scripts that call `vault` work after `alias vault=vault-ts`, or with a link named `vault` that points to it.

`vault-ts -h` lists all commands, and `-h` after a command explains it.

## Input

Data comes as pairs behind the path.

| Argument | Meaning |
|---|---|
| `key=value` | Text |
| `key=@file` | The content of a file |
| `key=-` | The content of standard input |
| `key=\@text` | Text that starts with `@` |
| `@file.json` | An object with several fields |
| `-` | The same from standard input |

A key that comes twice becomes a list. Keep in mind that arguments can end up in the history of the shell. Files and standard input do not.

Flags stand between the command and its first argument, with one dash or two.

## Output

- `-format=json`, `yaml`, `pretty` or `table` chooses the form, and `VAULT_FORMAT` sets it for all commands. `read` also has `raw`, the bytes as they come from the server.
- `-field=name` prints one field. The line break at the end is left out when the output is not a terminal.
- Data goes to standard output, warnings and errors go to standard error.
- `-output-curl-string` prints the request as a `curl` command instead of sending it. The token is not in it. `-output-policy` prints the policy that the request needs.

| Exit code | Meaning |
|---|---|
| 0 | All went well |
| 1 | Wrong flags or arguments, or an error on this machine |
| 2 | The server refused, or it did not answer |

Some commands have codes of their own: `status` ends with 2 for a sealed server, `operator init -status` with 2 for a server without data, `pki health-check` with the severity of the worst finding, and `ssh` with the code of `ssh`.

## Settings

Flags go before variables, and variables before defaults.

| Variable | Flag or meaning |
|---|---|
| `VAULT_ADDR` | `-address`, the default is `https://127.0.0.1:8200` |
| `VAULT_AGENT_ADDR` | `-agent-address` |
| `VAULT_TOKEN` | The token. It goes before the one that `login` has kept |
| `VAULT_NAMESPACE` | `-namespace`, `-ns` |
| `VAULT_CACERT`, `VAULT_CACERT_BYTES`, `VAULT_CAPATH` | `-ca-cert`, `-ca-path` |
| `VAULT_CLIENT_CERT`, `VAULT_CLIENT_KEY` | `-client-cert`, `-client-key` |
| `VAULT_TLS_SERVER_NAME` | `-tls-server-name` |
| `VAULT_SKIP_VERIFY` | `-tls-skip-verify`, for tests only |
| `VAULT_WRAP_TTL` | `-wrap-ttl` |
| `VAULT_MFA` | `-mfa` |
| `VAULT_FORMAT` | `-format` |
| `VAULT_CLIENT_TIMEOUT`, `VAULT_MAX_RETRIES` | Time for one request, and how often a failed one is sent again |
| `VAULT_PROXY_ADDR`, `VAULT_HTTP_PROXY` | Proxy for all requests |
| `VAULT_DISABLE_REDIRECTS` | `-disable-redirects` |

## Signing in

```sh
vault-ts login                                          # asks for a token
vault-ts login -method=userpass username=ada            # asks for the password
vault-ts login -method=ldap username=ada
vault-ts login -method=oidc role=dev                    # opens the browser
vault-ts login -method=jwt role=ci jwt=@token.jwt
vault-ts login -method=cert -client-cert=me.pem -client-key=me-key.pem
vault-ts login -method=aws role=web
vault-ts write auth/approle/login role_id=... secret_id=@secret-id
```

`login` keeps the token in `~/.vault-token`, which only you can read. `-no-store` leaves the file alone, `-token-only` prints just the token. A line `token_helper = "/path/to/program"` in `~/.vault` (or in the file named by `VAULT_CONFIG_PATH`) hands the token to a program of your choice.

With `-method=oidc` a small web server listens on `localhost:8250` until the browser comes back. `port=`, `listenaddress=`, `callbackhost=` and `skip_browser=true` change that. An answer that does not belong to this sign-in is refused, and the command keeps waiting for the right one.

## Running a server

```sh
vault-ts server -dev -dev-root-token-id=root
vault-ts server -config=/etc/vault/config.hcl
```

`operator init`, `operator unseal` and the other `operator` commands then work as with `vault`.

## What is different

These commands only say what to use instead: `agent`, `proxy`, `tpm`, `hcp` and `transit envelope` for files. The login methods gcp, kerberos, alicloud, oci, cf and tpm are missing. `operator init` takes PGP keys from files, not from keybase.io, and does not know Consul.

- Help texts are written anew.
- `operator migrate` copies between the `file` and `raft` storages of this package. `operator diagnose` has checks of its own.
- `policy fmt` keeps comments, but sometimes puts them on another line.
- `kv patch -method=rw -remove-data=key` removes the key. The original stores `null`.
- `server` writes its errors to standard error.
- `debug` takes several targets as `-target=a,b` too, and one target that fails does not stop the others.
- Where the original prints in random order, the output is sorted.

## Comparing with the original

The compatibility tests run the same command lines with both programs on servers with the same state and compare output, exit code and requests:

```sh
VAULT_BIN=/usr/bin/vault node test/compat/cli.ts test/compat/cli-kv.txt
SERVER=ours VAULT_BIN=/usr/bin/vault node test/compat/cli.ts test/compat/cli-kv.txt
```

The second line also uses the server of this package for our side.
