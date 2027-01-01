# The command line

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](usage.md)

[Input](#input) · [Output](#output) · [Settings](#settings) · [Signing in](#signing-in) · [Running a server](#running-a-server) · [What is different](#what-is-different) · [Comparing with the original](#comparing-with-the-original)

The `vault` command works with any Vault server and supports the standard Vault flags, output and exit codes.

```sh
export VAULT_ADDR=https://vault.example.com:8200
vault login -method=oidc
vault kv put secret/app user=ada password=@password.txt
vault kv get -field=user secret/app
```

Use `vault-ts` or `vault-typescript` to select this implementation when multiple Vault clients share your PATH.

`vault -h` lists all commands, and `-h` after a command explains it.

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

Repeated keys form a list. Shells can record command arguments in history. Supply sensitive values through a protected file or standard input to keep the values out of command history.

Flags stand between the command and its first argument, with one dash or two.

## Output

- `-format=json`, `yaml`, `pretty` or `table` chooses the form, and `VAULT_FORMAT` sets it for all commands. `read` also has `raw`, the bytes as they come from the server.
- `-field=name` prints one field. Terminal output includes a trailing newline. Piped and redirected output ends with the field value.
- Data goes to standard output, warnings and errors go to standard error.
- `-output-curl-string` previews the request as a `curl` command, omitting the token and skipping transmission. `-output-policy` prints the policy required for the request.

| Exit code | Meaning |
|---|---|
| 0 | All went well |
| 1 | Wrong flags or arguments, or an error on this machine |
| 2 | The server declined the request or the client encountered a communication error |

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
vault login                                          # asks for a token
vault login -method=userpass username=ada            # asks for the password
vault login -method=ldap username=ada
vault login -method=oidc role=dev                    # opens the browser
vault login -method=jwt role=ci jwt=@token.jwt
vault login -method=cert -client-cert=me.pem -client-key=me-key.pem
vault login -method=aws role=web
vault write auth/approle/login role_id=... secret_id=@secret-id
```

`login` keeps the token in `~/.vault-token`, which only you can read. `-no-store` leaves the file alone, `-token-only` prints just the token. A line `token_helper = "/path/to/program"` in `~/.vault` (or in the file named by `VAULT_CONFIG_PATH`) hands the token to a program of your choice.

With `-method=oidc`, a local server listens on `localhost:8250` for the browser callback. Configure `port=`, `listenaddress=`, `callbackhost=` and `skip_browser=true` to suit your environment. The command accepts only the response for the current sign-in and keeps waiting after unrelated callbacks.

## Running a server

```sh
vault server -dev -dev-root-token-id=root
vault server -config=/etc/vault/config.hcl
```

`operator init`, `operator unseal` and the other `operator` commands then work as with `vault`.

## What is different

The commands `agent`, `proxy`, `tpm`, `hcp` and file-based `transit envelope` print guidance only. Use the upstream CLI for those workflows.

For `gcp`, `kerberos`, `alicloud`, `oci`, `cf`, `pcf` and `tpm` logins, obtain the identity document or signature from the service’s own tools. These methods require direct submission to the configured login endpoint through `vault write auth/<mount>/login`.

Supply `operator init` with local PGP key files. Save keys from Keybase to disk first. Use the upstream CLI for Consul integration.

- Help texts are written anew.
- `operator migrate` copies between the `file` and `raft` storages of this package. `operator diagnose` has checks of its own.
- `policy fmt` keeps comments, but sometimes puts them on another line.
- `kv patch -method=rw -remove-data=key` removes the key. The original stores `null`.
- `server` writes its errors to standard error.
- Pass several targets to `debug` as `-target=a,b`. Each target runs independently, including when another target reports an error.
- Where the original prints in random order, the output is sorted.

## Comparing with the original

The compatibility tests run the same command lines with both programs on servers with the same state and compare output, exit code and requests:

```sh
VAULT_BIN=/usr/bin/vault node test/compat/cli.ts test/compat/cli-kv.txt
SERVER=ours VAULT_BIN=/usr/bin/vault node test/compat/cli.ts test/compat/cli-kv.txt
```

The second line also uses the server of this package for our side.
