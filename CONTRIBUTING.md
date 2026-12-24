# Contributing

```sh
npm install
npm run typecheck
npm test
node bin/vault-ts.js server -dev
```

Node 22.18 or newer runs the sources directly, so there is no build step while you work. `npm run build` writes `dist/`.

## Side by side with Vault

`test/compat/` holds requests that go to a reference server and to this one. Every difference is printed.

```sh
vault server -dev -dev-root-token-id=root -dev-listen-address=127.0.0.1:18200 &
node bin/vault-ts.js server -dev -dev-root-token-id=root -dev-listen-address=127.0.0.1:18201 &
node test/compat/compare.ts http://127.0.0.1:18200 http://127.0.0.1:18201 test/compat/core-odd.txt
```

`VAULT_BIN=$(which vault) node test/compat/cli.ts test/compat/cli-kv.txt` does the same for the command line, and the files in `test/compat/openbao/` need `bao` as the reference. Start both servers fresh for every file.

`test/compat/random/requests.ts` writes such files itself, from the API description of a running server: random requests with a seed, or every odd value for every field with `sweep`.

```sh
node test/compat/random/requests.ts http://127.0.0.1:18201 transit 500 42 > transit.txt
node test/compat/random/requests.ts http://127.0.0.1:18201 transit sweep > transit-sweep.txt
```

## Rules

- **Clean room.** Work from the public documentation, standards and the behaviour of the real programs. Leave the source code of Vault, its SDK and its plugins, and that of OpenBao, closed.
- **No runtime dependencies.** Everything comes with Node.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org): `fix:`, `feat:`, `perf:`, `chore:`.
