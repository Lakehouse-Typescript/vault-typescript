import { entries, type Entry, type Node } from "./command.ts";

function entry(synopsis: string, load: () => Promise<Node>): Entry {
  return { synopsis, load };
}

/** Commands most people use, in this order in the help. */
export const COMMON: Readonly<Record<string, Entry>> = {
  read: entry("Read a path", async () => (await import("./commands/basic.ts")).read),
  write: entry("Write to a path", async () => (await import("./commands/basic.ts")).write),
  delete: entry("Delete a path", async () => (await import("./commands/basic.ts")).remove),
  list: entry("List what is below a path", async () => (await import("./commands/basic.ts")).list),
  login: entry("Sign in and keep the token", async () => (await import("./commands/login.ts")).login),
  agent: entry("Start an agent", async () => (await import("./commands/elsewhere.ts")).agent),
  server: entry("Start a server", async () => (await import("./commands/server.ts")).server),
  status: entry("Show whether the server is sealed", async () => (await import("./commands/status.ts")).status),
  unwrap: entry("Open a wrapped answer", async () => (await import("./commands/basic.ts")).unwrap),
};

export const OTHER: Readonly<Record<string, Entry>> = {
  audit: entry("Manage audit devices", async () => (await import("./commands/audit.ts")).audit),
  auth: entry("Manage auth methods", async () => (await import("./commands/auth.ts")).auth),
  debug: entry("Collect data about a server into an archive", async () => (await import("./commands/debug.ts")).debug),
  events: entry("Follow events of a server", async () => (await import("./commands/elsewhere.ts")).events),
  hcp: entry("Connect to the HashiCorp Cloud Platform", async () => (await import("./commands/elsewhere.ts")).hcp),
  kv: entry("Work with the key/value store", async () => (await import("./commands/kv.ts")).kv),
  lease: entry("Look up, renew and revoke leases", async () => (await import("./commands/lease.ts")).lease),
  monitor: entry("Follow the log of a server", async () => (await import("./commands/debug.ts")).monitor),
  namespace: entry("Manage namespaces", async () => (await import("./commands/namespace.ts")).namespace),
  operator: entry("Run a server: unseal, keys, storage", async () => (await import("./commands/operator.ts")).operator),
  patch: entry("Change some fields of a path", async () => (await import("./commands/basic.ts")).patch),
  "path-help": entry("Show the help of a path", async () => (await import("./commands/status.ts")).pathHelp),
  pki: entry("Work with certificate authorities", async () => (await import("./commands/pki.ts")).pki),
  plugin: entry("Manage plugins", async () => (await import("./commands/plugin.ts")).plugin),
  policy: entry("Manage policies", async () => (await import("./commands/policy.ts")).policy),
  print: entry("Show settings of this command", async () => ({ synopsis: "", about: "Shows values that this command works with.", commands: entries({ token: (await import("./commands/status.ts")).printToken }) })),
  proxy: entry("Start a proxy", async () => (await import("./commands/elsewhere.ts")).proxy),
  secrets: entry("Manage secrets engines", async () => (await import("./commands/secrets.ts")).secrets),
  ssh: entry("Open an SSH session with a signed key or a one-time password", async () => (await import("./commands/ssh.ts")).ssh),
  token: entry("Create, look up, renew and revoke tokens", async () => (await import("./commands/token.ts")).token),
  tpm: entry("Sign in with a TPM", async () => (await import("./commands/elsewhere.ts")).tpm),
  transform: entry("Work with the transform engine", async () => (await import("./commands/transit.ts")).transform),
  transit: entry("Work with the transit engine", async () => (await import("./commands/transit.ts")).transit),
  "version-history": entry("Show which versions the server has run", async () => (await import("./commands/status.ts")).versionHistory),
};
