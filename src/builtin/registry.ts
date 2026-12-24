import type { BackendType } from "../core/types.ts";
import type { Backend } from "../logical/framework.ts";
import type { BackendConfig } from "../core/types.ts";

/** Engines load on first use, so that a small server starts fast. */
function lazy(load: () => Promise<(config: BackendConfig) => Backend | Promise<Backend>>): BackendType {
  return { factory: async (config) => (await load())(config) };
}

const kv = lazy(async () => (await import("./logical/kv.ts")).kvBackend);
const jwt = lazy(async () => (await import("./credential/jwt.ts")).jwtBackend);

/** Secrets engines by type. */
export const LOGICAL: ReadonlyMap<string, BackendType> = new Map([
  ["database", lazy(async () => (await import("./logical/database.ts")).databaseBackend)],
  ["generic", kv],
  ["kv", kv],
  ["pki", lazy(async () => (await import("./logical/pki.ts")).pkiBackend)],
  ["ssh", lazy(async () => (await import("./logical/ssh.ts")).sshBackend)],
  ["totp", lazy(async () => (await import("./logical/totp.ts")).totpBackend)],
  ["transit", lazy(async () => (await import("./logical/transit.ts")).transitBackend)],
]);

/** Login methods by type. */
export const CREDENTIAL: ReadonlyMap<string, BackendType> = new Map([
  ["approle", lazy(async () => (await import("./credential/approle.ts")).approleBackend)],
  ["cert", lazy(async () => (await import("./credential/cert.ts")).certBackend)],
  ["jwt", jwt],
  ["kubernetes", lazy(async () => (await import("./credential/kubernetes.ts")).kubernetesBackend)],
  ["ldap", lazy(async () => (await import("./credential/ldap.ts")).ldapBackend)],
  ["oidc", jwt],
  ["userpass", lazy(async () => (await import("./credential/userpass.ts")).userpassBackend)],
]);

/** Database drivers by plugin name. */
export const DATABASE_PLUGINS = ["mysql-aurora-database-plugin", "mysql-database-plugin", "mysql-legacy-database-plugin", "mysql-rds-database-plugin", "postgresql-database-plugin", "redis-database-plugin", "valkey-database-plugin"] as const;
