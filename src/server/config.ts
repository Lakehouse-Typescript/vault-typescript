import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import type { UserLockout } from "../core/core.ts";
import type { ApiOptions } from "../http/api.ts";
import type { TlsFiles } from "../http/listener.ts";
import type { JoinTarget } from "../raft/storage.ts";
import type { StaticSealOptions, TransitSealOptions } from "../seal/auto.ts";
import { readDuration } from "../util/duration.ts";
import { errorMessage } from "../util/errors.ts";
import { HclError, hclBlocks, hclToValue, parseHcl, type HclObject } from "../util/hcl.ts";
import type { SecureVersion } from "node:tls";
import { quote } from "../util/quote.ts";

export type StorageConfig =
  | { readonly type: "inmem" }
  | { readonly type: "file"; readonly path: string }
  | {
    readonly type: "raft"; readonly path: string; readonly nodeId?: string | undefined; readonly performanceMultiplier?: number | undefined; readonly trailingLogs?: number | undefined;
    readonly snapshotThreshold?: number | undefined;
    /** Seconds. */
    readonly snapshotInterval?: number | undefined;
    /** Largest value in bytes. */
    readonly maxEntrySize?: number | undefined;
    readonly retryJoin?: readonly JoinTarget[] | undefined; readonly observer?: boolean | undefined;
  };

export type SealSettings = ({ readonly type: "transit" } & TransitSealOptions) | ({ readonly type: "static" } & StaticSealOptions);

export interface ListenerConfig extends Partial<Omit<ApiOptions, "storageType">> {
  /** "host:port", or "unix:/path" for a socket file. */
  readonly address: string;
  /** Where other servers connect. The next port by default. */
  readonly clusterAddress?: string | undefined;
  readonly tls?: TlsFiles | undefined;
  /** Seconds. */
  readonly readHeaderTimeout?: number | undefined;
  readonly readTimeout?: number | undefined;
  readonly idleTimeout?: number | undefined;
  /** Seconds between two looks at the certificate files. */
  readonly tlsReloadInterval?: number | undefined;
  /** Rights of the socket file, such as 0o660. */
  readonly socketMode?: number | undefined;
}

/** Everything a server can be told. The same settings as in a configuration file. */
export interface ServerConfig {
  readonly storage: StorageConfig;
  readonly listeners: readonly ListenerConfig[];
  readonly seal?: SealSettings | undefined;
  /** URL that clients and other servers use for this server. */
  readonly apiAddress?: string | undefined;
  /** URL that other servers of the cluster use. */
  readonly clusterAddress?: string | undefined;
  readonly clusterName?: string | undefined;
  /** Seconds. */
  readonly defaultLeaseTtl?: number | undefined;
  readonly maxLeaseTtl?: number | undefined;
  readonly maxRequestDuration?: number | undefined;
  readonly cacheSize?: number | undefined;
  readonly rawStorageEndpoint?: boolean | undefined;
  readonly introspectionEndpoint?: boolean | undefined;
  readonly allowAuditLogPrefixing?: boolean | undefined;
  readonly denySlashInTemplatedPaths?: boolean | undefined;
  readonly crossNamespaceIdentity?: boolean | undefined;
  /** Families of endpoints that work without a token, such as "rekey", "generate-root" or "metrics". */
  readonly unauthenticatedAccess?: readonly string[] | undefined;
  readonly userLockout?: Readonly<Record<string, UserLockout>> | undefined;
  readonly hostnameHeader?: boolean | undefined;
  readonly raftNodeIdHeader?: boolean | undefined;
  readonly logLevel?: string | undefined;
  readonly logFormat?: string | undefined;
  readonly logFile?: string | undefined;
  readonly logRotateBytes?: number | undefined;
  /** Seconds. */
  readonly logRotateDuration?: number | undefined;
  readonly logRotateMaxFiles?: number | undefined;
  readonly pidFile?: string | undefined;
}

export class ConfigError extends Error {
  override readonly name = "ConfigError";
}

/** Something is wrong with one value. The message still needs the name of the file. */
class SettingError extends ConfigError {}

const TOP_LEVEL = new Set([
  "storage", "backend", "ha_storage", "ha_backend", "listener", "user_lockout", "seal", "reporting", "cluster_name", "cache_size", "disable_cache", "disable_mlock", "plugin_directory", "plugin_file_uid",
  "plugin_file_permissions", "plugin_tmpdir", "telemetry", "default_lease_ttl", "max_lease_ttl", "default_max_request_duration", "detect_deadlocks", "raw_storage_endpoint", "introspection_endpoint", "ui",
  "ui_settings", "pid_file", "enable_response_header_hostname", "enable_response_header_raft_node_id", "log_level", "log_format", "log_file", "log_rotate_duration", "log_rotate_bytes", "log_rotate_max_files",
  "experiments", "imprecise_lease_role_tracking", "enable_post_unseal_trace", "post_unseal_trace_directory", "disable_goroutine_trace_dump", "allow_audit_log_prefixing", "enable_unauthenticated_access",
  "deny_slash_in_templated_paths", "api_addr", "cluster_addr", "disable_clustering", "license_path", "log_requests_level", "administrative_namespace_path", "operator_namespace_path", "service_registration", "entropy",
  "kms_library", "disable_performance_standby", "disable_sealwrap", "disable_indexing", "disable_sentinel_trace", "disable_printable_check", "remove_irrevocable_lease_after", "cluster_cipher_suites", "adaptive_overload_protection",
  "enable_multiseal", "disable_standby_reads", "initialize", "audit", "max_kv_versions", "unsafe_cross_namespace_identity",
]);

/** Reads settings of one block with conversion and clear errors. */
class Settings {
  readonly #values: Record<string, unknown>;
  readonly #where: string;

  constructor(values: Record<string, unknown>, where: string) {
    this.#values = values;
    this.#where = where;
  }

  raw(name: string): unknown {
    return this.#values[name];
  }

  text(name: string, ...variables: string[]): string | undefined {
    for (const variable of variables) if (process.env[variable]) return process.env[variable];
    const value = this.#values[name];
    if (value === undefined || value === "") return undefined;
    if (typeof value === "object") throw new SettingError(`${this.#where}${name} has to be a text`);
    return String(value);
  }

  bool(name: string): boolean | undefined {
    const text = this.text(name);
    if (text === undefined) return undefined;
    if (/^(?:1|t|true)$/i.test(text)) return true;
    if (/^(?:0|f|false)$/i.test(text)) return false;
    throw new SettingError(`${this.#where}${name} has to be true or false, not ${quote(text)}`);
  }

  int(name: string): number | undefined {
    const text = this.text(name);
    if (text === undefined) return undefined;
    const number = Number(text);
    if (!Number.isSafeInteger(number)) throw new SettingError(`${this.#where}${name} has to be a whole number, not ${quote(text)}`);
    return number;
  }

  /** Seconds, with fractions. */
  duration(name: string): number | undefined {
    const text = this.text(name);
    if (text === undefined) return undefined;
    const ns = readDuration(text);
    if (typeof ns === "string") throw new SettingError(`${this.#where}${name}: ${ns}`);
    return Number(ns) / 1e9;
  }

  list(name: string): string[] | undefined {
    const value = this.#values[name];
    if (value === undefined) return undefined;
    return (Array.isArray(value) ? value.map(String) : String(value).split(",")).map((v) => v.trim()).filter((v) => v !== "");
  }
}

interface Source {
  readonly file: string;
  readonly tree: HclObject;
}

/** Reads files and directories. Later files add to earlier ones and win where both say something. */
export function loadConfig(paths: readonly string[]): { config: ServerConfig; warnings: string[]; sanitized: Record<string, unknown> } {
  const files = paths.flatMap((path) => {
    let info;
    try {
      info = statSync(path);
    } catch (error) {
      throw new ConfigError(`error loading configuration from ${path}: ${errorMessage(error)}`);
    }
    return info.isDirectory() ? readdirSync(path).filter((name) => /\.(?:hcl|json)$/.test(name) && !name.startsWith(".")).sort().map((name) => join(path, name)) : [path];
  });
  if (files.length === 0) throw new ConfigError(`no configuration files found in ${paths.join(", ")}`);
  const sources = files.map((file) => {
    try {
      return { file, tree: parseHcl(readFileSync(file, "utf8")) };
    } catch (error) {
      if (error instanceof HclError) throw new ConfigError(`error loading configuration from ${file}: At ${error.line}:${error.column}: ${error.message.replace(/^At \d+:\d+: /, "")}`);
      throw new ConfigError(`error loading configuration from ${file}: ${errorMessage(error)}`);
    }
  });
  try {
    return buildConfig(sources);
  } catch (error) {
    if (error instanceof SettingError) throw new ConfigError(`error loading configuration from ${files.join(", ")}: ${error.message}`);
    throw error;
  }
}

/** Reads one configuration text. */
export function parseConfig(text: string, name = "configuration"): { config: ServerConfig; warnings: string[]; sanitized: Record<string, unknown> } {
  return buildConfig([{ file: name, tree: parseHcl(text) }]);
}

function plain(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function buildConfig(sources: readonly Source[]): { config: ServerConfig; warnings: string[]; sanitized: Record<string, unknown> } {
  const warnings: string[] = [];
  const top: Record<string, unknown> = {};
  for (const { file, tree } of sources) {
    for (const item of tree.items) {
      const key = item.keys[0]!;
      if (!TOP_LEVEL.has(key.text)) warnings.push(`unknown or unsupported field ${key.text} found in configuration at ${file}:${key.line}:${key.column}`);
      else if (item.keys.length === 1 && item.value.kind !== "object") top[key.text] = hclToValue(item.value);
    }
  }
  const blocks = (name: string, labelled = true): { label: string; values: Record<string, unknown>; tree: HclObject | undefined }[] =>
    sources.flatMap(({ tree }) => hclBlocks(tree, name, labelled).map((b) => ({ label: b.label ?? "", values: plain(hclToValue(b.body)), tree: b.body.kind === "object" ? b.body : undefined })));
  const settings = new Settings(top, "");

  const storages = [...blocks("storage"), ...blocks("backend")];
  if (storages.length > 1) throw new SettingError("error parsing 'storage': only one \"storage\" block is permitted");
  const storage = storages[0];
  if (!storage) throw new ConfigError("A storage backend must be specified");
  if (blocks("ha_storage").length > 0 || blocks("ha_backend").length > 0) throw new ConfigError("ha_storage is not needed here: use storage \"raft\" for several servers");

  const listeners = blocks("listener").map(({ label, values, tree }) => readListener(label, values, tree));
  const seals = blocks("seal").filter((s) => new Settings(s.values, "seal: ").bool("disabled") !== true);
  if (seals.length > 1) throw new ConfigError("only one 'seal' block can be active");

  const lockout: Record<string, UserLockout> = {};
  for (const { label, values } of blocks("user_lockout")) {
    const s = new Settings(values, `user_lockout ${quote(label)}: `);
    const base = lockout["all"];
    lockout[label] = {
      threshold: s.int("lockout_threshold") ?? base?.threshold ?? 5, duration: s.duration("lockout_duration") ?? base?.duration ?? 900, counterReset: s.duration("lockout_counter_reset") ?? base?.counterReset ?? 900,
      disabled: s.bool("disable_lockout") ?? base?.disabled ?? false,
    };
  }

  const config: ServerConfig = {
    storage: readStorage(storage.label, storage.values, storage.tree),
    listeners,
    seal: seals[0] && readSeal(seals[0].label, seals[0].values),
    apiAddress: settings.text("api_addr", "VAULT_API_ADDR", "VAULT_REDIRECT_ADDR") ?? new Settings(storage.values, "storage: ").text("api_addr"),
    clusterAddress: settings.text("cluster_addr", "VAULT_CLUSTER_ADDR") ?? new Settings(storage.values, "storage: ").text("cluster_addr"),
    clusterName: settings.text("cluster_name"), defaultLeaseTtl: settings.duration("default_lease_ttl"), maxLeaseTtl: settings.duration("max_lease_ttl"), maxRequestDuration: settings.duration("default_max_request_duration"),
    cacheSize: settings.bool("disable_cache") ? 0 : settings.int("cache_size"), rawStorageEndpoint: settings.bool("raw_storage_endpoint"), introspectionEndpoint: settings.bool("introspection_endpoint"),
    allowAuditLogPrefixing: settings.bool("allow_audit_log_prefixing"), denySlashInTemplatedPaths: settings.bool("deny_slash_in_templated_paths"), crossNamespaceIdentity: settings.bool("unsafe_cross_namespace_identity"), unauthenticatedAccess: settings.list("enable_unauthenticated_access"),
    userLockout: Object.keys(lockout).length > 0 ? lockout : undefined, hostnameHeader: settings.bool("enable_response_header_hostname"), raftNodeIdHeader: settings.bool("enable_response_header_raft_node_id"),
    logLevel: settings.text("log_level", "VAULT_LOG_LEVEL"), logFormat: settings.text("log_format", "VAULT_LOG_FORMAT"), logFile: settings.text("log_file", "VAULT_LOG_FILE"), logRotateBytes: settings.int("log_rotate_bytes"),
    logRotateDuration: settings.duration("log_rotate_duration"), logRotateMaxFiles: settings.int("log_rotate_max_files"), pidFile: settings.text("pid_file"),
  };
  if (config.defaultLeaseTtl !== undefined && config.defaultLeaseTtl > (config.maxLeaseTtl ?? 2_764_800)) throw new ConfigError("default_lease_ttl can't be longer than max_lease_ttl");
  return { config, warnings, sanitized: sanitize(settings, config, blocks) };
}

const TLS_VERSIONS: Record<string, SecureVersion> = { tls10: "TLSv1", tls11: "TLSv1.1", tls12: "TLSv1.2", tls13: "TLSv1.3" };

function readListener(kind: string, values: Record<string, unknown>, tree: HclObject | undefined): ListenerConfig {
  const s = new Settings(values, `listener: `);
  const sub = (name: string): Settings => new Settings(plain(tree && hclBlocks(tree, name, false).map((b) => hclToValue(b.body))[0]), `listener ${name}: `);
  const role = s.text("role");
  if (role !== undefined && role !== "default" && role !== "metrics_only") throw new ConfigError(`listener: invalid role ${quote(role)}`);
  const headers = customHeaders(values["custom_response_headers"], tree);
  const authorized = s.list("x_forwarded_for_authorized_addrs");
  const common = {
    maxRequestSize: s.int("max_request_size"), maxRequestDuration: s.duration("max_request_duration"), readHeaderTimeout: s.duration("http_read_header_timeout"), readTimeout: s.duration("http_read_timeout"),
    idleTimeout: s.duration("http_idle_timeout"), redactAddresses: s.bool("redact_addresses"), redactClusterName: s.bool("redact_cluster_name"), redactVersion: s.bool("redact_version"),
    maxTokenHeaderSize: s.int("max_token_header_size"), chrootNamespace: s.text("chroot_namespace"),
    jsonLimits: Object.fromEntries(Object.entries({
      depth: s.int("max_json_depth"), stringLength: s.int("max_json_string_value_length"), objectEntries: s.int("max_json_object_entry_count"), arrayElements: s.int("max_json_array_element_count"), tokens: s.int("max_json_token"),
    }).filter(([, value]) => value !== undefined && value > 0)),
    unauthenticatedMetrics: sub("telemetry").bool("unauthenticated_metrics_access"), unauthenticatedInFlight: sub("inflight_requests_logging").bool("unauthenticated_in_flight_requests_access"),
    customResponseHeaders: headers,
    forwarded: authorized && {
      authorizedAddrs: authorized, hopSkips: s.int("x_forwarded_for_hop_skips") ?? 0, rejectNotPresent: s.bool("x_forwarded_for_reject_not_present") ?? true,
      rejectNotAuthorized: s.bool("x_forwarded_for_reject_not_authorized") ?? true, clientCertHeader: s.text("x_forwarded_for_client_cert_header"),
      clientCertDecoders: s.list("x_forwarded_for_client_cert_header_decoders") ?? [],
    },
  };
  if (kind === "unix") {
    const mode = s.text("socket_mode");
    return { ...common, address: `unix:${s.text("address") ?? "/run/vault.sock"}`, socketMode: mode === undefined ? undefined : Number.parseInt(mode, 8) };
  }
  if (kind !== "tcp") throw new SettingError(`error parsing 'listener': unsupported listener type ${quote(kind)}`);
  if (s.text("proxy_protocol_behavior")) throw new ConfigError("listener: proxy_protocol_behavior is not available; use x_forwarded_for_authorized_addrs behind a proxy");
  const disabled = s.bool("tls_disable") ?? false;
  const version = (name: string): SecureVersion | undefined => {
    const text = s.text(name);
    if (!disabled && text !== undefined && !TLS_VERSIONS[text]) throw new ConfigError(`listener: ${name} has to be one of tls10, tls11, tls12 and tls13`);
    return text === undefined ? undefined : TLS_VERSIONS[text];
  };
  const [certFile, keyFile] = [s.text("tls_cert_file"), s.text("tls_key_file")];
  if (!disabled && (!certFile || !keyFile)) throw new ConfigError(`Error initializing listener of type tcp: error loading TLS cert: 'tls_cert_file' and 'tls_key_file' must be set, or 'tls_disable' has to be true`);
  const requireClientCert = s.bool("tls_require_and_verify_client_cert");
  const disableClientCerts = s.bool("tls_disable_client_certs");
  if (!disabled && requireClientCert && disableClientCerts) throw new ConfigError("listener: 'tls_disable_client_certs' and 'tls_require_and_verify_client_cert' are mutually exclusive");
  return {
    ...common, address: s.text("address") ?? "127.0.0.1:8200", clusterAddress: s.text("cluster_address"), tlsReloadInterval: s.duration("tls_reload_interval"),
    tls: disabled ? undefined : {
      certFile: certFile!, keyFile: keyFile!, clientCaFile: s.text("tls_client_ca_file"), requireClientCert, disableClientCerts, minVersion: version("tls_min_version"), maxVersion: version("tls_max_version"),
      cipherSuites: s.list("tls_cipher_suites")?.join(":"),
    },
  };
}

function customHeaders(value: unknown, tree: HclObject | undefined): Record<string, Record<string, string[]>> | undefined {
  const block = plain(value ?? (tree && hclBlocks(tree, "custom_response_headers", false).map((b) => hclToValue(b.body))[0]));
  const out: Record<string, Record<string, string[]>> = {};
  for (const [status, headers] of Object.entries(block)) {
    if (!/^(?:default|[1-5]xx|[1-5]\d\d)$/.test(status)) throw new ConfigError(`listener: invalid status code in custom_response_headers: ${status}`);
    // A block that is written several times arrives as a list.
    for (const part of Array.isArray(headers) ? headers : [headers]) {
      for (const [name, values] of Object.entries(plain(part))) {
        if (/^x-vault-/i.test(name)) throw new ConfigError(`listener: custom_response_headers can't start with X-Vault: ${name}`);
        (out[status] ??= {})[name] = (Array.isArray(values) ? values : [values]).map(String);
      }
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function readStorage(type: string, values: Record<string, unknown>, tree: HclObject | undefined): StorageConfig {
  const s = new Settings(values, `storage ${quote(type)}: `);
  switch (type) {
    case "inmem": case "inmem_ha": return { type: "inmem" };
    case "file": {
      const path = s.text("path");
      if (!path) throw new ConfigError("Error initializing storage of type file: 'path' must be set");
      return { type: "file", path };
    }
    case "raft": {
      const path = s.text("path", "VAULT_RAFT_PATH");
      if (!path) throw new ConfigError("Error initializing storage of type raft: 'path' must be set");
      const pem = (block: Settings, name: string): string | undefined => {
        const file = block.text(`${name}_file`);
        return file ? readFileSync(file, "utf8") : block.text(name);
      };
      const retryJoin = (tree ? hclBlocks(tree, "retry_join", false) : []).map((block): JoinTarget => {
        const j = new Settings(plain(hclToValue(block.body)), "storage \"raft\": retry_join: ");
        if (j.text("auto_join")) throw new ConfigError("storage \"raft\": retry_join: auto_join is not available; name the servers with leader_api_addr");
        const leaderApiAddress = j.text("leader_api_addr");
        if (!leaderApiAddress) throw new ConfigError("storage \"raft\": retry_join: leader_api_addr must be set");
        return { leaderApiAddress, caCert: pem(j, "leader_ca_cert"), clientCert: pem(j, "leader_client_cert"), clientKey: pem(j, "leader_client_key"), serverName: j.text("leader_tls_servername") };
      });
      return {
        type: "raft", path, nodeId: s.text("node_id", "VAULT_RAFT_NODE_ID"), performanceMultiplier: s.int("performance_multiplier"), trailingLogs: s.int("trailing_logs"), snapshotThreshold: s.int("snapshot_threshold"),
        snapshotInterval: s.duration("snapshot_interval"), maxEntrySize: s.int("max_entry_size"), retryJoin, observer: s.bool("retry_join_as_non_voter"),
      };
    }
    default: throw new ConfigError(`Unknown storage type ${type}`);
  }
}

function readSeal(type: string, values: Record<string, unknown>): SealSettings | undefined {
  const s = new Settings(values, `seal ${quote(type)}: `);
  switch (type) {
    case "shamir": return undefined;
    case "transit": return {
      type, address: s.text("address", "VAULT_ADDR") ?? "", token: s.text("token", "VAULT_TOKEN") ?? "", keyName: s.text("key_name", "VAULT_TRANSIT_SEAL_KEY_NAME") ?? "",
      mountPath: s.text("mount_path", "VAULT_TRANSIT_SEAL_MOUNT_PATH") ?? "", namespace: s.text("namespace", "VAULT_NAMESPACE"), keyIdPrefix: s.text("key_id_prefix"),
      disableRenewal: s.bool("disable_renewal") ?? process.env["VAULT_TRANSIT_SEAL_DISABLE_RENEWAL"] === "true", caCertFile: s.text("tls_ca_cert", "VAULT_CACERT"), clientCertFile: s.text("tls_client_cert", "VAULT_CLIENT_CERT"),
      clientKeyFile: s.text("tls_client_key", "VAULT_CLIENT_KEY"), tlsServerName: s.text("tls_server_name", "VAULT_TLS_SERVER_NAME"), tlsSkipVerify: s.bool("tls_skip_verify"),
    };
    case "static": return { type, currentKeyId: s.text("current_key_id") ?? "", currentKey: s.text("current_key") ?? "", previousKeyId: s.text("previous_key_id"), previousKey: s.text("previous_key") };
    default: throw new ConfigError(`Unknown seal type ${quote(type)}. Use transit or static here, or start the server from code with your own autoSeal.`);
  }
}

const SECRET_SETTING = /key$|key_|token|secret|password|certificate/i;

/** What sys/config/state/sanitized shows for a server that was started from code. */
export function describeConfig(config: ServerConfig): Record<string, unknown> {
  const settings = new Settings({
    introspection_endpoint: config.introspectionEndpoint ?? false, raw_storage_endpoint: config.rawStorageEndpoint ?? false, allow_audit_log_prefixing: config.allowAuditLogPrefixing ?? false,
    deny_slash_in_templated_paths: config.denySlashInTemplatedPaths ?? false, enable_response_header_hostname: config.hostnameHeader ?? false, enable_response_header_raft_node_id: config.raftNodeIdHeader ?? false,
  }, "");
  return sanitize(settings, config, (name) => name !== "listener" ? [] : config.listeners.map((listener) => ({ label: "tcp", values: { address: listener.address, tls_disable: listener.tls === undefined } })));
}

/** The configuration for sys/config/state/sanitized: complete, but without anything secret. */
function sanitize(settings: Settings, config: ServerConfig, blocks: (name: string, labelled?: boolean) => { label: string; values: Record<string, unknown> }[]): Record<string, unknown> {
  const flag = (name: string): boolean => settings.bool(name) ?? false;
  const text = (name: string): string => settings.text(name) ?? "";
  const seconds = (value: number | undefined): number => Math.round((value ?? 0) * 1e9);
  const harmless = (values: Record<string, unknown>): Record<string, unknown> => Object.fromEntries(Object.entries(values).filter(([name]) => name === "tls_cert_file" || name === "tls_key_file" || !SECRET_SETTING.test(name)));
  const telemetry = new Settings(blocks("telemetry", false)[0]?.values ?? {}, "telemetry: ");
  const ns = (name: string, fallback: number): number => Math.round((telemetry.duration(name) ?? fallback) * 1e9);
  return {
    administrative_namespace_path: text("administrative_namespace_path"), allow_audit_log_prefixing: flag("allow_audit_log_prefixing"), api_addr: config.apiAddress ?? "", cache_size: settings.int("cache_size") ?? 0,
    cluster_addr: config.clusterAddress ?? "", cluster_cipher_suites: text("cluster_cipher_suites"), cluster_name: config.clusterName ?? "", default_lease_ttl: seconds(config.defaultLeaseTtl) / 1e9,
    default_max_request_duration: seconds(config.maxRequestDuration) / 1e9, deny_slash_in_templated_paths: flag("deny_slash_in_templated_paths"), detect_deadlocks: text("detect_deadlocks"), disable_cache: flag("disable_cache"),
    disable_clustering: flag("disable_clustering"), disable_goroutine_trace_dump: flag("disable_goroutine_trace_dump"), disable_indexing: flag("disable_indexing"), disable_mlock: flag("disable_mlock"),
    disable_performance_standby: flag("disable_performance_standby"), disable_printable_check: flag("disable_printable_check"), disable_sealwrap: flag("disable_sealwrap"), disable_sentinel_trace: flag("disable_sentinel_trace"),
    enable_post_unseal_trace: flag("enable_post_unseal_trace"), enable_response_header_hostname: flag("enable_response_header_hostname"), enable_response_header_raft_node_id: flag("enable_response_header_raft_node_id"),
    enable_ui: flag("ui"), enable_unauthenticated_access: config.unauthenticatedAccess ?? null, experiments: settings.list("experiments") ?? null, imprecise_lease_role_tracking: flag("imprecise_lease_role_tracking"),
    introspection_endpoint: flag("introspection_endpoint"), listeners: blocks("listener").map((b) => ({ config: harmless(b.values), type: b.label })), log_format: config.logFormat ?? "", log_level: config.logLevel ?? "",
    log_requests_level: text("log_requests_level"), max_lease_ttl: seconds(config.maxLeaseTtl) / 1e9, operator_namespace_path: text("operator_namespace_path"), pid_file: config.pidFile ?? "", plugin_directory: text("plugin_directory"),
    plugin_file_permissions: settings.int("plugin_file_permissions") ?? 0, plugin_file_uid: settings.int("plugin_file_uid") ?? 0, plugin_tmpdir: text("plugin_tmpdir"), post_unseal_trace_directory: text("post_unseal_trace_directory"),
    raw_storage_endpoint: flag("raw_storage_endpoint"), remove_irrevocable_lease_after: seconds(settings.duration("remove_irrevocable_lease_after")) / 1e9,
    seals: [{ disabled: false, name: config.seal?.type ?? "shamir", priority: 1, type: config.seal?.type ?? "shamir" }],
    storage: { cluster_addr: config.clusterAddress ?? "", disable_clustering: flag("disable_clustering"), ...(config.storage.type === "raft" ? { raft: { max_entry_size: config.storage.maxEntrySize === undefined ? "" : String(config.storage.maxEntrySize) } } : {}), redirect_addr: config.apiAddress ?? "", type: config.storage.type },
    telemetry: {
      add_lease_metrics_namespace_labels: telemetry.bool("add_lease_metrics_namespace_labels") ?? false, add_mount_point_rollback_metrics: telemetry.bool("add_mount_point_rollback_metrics") ?? false,
      ...Object.fromEntries(["api_app", "api_token", "api_url", "broker_id", "broker_select_tag", "check_display_name", "check_force_metric_activation", "check_id", "check_instance_id", "check_search_tag", "check_tags", "submission_interval", "submission_url"].map((name) => [`circonus_${name}`, ""])),
      disable_hostname: telemetry.bool("disable_hostname") ?? false, dogstatsd_addr: telemetry.text("dogstatsd_addr") ?? "", dogstatsd_tags: telemetry.list("dogstatsd_tags") ?? null, lease_metrics_epsilon: ns("lease_metrics_epsilon", 3600),
      maximum_gauge_cardinality: telemetry.int("maximum_gauge_cardinality") ?? 500, metrics_prefix: telemetry.text("metrics_prefix") ?? "", num_lease_metrics_buckets: telemetry.int("num_lease_metrics_buckets") ?? 168,
      prometheus_retention_time: ns("prometheus_retention_time", 86_400), stackdriver_debug_logs: false, stackdriver_location: "", stackdriver_namespace: "", stackdriver_project_id: "", statsd_address: telemetry.text("statsd_address") ?? "",
      statsite_address: telemetry.text("statsite_address") ?? "", usage_gauge_period: ns("usage_gauge_period", 600),
    },
  };
}
