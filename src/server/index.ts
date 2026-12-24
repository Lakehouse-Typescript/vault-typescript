import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, networkInterfaces, tmpdir } from "node:os";
import { join } from "node:path";
import { createIdentity } from "../builtin/identity/index.ts";
import { cubbyholeBackend } from "../builtin/logical/cubbyhole.ts";
import { CREDENTIAL, DATABASE_PLUGINS, LOGICAL } from "../builtin/registry.ts";
import { systemBackend } from "../builtin/system/index.ts";
import { tokenBackend } from "../builtin/token.ts";
import { Core } from "../core/core.ts";
import { Operator } from "../core/operator.ts";
import type { BackendType } from "../core/types.ts";
import { HttpApi } from "../http/api.ts";
import { MAX_REQUEST_SIZE } from "../http/body.ts";
import { Listener, splitAddress } from "../http/listener.ts";
import { raftPaths } from "../raft/paths.ts";
import { RaftStorage } from "../raft/storage.ts";
import { StaticSeal, TransitSeal } from "../seal/auto.ts";
import type { AutoSeal } from "../seal/seal.ts";
import { MemoryStorage } from "../storage/memory.ts";
import type { PhysicalStorage } from "../storage/physical.ts";
import { FileStorage } from "../storage/sqlite.ts";
import { errorMessage } from "../util/errors.ts";
import { Logger, parseLogLevel, type LogLevel, type LogSink } from "../util/logger.ts";
import { sleep } from "../util/sync.ts";
import { BUILD_DATE, VAULT_VERSION } from "../version.ts";
import { ConfigError, describeConfig, loadConfig, parseConfig, type ListenerConfig, type ServerConfig } from "./config.ts";
import { createDevCertificates } from "./dev-tls.ts";
import { LogFile } from "./log-file.ts";

export { ConfigError, loadConfig, parseConfig };
export type { ListenerConfig, SealSettings, ServerConfig, StorageConfig } from "./config.ts";
export type { AutoSeal } from "../seal/seal.ts";
export type { BackendConfig, BackendType } from "../core/types.ts";
export type { PhysicalStorage, StorageOp, ListOptions } from "../storage/physical.ts";
export type { Backend, FieldData, FieldSpec, Handler, PathSpec, SecretType } from "../logical/framework.ts";
export type { Auth, Request, Response } from "../logical/types.ts";
export type { Storage } from "../logical/storage.ts";

/** A server for development: in memory, unsealed and with a known root token. Everything is gone when it ends. */
export interface DevOptions {
  /** Token with all rights. Random by default. */
  readonly rootToken?: string | undefined;
  /** "127.0.0.1:8200" by default. Port 0 takes any free port. */
  readonly listenAddress?: string | undefined;
  /** Serves HTTPS with certificates made for this run. */
  readonly tls?: boolean | undefined;
  /** Where the certificates go. A new temporary directory by default. */
  readonly tlsDirectory?: string | undefined;
  /** Mounts version 1 of the kv engine at secret/ instead of version 2. */
  readonly kvV1?: boolean | undefined;
}

export interface ServerOptions {
  /** Settings, the same as in a configuration file. `loadConfig` and `parseConfig` make them from files. */
  readonly config?: ServerConfig | undefined;
  readonly dev?: DevOptions | true | undefined;
  /** Unseals the server with a key service of your choice. */
  readonly autoSeal?: AutoSeal | undefined;
  /** Storage of your own instead of the one in the configuration. */
  readonly storage?: PhysicalStorage | undefined;
  /** More secrets engines by type. */
  readonly secretsEngines?: Readonly<Record<string, BackendType>> | undefined;
  /** More login methods by type. */
  readonly authMethods?: Readonly<Record<string, BackendType>> | undefined;
  /** Least important messages to log. `"off"` when the server is started from code without a level. */
  readonly logLevel?: LogLevel | undefined;
  readonly logFormat?: "standard" | "json" | undefined;
  /** Takes the log lines instead of the standard error output. */
  readonly onLog?: ((line: string) => void) | undefined;
  /** Used by the command line for sys/config/state/sanitized. */
  readonly sanitizedConfig?: Record<string, unknown> | undefined;
}

export interface VaultServer extends AsyncDisposable {
  /** URL of the first listener. */
  readonly url: string;
  readonly urls: readonly string[];
  /** Set for development servers. */
  readonly rootToken: string | undefined;
  readonly unsealKey: string | undefined;
  /** File with the authority to trust, for development servers with TLS. */
  readonly caFile: string | undefined;
  readonly clusterAddress: string;
  /** Reads certificates and the log file again. */
  reload(config?: ServerConfig): Promise<void>;
  /** Hands over the leadership, finishes running requests and ends the server. */
  close(): Promise<void>;
}

/** First address of this machine that others can reach. */
function ownAddress(): string {
  for (const list of Object.values(networkInterfaces())) for (const item of list ?? []) if (!item.internal && item.family === "IPv4") return item.address;
  return "127.0.0.1";
}

function reachable(address: string): { host: string; port: number } {
  const { host, port } = splitAddress(address);
  return { host: host === "" || host === "0.0.0.0" || host === "::" ? ownAddress() : host.includes(":") ? `[${host}]` : host, port };
}

/** Starts a server and resolves once it accepts requests. */
export async function startServer(options: ServerOptions): Promise<VaultServer> {
  const dev = options.dev === true ? {} : options.dev;
  const cleanUp: (() => void | Promise<void>)[] = [];
  let { config } = options;
  let caFile: string | undefined;
  if (dev) {
    const listener: { -readonly [K in keyof ListenerConfig]: ListenerConfig[K] } = { address: dev.listenAddress ?? "127.0.0.1:8200" };
    if (dev.tls) {
      const directory = dev.tlsDirectory ?? mkdtempSync(join(tmpdir(), "vault-tls-"));
      if (!dev.tlsDirectory) cleanUp.push(() => rmSync(directory, { recursive: true, force: true }));
      const files = createDevCertificates(directory, [splitAddress(listener.address).host]);
      caFile = files.caFile;
      listener.tls = { certFile: files.certFile, keyFile: files.keyFile };
    }
    config = { ...config, introspectionEndpoint: config?.introspectionEndpoint ?? true, rawStorageEndpoint: config?.rawStorageEndpoint ?? true, storage: { type: "inmem" }, listeners: [listener, ...(config?.listeners ?? [])] };
  }
  if (!config) throw new ConfigError("a server needs a config or dev");
  if (config.listeners.length === 0) throw new ConfigError("at least one listener is needed");

  const logFile = config.logFile ? new LogFile({ path: config.logFile, maxBytes: config.logRotateBytes, maxAge: config.logRotateDuration, maxFiles: config.logRotateMaxFiles }) : undefined;
  if (logFile) cleanUp.push(() => logFile.close());
  const print = options.onLog ?? ((line: string) => void process.stderr.write(line));
  const level = options.logLevel ?? (config.logLevel === undefined ? undefined : parseLogLevel(config.logLevel));
  if (config.logLevel !== undefined && !level) throw new ConfigError(`unknown log level: ${config.logLevel}`);
  const sink: LogSink = {
    level: level ?? (options.onLog || logFile ? "info" : "off"), format: options.logFormat ?? (config.logFormat === "json" ? "json" : "standard"),
    write: (line) => {
      print(line);
      logFile?.write(line);
    },
  };
  const log = new Logger("", sink);
  const listeners: Listener[] = [];
  let core: Core | undefined;
  let physical: PhysicalStorage | undefined;
  try {
    const first = config.listeners[0]!;
    const isUnix = (l: ListenerConfig): boolean => l.address.startsWith("unix:") || l.address.startsWith("/");
    const apiFrom = reachable(isUnix(first) ? "127.0.0.1:8200" : first.address);
    const apiAddress = config.apiAddress ?? `${first.tls ? "https" : "http"}://${apiFrom.host}:${apiFrom.port}`;
    const clusterListen = config.listeners.filter((l) => !isUnix(l)).map((l) => {
      if (l.clusterAddress) return l.clusterAddress;
      const { host, port } = splitAddress(l.address);
      return `${host.includes(":") ? `[${host}]` : host}:${port === 0 ? 0 : port + 1}`;
    });
    const apiUrl = new URL(apiAddress);
    const clusterAddress = config.clusterAddress ?? (first.clusterAddress && !isUnix(first) ? `https://${reachable(first.clusterAddress).host}:${reachable(first.clusterAddress).port}` : `https://${apiUrl.hostname}:${Number(apiUrl.port || 8200) + 1}`);

    const { storage } = config;
    let raft: RaftStorage | undefined;
    if (options.storage) physical = options.storage;
    else if (storage.type === "raft") {
      const { type: _type, ...settings } = storage;
      physical = raft = new RaftStorage({ ...settings, clusterListen, clusterAddress, apiAddress, logger: log.child("storage.raft") });
    } else physical = storage.type === "file" ? new FileStorage(storage.path) : new MemoryStorage();

    const { seal } = config;
    const autoSeal: AutoSeal | undefined = options.autoSeal ?? (seal?.type === "transit" ? new TransitSeal(seal, log.child("seal.transit")) : seal?.type === "static" ? new StaticSeal(seal) : undefined);
    if (autoSeal?.close) cleanUp.push(() => autoSeal.close!());

    core = new Core({
      physical, autoSeal, ha: raft, logger: log.child("core"), systemPaths: raft && raftPaths(raft),
      logical: new Map([...LOGICAL, ...Object.entries(options.secretsEngines ?? {})]), credential: new Map([...CREDENTIAL, ...Object.entries(options.authMethods ?? {})]), databasePlugins: DATABASE_PLUGINS,
      internal: { system: systemBackend, token: tokenBackend, cubbyhole: cubbyholeBackend }, identity: createIdentity,
      clusterName: config.clusterName, defaultLeaseTtl: config.defaultLeaseTtl, maxLeaseTtl: config.maxLeaseTtl, apiAddress, clusterAddress, cacheSize: config.cacheSize, rawStorageEndpoint: config.rawStorageEndpoint,
      introspectionEndpoint: config.introspectionEndpoint, allowAuditPrefix: config.allowAuditLogPrefixing, denySlashInTemplates: config.denySlashInTemplatedPaths, crossNamespaceIdentity: config.crossNamespaceIdentity, unauthenticatedAccess: config.unauthenticatedAccess,
      userLockout: config.userLockout, sanitizedConfig: options.sanitizedConfig ?? describeConfig(config),
    });
    const operator = new Operator(core);
    const common = { storageType: physical.type, hostnameHeader: config.hostnameHeader, raftNodeIdHeader: config.raftNodeIdHeader ? raft?.nodeId : undefined };
    if (raft) {
      // The server that passes a request on has checked its size, so here the largest limit counts.
      const sizes = config.listeners.map((l) => l.maxRequestSize ?? MAX_REQUEST_SIZE);
      const api = new HttpApi(core, operator, { storageType: physical.type, maxRequestDuration: config.maxRequestDuration, maxRequestSize: sizes.includes(0) ? 0 : Math.max(...sizes, MAX_REQUEST_SIZE) });
      raft.serveForwarded = (call) => api.serveForwarded(call);
    }

    let rootToken: string | undefined;
    let unsealKey: string | undefined;
    if (dev) {
      const made = await core.initialize({ shares: 1, threshold: 1 });
      unsealKey = made.keys[0]!.toString("base64");
      await core.submitShare(made.keys[0]!);
      rootToken = made.rootToken;
      if (dev.rootToken) {
        await core.replaceRootToken(dev.rootToken, made.rootToken);
        rootToken = dev.rootToken;
      }
      await core.mounts.mount(core.namespaces.byId("root")!, { table: "secret", path: "secret/", type: "kv", description: "key/value secret storage", options: { version: dev.kvV1 ? "1" : "2" } });
    }

    const urls: string[] = [];
    for (const { address, clusterAddress: _cluster, tls, readHeaderTimeout, readTimeout, idleTimeout, tlsReloadInterval, socketMode, ...api } of config.listeners) {
      const listener = new Listener({ address, tls, readHeaderTimeout, readTimeout, idleTimeout }, new HttpApi(core, operator, { ...common, maxRequestDuration: config.maxRequestDuration, ...defined(api) }), log.child("listener"));
      const { url } = await listener.listen();
      listeners.push(listener);
      urls.push(url);
      if (socketMode !== undefined) chmodSync(address.replace(/^unix:(?:\/\/)?/, ""), socketMode);
      if (tlsReloadInterval) {
        const timer = setInterval(() => void listener.reload(), tlsReloadInterval * 1000);
        timer.unref();
        cleanUp.push(() => clearInterval(timer));
      }
    }

    // A sealed server with an automatic seal keeps trying, because the key service may come back.
    const running = new AbortController();
    const awake = core;
    let trying: Promise<void> | undefined;
    const autoUnseal = async (): Promise<void> => {
      for (let wait = 1000; !running.signal.aborted; wait = Math.min(wait * 2, 30_000)) {
        try {
          await awake.autoUnseal();
          return;
        } catch (error) {
          log.warn("the automatic seal could not open this server yet", { error: errorMessage(error) });
        }
        await sleep(wait, running.signal);
      }
    };
    if (autoSeal && !dev) {
      trying = autoUnseal();
      if (raft) raft.onJoining = () => { trying = (trying ?? Promise.resolve()).then(autoUnseal); };
    }
    await raft?.retryJoin();

    let closing: Promise<void> | undefined;
    const close = (): Promise<void> => (closing ??= (async () => {
      running.abort();
      // The leadership goes first, so that the others can take over while this server finishes its requests.
      await raft?.stepDown().catch(() => undefined);
      await Promise.all(listeners.map((listener) => listener.close()));
      await trying?.catch(() => undefined);
      await awake.close();
      for (const step of cleanUp.reverse()) await step();
    })());
    return {
      url: urls[0]!, urls, rootToken, unsealKey, caFile, clusterAddress, close, [Symbol.asyncDispose]: close,
      reload: async (next) => {
        const wanted = next?.logLevel === undefined ? undefined : parseLogLevel(next.logLevel);
        if (wanted) sink.level = wanted;
        logFile?.reopen();
        await Promise.all(listeners.map((listener) => listener.reload()));
      },
    };
  } catch (error) {
    await Promise.all(listeners.map((listener) => listener.close(0)));
    if (core) await core.close().catch(() => undefined);
    else await physical?.close().catch(() => undefined);
    for (const step of cleanUp.reverse()) await step();
    throw error;
  }
}

function defined<T extends object>(value: T): Partial<T> {
  return Object.fromEntries(Object.entries(value).filter(([, v]) => v !== undefined)) as Partial<T>;
}

export interface ServerCommandOptions {
  readonly dev?: (DevOptions & {
    /** Leaves the token file of the command line alone. */
    readonly noStoreToken?: boolean | undefined;
  }) | undefined;
  readonly configPaths: readonly string[];
  readonly logLevel?: string | undefined;
  readonly logFormat?: string | undefined;
  readonly logFile?: string | undefined;
  readonly logRotateBytes?: number | undefined;
  readonly logRotateDuration?: number | undefined;
  readonly logRotateMaxFiles?: number | undefined;
}

/** `vault-ts server`: runs until a signal arrives and returns the exit code. */
export async function runServerCommand(options: ServerCommandOptions): Promise<number> {
  const out = (text: string): void => void process.stdout.write(`${text}\n`);
  const fail = (text: string): number => {
    process.stderr.write(`${text}\n`);
    return 1;
  };
  const { dev, configPaths } = options;
  if (!dev && configPaths.length === 0) return fail("Must specify at least one config path using -config");
  const load = (): { config: ServerConfig; warnings: string[]; sanitized: Record<string, unknown> } => {
    if (configPaths.length > 0) return loadConfig(configPaths);
    return parseConfig(`storage "inmem" {}\ndisable_mlock = true\nui = true\nlistener "tcp" { address = ${JSON.stringify(dev?.listenAddress ?? "127.0.0.1:8200")}\n tls_disable = true }`);
  };
  let loaded: ReturnType<typeof load>;
  let server: VaultServer;
  try {
    loaded = load();
    const level = options.logLevel === undefined ? undefined : parseLogLevel(options.logLevel);
    if (options.logLevel !== undefined && !level) return fail(`unknown log level: ${options.logLevel}`);
    const config: ServerConfig = {
      ...loaded.config, logLevel: level ?? loaded.config.logLevel ?? "info", logFormat: options.logFormat ?? loaded.config.logFormat, logFile: options.logFile ?? loaded.config.logFile,
      logRotateBytes: options.logRotateBytes ?? loaded.config.logRotateBytes, logRotateDuration: options.logRotateDuration ?? loaded.config.logRotateDuration, logRotateMaxFiles: options.logRotateMaxFiles ?? loaded.config.logRotateMaxFiles,
    };
    for (const warning of loaded.warnings) process.stderr.write(`WARNING: ${warning}\n`);
    if (config.storage.type === "inmem" && !dev) process.stderr.write("\nWARNING: storage configured to use \"inmem\" which should NOT be used in production\n\n");
    // Log lines wait until the summary is out.
    const early: string[] = [];
    let started = false;
    server = await startServer({
      config: dev && configPaths.length === 0 ? { ...config, listeners: [] } : config, dev, sanitizedConfig: loaded.sanitized,
      onLog: (line) => {
        if (started) process.stderr.write(line);
        else early.push(line);
      },
    }).catch((error: unknown) => {
      for (const line of early) process.stderr.write(line);
      throw error;
    });
    const rows: [string, string][] = [
      ["Api Address", config.apiAddress ?? server.url], ["Cluster Address", server.clusterAddress], ...server.urls.map((url, i): [string, string] => [`Listener ${i + 1}`, url]), ["Log Level", String(config.logLevel)],
      ["Node.js", process.version], ["Storage", config.storage.type === "raft" ? "raft (HA available)" : config.storage.type], ["Version", `Vault v${VAULT_VERSION} compatible, built ${BUILD_DATE}`],
    ];
    const width = Math.max(...rows.map(([name]) => name.length)) + 5;
    out("==> Vault server configuration:\n");
    for (const [name, value] of rows) out(`${name.padStart(width)}: ${value}`);
    out("\n==> Vault server started! Log data will stream in below:\n");
    started = true;
    for (const line of early) process.stderr.write(line);
  } catch (error) {
    return fail(errorMessage(error));
  }
  if (loaded.config.pidFile) {
    const file = loaded.config.pidFile;
    writeFileSync(file, `${process.pid}`);
    process.once("exit", () => rmSync(file, { force: true }));
  }
  if (dev) {
    if (!dev.noStoreToken) {
      try {
        writeFileSync(join(homedir(), ".vault-token"), server.rootToken!, { mode: 0o600 });
      } catch (error) {
        process.stderr.write(`the token could not be saved for the command line: ${errorMessage(error)}\n`);
      }
    }
    const setting = process.platform === "win32" ? (name: string, value: string) => `    PS> $env:${name}="${value}"` : (name: string, value: string) => `    $ export ${name}='${value}'`;
    out(`WARNING! dev mode is enabled! In this mode, Vault runs entirely in-memory
and starts unsealed with a single unseal key. The root token is already
authenticated to the CLI, so you can immediately begin using Vault.

You may need to set the following environment variables:

${[setting("VAULT_ADDR", server.url), ...(server.caFile ? [setting("VAULT_CACERT", server.caFile)] : [])].join("\n")}

The unseal key and root token are displayed below in case you want to
seal/unseal the Vault or re-authenticate.

Unseal Key: ${server.unsealKey}
Root Token: ${server.rootToken}

Development mode should NOT be used in production installations!
`);
  }
  const { promise: ended, resolve: end } = Promise.withResolvers<void>();
  const shutDown = (): void => {
    out("==> Vault shutdown triggered");
    void server.close().catch((error: unknown) => process.stderr.write(`${errorMessage(error)}\n`)).then(() => end());
  };
  process.once("SIGINT", shutDown);
  process.once("SIGTERM", shutDown);
  process.on("SIGHUP", () => {
    out("==> Vault reload triggered");
    void (async () => {
      try {
        await server.reload(configPaths.length > 0 ? load().config : undefined);
      } catch (error) {
        process.stderr.write(`Error(s) were encountered during reload: ${errorMessage(error)}\n`);
      }
    })();
  });
  await ended;
  return 0;
}
