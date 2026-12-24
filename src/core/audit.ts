import { createHmac, randomBytes } from "node:crypto";
import { constants } from "node:fs";
import { open, stat, type FileHandle } from "node:fs/promises";
import { createSocket } from "node:dgram";
import { connect, type Socket } from "node:net";
import type { Storage } from "../logical/storage.ts";
import { badRequest, errorMessage } from "../util/errors.ts";
import { isObject, isRawNumber } from "../util/json.ts";
import type { Logger } from "../util/logger.ts";
import { parseTtl } from "../util/duration.ts";
import { uuid } from "../util/random.ts";
import { withTimeout } from "../util/sync.ts";
import { quote } from "../util/quote.ts";

export interface AuditRecord {
  path: string;
  type: string;
  description: string;
  options: Record<string, string>;
  local: boolean;
  uuid: string;
  /** Key of the hashes in this log. */
  salt: string;
}

/** One line of the audit log, with secrets still readable. Every device hides them with its own key. */
export interface AuditEntry {
  time: string;
  type: "request" | "response";
  auth?: Record<string, unknown> | undefined;
  request: Record<string, unknown>;
  response?: Record<string, unknown> | undefined;
  error?: string | undefined;
}

export interface AuditMask {
  requestKeys?: readonly string[];
  responseKeys?: readonly string[];
  /** Header names that are to be hashed. */
  hashedHeaders?: ReadonlySet<string>;
}

interface Sink {
  write(line: string): Promise<void>;
  reload?(): Promise<void>;
  close(): Promise<void>;
}

const READABLE_REQUEST = new Set(["client_id", "headers", "id", "mount_accessor", "mount_class", "mount_is_external_plugin", "mount_point", "mount_running_version", "mount_running_sha256", "mount_type", "namespace", "operation", "path", "remote_address", "remote_port", "client_certificate_serial_number", "policy_override", "replication_cluster", "wrap_ttl", "request_uri", "entity_created"]);
const READABLE_AUTH = new Set(["display_name", "policies", "token_policies", "identity_policies", "external_namespace_policies", "no_default_policy", "policy_results", "metadata", "entity_id", "entity_created", "num_uses", "remaining_uses", "token_issue_time", "token_ttl", "token_type", "token_params"]);
const READABLE_RESPONSE = new Set(["mount_accessor", "mount_class", "mount_is_external_plugin", "mount_point", "mount_running_plugin_version", "mount_running_sha256", "mount_type", "warnings", "redirect"]);
const READABLE_WRAP = new Set(["ttl", "creation_time", "creation_path"]);

export class AuditDevice {
  readonly record: AuditRecord;
  readonly #sink: Sink;
  readonly #raw: boolean;
  readonly #hashAccessor: boolean;
  readonly #elideLists: boolean;
  readonly #prefix: string;
  readonly #xml: boolean;

  constructor(record: AuditRecord, sink: Sink) {
    this.record = record;
    this.#sink = sink;
    const flag = (name: string, fallback: boolean): boolean => {
      const value = record.options[name];
      return value === undefined ? fallback : ["1", "t", "true", "TRUE", "True", "T"].includes(value);
    };
    this.#raw = flag("log_raw", false);
    this.#hashAccessor = flag("hmac_accessor", true);
    this.#elideLists = flag("elide_list_responses", false);
    this.#prefix = record.options["prefix"] ?? "";
    this.#xml = record.options["format"] === "jsonx";
  }

  hash(value: string): string {
    return `hmac-sha256:${createHmac("sha256", this.record.salt).update(value).digest("hex")}`;
  }

  #mask(value: unknown): unknown {
    if (typeof value === "string") return this.hash(value);
    if (Array.isArray(value)) return value.map((v) => this.#mask(v));
    if (isObject(value)) return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, this.#mask(v)]));
    return value;
  }

  #maskFields(section: Record<string, unknown>, readable: ReadonlySet<string>): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(section)) {
      if (value === undefined) continue;
      const accessor = key === "accessor" || key.endsWith("_accessor");
      if (readable.has(key) || (accessor && !this.#hashAccessor)) out[key] = value;
      else out[key] = this.#mask(value);
    }
    return out;
  }

  #maskData(data: unknown, exempt: readonly string[] | undefined): unknown {
    if (!isObject(data) || !exempt?.length) return this.#mask(data);
    return Object.fromEntries(Object.entries(data).map(([k, v]) => [k, exempt.includes(k) ? v : this.#mask(v)]));
  }

  render(entry: AuditEntry, mask: AuditMask): string {
    let auth = entry.auth;
    let request = entry.request;
    let response = entry.response;
    if (this.#elideLists && response && (request["operation"] === "list" || request["operation"] === "scan") && isObject(response["data"])) {
      const data = { ...response["data"] };
      if (Array.isArray(data["keys"])) data["keys"] = data["keys"].length;
      if (isObject(data["key_info"])) data["key_info"] = Object.keys(data["key_info"]).length;
      response = { ...response, data };
    }
    if (!this.#raw) {
      auth = auth && this.#maskFields(auth, READABLE_AUTH);
      const { data, ...rest } = request;
      request = this.#maskFields(rest, READABLE_REQUEST);
      if (data !== undefined) request["data"] = this.#maskData(data, mask.requestKeys);
      if (isObject(rest["headers"]) && mask.hashedHeaders?.size) {
        request["headers"] = Object.fromEntries(Object.entries(rest["headers"]).map(([k, v]) => [k, mask.hashedHeaders!.has(k) ? this.#mask(v) : v]));
      }
      if (response) {
        const { data: answer, auth: login, wrap_info: wrap, secret, ...others } = response;
        const masked = this.#maskFields(others, READABLE_RESPONSE);
        if (answer !== undefined) masked["data"] = this.#maskData(answer, mask.responseKeys);
        if (isObject(login)) masked["auth"] = this.#maskFields(login, READABLE_AUTH);
        if (isObject(wrap)) masked["wrap_info"] = this.#maskFields(wrap, READABLE_WRAP);
        if (secret !== undefined) masked["secret"] = secret;
        response = masked;
      }
    }
    const line = {
      ...(auth ? { auth } : {}), ...(entry.error ? { error: entry.error } : {}), request, ...(response ? { response } : {}), time: entry.time, type: entry.type,
    };
    return `${this.#prefix}${this.#xml ? toXml("", line) : JSON.stringify(line)}\n`;
  }

  async log(entry: AuditEntry, mask: AuditMask): Promise<void> {
    await this.#sink.write(this.render(entry, mask));
  }

  async reload(): Promise<void> {
    await this.#sink.reload?.();
  }

  async close(): Promise<void> {
    await this.#sink.close();
  }
}

function escapeXml(text: string): string {
  return text.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

/** The jsonx layout: every JSON value becomes an element. */
function toXml(name: string, value: unknown): string {
  const attribute = name ? ` name="${escapeXml(name)}"` : "";
  if (Array.isArray(value)) return `<json:array${attribute}>${value.map((v) => toXml("", v)).join("")}</json:array>`;
  if (isRawNumber(value)) return `<json:number${attribute}>${value.rawJSON}</json:number>`;
  if (isObject(value)) {
    const root = name ? "" : "";
    return `<json:object${attribute}${root}>${Object.keys(value).sort().filter((k) => value[k] !== undefined).map((k) => toXml(k, value[k])).join("")}</json:object>`;
  }
  if (typeof value === "string") return `<json:string${attribute}>${escapeXml(value)}</json:string>`;
  if (value === null || value === undefined) return `<json:null${attribute} />`;
  return `<json:${typeof value}${attribute}>${String(value)}</json:${typeof value}>`;
}

/** Appends to a file. Lines that arrive together go out in one write. */
class FileSink implements Sink {
  readonly #path: string;
  readonly #mode: number | undefined;
  #handle: FileHandle | undefined;
  #waiting: { line: string; resolve: () => void; reject: (error: unknown) => void }[] = [];
  #busy = false;

  constructor(path: string, mode: number | undefined) {
    this.#path = path;
    this.#mode = mode;
  }

  async #open(): Promise<FileHandle> {
    if (this.#handle) return this.#handle;
    const flags = constants.O_APPEND | constants.O_WRONLY | constants.O_CREAT;
    const handle = await open(this.#path, flags, this.#mode || 0o600);
    if (this.#mode && (await stat(this.#path)).isFile()) await handle.chmod(this.#mode);
    this.#handle = handle;
    return handle;
  }

  async start(): Promise<void> {
    await this.#open();
  }

  write(line: string): Promise<void> {
    if (this.#path === "stdout") {
      return new Promise((resolve, reject) => process.stdout.write(line, (error) => (error ? reject(error) : resolve())));
    }
    if (this.#path === "discard") return Promise.resolve();
    return new Promise((resolve, reject) => {
      this.#waiting.push({ line, resolve, reject });
      if (!this.#busy) void this.#flush();
    });
  }

  async #flush(): Promise<void> {
    this.#busy = true;
    while (this.#waiting.length > 0) {
      const batch = this.#waiting;
      this.#waiting = [];
      try {
        const text = Buffer.from(batch.map((b) => b.line).join(""));
        const handle = await this.#open();
        let at = 0;
        while (at < text.length) at += (await handle.write(text, at)).bytesWritten;
        for (const item of batch) item.resolve();
      } catch (error) {
        // Open the file again next time; the disk may be back by then.
        await this.reload();
        for (const item of batch) item.reject(error);
      }
    }
    this.#busy = false;
  }

  /** Closes the file, so that the next line opens a fresh one after a log rotation. */
  async reload(): Promise<void> {
    const handle = this.#handle;
    this.#handle = undefined;
    await handle?.close().catch(() => undefined);
  }

  async close(): Promise<void> {
    await this.reload();
  }
}

class SocketSink implements Sink {
  readonly #options: { type: string; address: string; timeout: number };
  #socket: Socket | undefined;

  constructor(options: { type: string; address: string; timeout: number }) {
    this.#options = options;
  }

  async #connection(): Promise<Socket> {
    if (this.#socket && !this.#socket.destroyed) return this.#socket;
    const { type, address, timeout } = this.#options;
    const at = address.lastIndexOf(":");
    const socket = type === "unix" ? connect(address) : connect(Number(address.slice(at + 1)), address.slice(0, at).replace(/^\[|\]$/g, ""));
    socket.setTimeout(timeout, () => socket.destroy(new Error("timeout")));
    await new Promise<void>((resolve, reject) => {
      socket.once("connect", resolve);
      socket.once("error", reject);
      socket.once("close", () => reject(new Error("connection closed")));
    });
    socket.setTimeout(0);
    socket.on("error", () => socket.destroy());
    socket.unref();
    this.#socket = socket;
    return socket;
  }

  async write(line: string): Promise<void> {
    if (this.#options.type === "udp") {
      const { address } = this.#options;
      const at = address.lastIndexOf(":");
      const socket = createSocket(address.startsWith("[") ? "udp6" : "udp4");
      await new Promise<void>((resolve, reject) => {
        socket.send(line, Number(address.slice(at + 1)), address.slice(0, at).replace(/^\[|\]$/g, ""), (error) => (error ? reject(error) : resolve()));
      }).finally(() => socket.close());
      return;
    }
    // The other side may have gone away since the last line, so a second connection gets a try.
    for (let attempt = 0; ; attempt++) {
      try {
        const socket = await this.#connection();
        // Somebody who stopped reading must not hold up the requests of everybody.
        await withTimeout(new Promise<void>((resolve, reject) => socket.write(line, (error) => (error ? reject(error) : resolve()))), this.#options.timeout, "timeout");
        return;
      } catch (error) {
        this.#socket?.destroy();
        this.#socket = undefined;
        if (attempt > 0) throw error;
      }
    }
  }

  async close(): Promise<void> {
    this.#socket?.destroy();
  }
}

const FACILITIES: Record<string, number> = { KERN: 0, USER: 1, MAIL: 2, DAEMON: 3, AUTH: 4, SYSLOG: 5, LPR: 6, NEWS: 7, UUCP: 8, CRON: 9, AUTHPRIV: 10, FTP: 11, LOCAL0: 16, LOCAL1: 17, LOCAL2: 18, LOCAL3: 19, LOCAL4: 20, LOCAL5: 21, LOCAL6: 22, LOCAL7: 23 };

/** Hands lines to the local syslog through the `logger` command, the only way without native code. */
class SyslogSink implements Sink {
  readonly #facility: string;
  readonly #tag: string;

  constructor(facility: string, tag: string) {
    this.#facility = facility;
    this.#tag = tag;
  }

  async write(line: string): Promise<void> {
    const { spawn } = await import("node:child_process");
    await new Promise<void>((resolve, reject) => {
      const child = spawn("logger", ["-p", `${this.#facility.toLowerCase()}.info`, "-t", this.#tag, "--size", "1048576"], { stdio: ["pipe", "ignore", "ignore"] });
      child.on("error", reject);
      child.on("exit", (code) => (code === 0 ? resolve() : reject(new Error(`logger exited with code ${code}`))));
      child.stdin.on("error", reject);
      child.stdin.end(line);
    });
  }

  async close(): Promise<void> {}
}

export async function createDevice(record: AuditRecord): Promise<AuditDevice> {
  const { options } = record;
  const format = options["format"] ?? "json";
  if (format !== "json" && format !== "jsonx") throw badRequest(`unsupported "format": invalid configuration`);
  switch (record.type) {
    case "file": {
      const path = options["file_path"] ?? options["path"];
      if (!path) throw badRequest(`"file_path" is required: invalid configuration`);
      let mode: number | undefined = 0o600;
      if (options["mode"] !== undefined) {
        if (!/^[0-7]{1,4}$/.test(options["mode"])) throw badRequest(`unable to parse "mode": invalid configuration`);
        mode = parseInt(options["mode"], 8) || undefined;
        if (mode && mode & 0o111) throw badRequest(`"mode" can't make the file executable: invalid configuration`);
      }
      return new AuditDevice(record, new FileSink(path, mode));
    }
    case "socket": {
      const address = options["address"];
      if (!address) throw badRequest(`"address" is required: invalid configuration`);
      const type = options["socket_type"] ?? "tcp";
      if (!["tcp", "udp", "unix"].includes(type)) throw badRequest(`"socket_type" must be tcp, udp or unix: invalid configuration`);
      return new AuditDevice(record, new SocketSink({ type, address, timeout: (parseTtl(options["write_timeout"] ?? "2s") || 2) * 1000 }));
    }
    case "syslog": {
      const facility = options["facility"] ?? "AUTH";
      if (FACILITIES[facility.toUpperCase()] === undefined) throw badRequest(`invalid "facility": invalid configuration`);
      return new AuditDevice(record, new SyslogSink(facility, options["tag"] ?? "vault"));
    }
    default:
      throw unknownType(record.type);
  }
}

const unknownType = (type: string): Error => badRequest(`unknown backend type: ${quote(type)}: invalid configuration`);

/** All audit devices of the server. A request only goes on when at least one of them took its line. */
export class AuditBroker {
  readonly #devices = new Map<string, AuditDevice>();
  readonly #headers = new Map<string, { hmac: boolean }>();
  readonly #log: Logger;
  #storage: Storage | undefined;

  constructor(log: Logger) {
    this.#log = log;
  }

  get enabled(): boolean {
    return this.#devices.size > 0;
  }

  async load(storage: Storage): Promise<void> {
    this.#storage = storage;
    for (const record of (await storage.getJson<AuditRecord[]>("audit")) ?? []) {
      // What stops a device from working shows with the first line, and then no request passes until it works again.
      this.#devices.set(record.path, await createDevice(record));
    }
    const headers = await storage.getJson<Record<string, { hmac: boolean }>>("audited-headers");
    for (const [name, setting] of Object.entries(headers ?? {})) this.#headers.set(name, setting);
  }

  async unload(): Promise<void> {
    const devices = [...this.#devices.values()];
    this.#devices.clear();
    this.#headers.clear();
    this.#storage = undefined;
    await Promise.all(devices.map((d) => d.close()));
  }

  list(): AuditRecord[] {
    return [...this.#devices.values()].map((d) => d.record);
  }

  async #save(): Promise<void> {
    await this.#storage!.putJson("audit", this.list());
  }

  async enable(spec: Omit<AuditRecord, "uuid" | "salt">): Promise<void> {
    if (!["file", "socket", "syslog"].includes(spec.type)) throw unknownType(spec.type);
    for (const path of this.#devices.keys()) {
      if (path.startsWith(spec.path) || spec.path.startsWith(path)) throw badRequest("path already in use: invalid configuration");
    }
    const record: AuditRecord = { ...spec, uuid: uuid(), salt: randomBytes(32).toString("hex") };
    const device = await createDevice(record);
    const now = new Date().toISOString();
    try {
      // A first line shows at once whether the device works, before anything depends on it.
      await device.log({ time: now, type: "request", request: { id: uuid(), namespace: { id: "root" }, operation: "update", path: "sys/audit/test" } }, {});
    } catch (error) {
      await device.close();
      throw badRequest(`the audit device could not write its first entry: ${errorMessage(error)}`);
    }
    this.#devices.set(record.path, device);
    try {
      await this.#save();
    } catch (error) {
      this.#devices.delete(record.path);
      await device.close();
      throw error;
    }
  }

  async disable(path: string): Promise<boolean> {
    const device = this.#devices.get(path);
    if (!device) return false;
    this.#devices.delete(path);
    await this.#save();
    await device.close();
    return true;
  }

  hash(path: string, input: string): string {
    const device = this.#devices.get(path);
    if (!device) throw badRequest(`unknown audit backend ${quote(path)}`);
    return device.hash(input);
  }

  async reload(): Promise<void> {
    await Promise.all([...this.#devices.values()].map((d) => d.reload()));
  }

  /** Headers that end up in the log, always including these three. */
  headerSettings(): Map<string, { hmac: boolean }> {
    return new Map([["correlation-id", { hmac: false }], ["user-agent", { hmac: false }], ["x-correlation-id", { hmac: false }], ...this.#headers]);
  }

  async setHeader(name: string, setting: { hmac: boolean } | undefined): Promise<void> {
    if (setting) this.#headers.set(name.toLowerCase(), setting);
    else this.#headers.delete(name.toLowerCase());
    await this.#storage!.putJson("audited-headers", Object.fromEntries(this.#headers));
  }

  pickHeaders(headers: Readonly<Record<string, string | string[] | undefined>>): Record<string, string[]> | undefined {
    const out: Record<string, string[]> = {};
    for (const name of this.headerSettings().keys()) {
      const value = headers[name];
      if (value !== undefined) out[name] = Array.isArray(value) ? value : [value];
    }
    return Object.keys(out).length > 0 ? out : undefined;
  }

  /** Writes to every device. Throws when there are devices and none of them worked. */
  async log(entry: AuditEntry, mask: AuditMask): Promise<void> {
    if (this.#devices.size === 0) return;
    const hashedHeaders = new Set([...this.headerSettings()].filter(([, s]) => s.hmac).map(([name]) => name));
    const results = await Promise.allSettled([...this.#devices.values()].map((device) => device.log(entry, { ...mask, hashedHeaders })));
    let worked = false;
    results.forEach((result, i) => {
      if (result.status === "fulfilled") worked = true;
      else this.#log.error("audit device failed to log", { path: [...this.#devices.keys()][i], error: errorMessage(result.reason) });
    });
    if (!worked) throw new Error("no audit backend succeeded in logging");
  }
}
