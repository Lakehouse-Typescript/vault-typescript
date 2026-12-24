import type { TestContext } from "node:test";
import { CREDENTIAL } from "../src/builtin/registry.ts";
import { cubbyholeBackend } from "../src/builtin/logical/cubbyhole.ts";
import { createIdentity } from "../src/builtin/identity/index.ts";
import { systemBackend } from "../src/builtin/system/index.ts";
import { tokenBackend } from "../src/builtin/token.ts";
import { Core } from "../src/core/core.ts";
import type { IncomingRequest } from "../src/core/types.ts";
import type { Auth } from "../src/logical/types.ts";
import { MemoryStorage } from "../src/storage/memory.ts";
import type { ListOptions, PhysicalStorage, StorageOp } from "../src/storage/physical.ts";
import { LogicalError } from "../src/util/errors.ts";
import { Logger } from "../src/util/logger.ts";
import { uuid } from "../src/util/random.ts";

/** Loses writes on demand: with "before" nothing is stored, with "after" the write is stored and reported as failed. */
export class ShakyDisk implements PhysicalStorage {
  readonly type = "inmem";
  readonly #inner: PhysicalStorage;
  fail: { when: "before" | "after"; key: RegExp } | undefined;

  constructor(inner: PhysicalStorage = new MemoryStorage()) {
    this.#inner = inner;
  }

  get(key: string): Promise<Uint8Array | undefined> {
    return this.#inner.get(key);
  }

  list(prefix: string, options?: ListOptions): Promise<string[]> {
    return this.#inner.list(prefix, options);
  }

  async close(): Promise<void> {}

  /** The same content for a server that starts after a crash. This disk takes no more writes. */
  successor(): ShakyDisk {
    this.fail = { when: "before", key: /^/ };
    return new ShakyDisk(this.#inner);
  }

  async commit(ops: readonly StorageOp[]): Promise<void> {
    const hit = this.fail && ops.some((op) => this.fail!.key.test(op.key)) ? this.fail.when : undefined;
    if (hit === "before") throw new Error("disk full");
    await this.#inner.commit(ops);
    if (hit === "after") throw new Error("disk gone");
  }
}

export interface Answer {
  readonly status: number;
  // The tests look into answers of every shape.
  readonly data: any;
  readonly auth: Auth | undefined;
  readonly warnings: readonly string[];
  readonly errors: readonly string[];
}

export interface CallOptions {
  readonly token?: string;
  readonly address?: string;
  /** DER of the client certificates, as a listener hands them over. */
  readonly certs?: readonly Uint8Array[];
}

/** A whole server without a listener, to test login methods with real tokens. */
export class LoginKit {
  disk = new ShakyDisk();
  readonly log: string[] = [];
  core!: Core;
  #keys: Buffer[] = [];

  static async start(t: TestContext, mounts: Record<string, string>): Promise<LoginKit> {
    const kit = new LoginKit();
    kit.#boot();
    const { keys, rootToken } = await kit.core.initialize({ shares: 1, threshold: 1 });
    // The server wipes what it is given.
    kit.#keys = keys.map((key) => Buffer.from(key));
    await kit.core.submitShare(keys[0]!);
    await kit.core.replaceRootToken("root", rootToken);
    for (const [path, type] of Object.entries(mounts)) await kit.write(`sys/auth/${path}`, { type });
    t.after(() => kit.core.close());
    return kit;
  }

  #boot(): void {
    const logger = new Logger("test", { level: "trace", write: (line) => { this.log.push(line); } });
    this.core = new Core({ physical: this.disk, logical: new Map(), credential: CREDENTIAL, databasePlugins: [], internal: { system: systemBackend, token: tokenBackend, cubbyhole: cubbyholeBackend }, identity: createIdentity, logger });
  }

  /** Starts the server again with nothing but what is on the disk. */
  async crash(): Promise<void> {
    const old = this.core;
    this.disk = this.disk.successor();
    this.#boot();
    await this.core.submitShare(Buffer.from(this.#keys[0]!));
    await old.close().catch(() => undefined);
  }

  async call(operation: IncomingRequest["operation"], path: string, data: Record<string, unknown> = {}, options: CallOptions = {}): Promise<Answer> {
    const connection = { remoteAddress: options.address ?? "127.0.0.1", remotePort: 1, protocol: "HTTP/1.1", peerCertificates: options.certs };
    try {
      const { response, auth } = await this.core.handle({ id: uuid(), operation, path, namespace: "", token: options.token ?? "root", data, headers: {}, connection });
      return { status: response?.status ?? 200, data: response?.data, auth, warnings: response?.warnings ?? [], errors: [] };
    } catch (error) {
      if (!(error instanceof LogicalError)) return { status: 500, data: undefined, auth: undefined, warnings: [], errors: [String(error)] };
      return { status: error.status, data: error.data?.["data"], auth: undefined, warnings: [], errors: error.errors };
    }
  }

  read = (path: string, options?: CallOptions): Promise<Answer> => this.call("read", path, {}, options);

  /** A write that has to work. */
  async write(path: string, data: Record<string, unknown> = {}, options?: CallOptions): Promise<Answer> {
    const answer = await this.call("update", path, data, options);
    if (answer.errors.length > 0) throw new Error(`${path}: ${answer.status} ${answer.errors.join("; ")}`);
    return answer;
  }

  login = (path: string, data: Record<string, unknown> = {}, options: CallOptions = {}): Promise<Answer> => this.call("update", `auth/${path}`, data, { token: "", ...options });
}
