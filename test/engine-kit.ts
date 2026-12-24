import { randomBytes } from "node:crypto";
import { Barrier } from "../src/barrier/barrier.ts";
import type { BackendConfig, BackendFactory } from "../src/core/types.ts";
import { BackendRouter } from "../src/logical/framework.ts";
import type { Operation, Request, Response } from "../src/logical/types.ts";
import { MemoryStorage } from "../src/storage/memory.ts";
import type { StorageOp } from "../src/storage/physical.ts";
import { LogicalError } from "../src/util/errors.ts";
import { Logger } from "../src/util/logger.ts";

/** Counts reads, and fails writes when told to: "before" loses the write, "after" stores it and fails all the same. */
class TestDisk extends MemoryStorage {
  reads = 0;
  fail: "before" | "after" | undefined;

  override async get(key: string): Promise<Uint8Array | undefined> {
    this.reads++;
    await new Promise((resolve) => { setImmediate(resolve); });
    return super.get(key);
  }

  override async commit(ops: readonly StorageOp[]): Promise<void> {
    await new Promise((resolve) => { setImmediate(resolve); });
    if (this.fail === "before") throw new Error("disk full");
    await super.commit(ops);
    if (this.fail === "after") throw new Error("disk gone");
  }
}

/** Seconds of the usual longest life of a token. */
const MONTH = 2_764_800;

/** One engine over a disk in memory, without a server around it. */
export class EngineKit {
  readonly disk = new TestDisk();
  readonly log: string[] = [];
  // The barrier has a cache too. A tiny one lets the test see what the engine reads.
  readonly #barrier = new Barrier(this.disk, 1);
  readonly #factory: BackendFactory;
  #router!: BackendRouter;

  private constructor(factory: BackendFactory) {
    this.#factory = factory;
  }

  static async start(factory: BackendFactory): Promise<EngineKit> {
    const kit = new EngineKit(factory);
    const rootKey = randomBytes(32);
    await kit.#barrier.initialize(rootKey);
    await kit.#barrier.unseal(rootKey);
    await kit.restart();
    return kit;
  }

  /** Starts the engine again with nothing but what is stored. */
  async restart(): Promise<void> {
    await this.#router?.backend.close?.();
    this.#barrier.purgeCache();
    const logger = new Logger("test", { level: "trace", write: (line) => { this.log.push(line); } });
    this.#router = new BackendRouter(await this.#factory({ storage: this.#barrier.view("engine/"), options: {}, logger, system: { defaultTtl: () => MONTH, maxTtl: () => MONTH } } as unknown as BackendConfig));
  }

  async periodic(): Promise<void> {
    await this.#router.backend.periodic?.();
  }

  stored(prefix = ""): Promise<string[]> {
    return this.#barrier.view("engine/").listAll(prefix);
  }

  async call(operation: Operation, path: string, data: Record<string, unknown> = {}): Promise<Response> {
    const request = { id: "test", operation, path, data, headers: {}, storage: this.#barrier.view("engine/") } as unknown as Request;
    if (operation === "update") request.operation = await this.#router.writeOperation(request);
    return (await this.#router.handle(request)) ?? {};
  }

  read(path: string): Promise<Response> {
    return this.call("read", path);
  }

  write(path: string, data?: Record<string, unknown>): Promise<Response> {
    return this.call("update", path, data);
  }

  /** Status and text of a request that has to fail in a way meant for the caller. */
  async refused(path: string, data?: Record<string, unknown>, operation: Operation = "update"): Promise<{ status: number; text: string }> {
    try {
      const answer = await this.call(operation, path, data);
      throw new Error(`${path} was not refused: ${JSON.stringify(answer)}`);
    } catch (error) {
      if (!(error instanceof LogicalError)) throw error;
      return { status: error.status, text: error.message };
    }
  }
}

export const b64 = (text: string | Uint8Array): string => Buffer.from(text as string).toString("base64");
