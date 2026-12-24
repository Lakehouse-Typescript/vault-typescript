import { randomBytes } from "node:crypto";
import { Barrier } from "../src/barrier/barrier.ts";
import type { TemplateIdentity } from "../src/core/policy.ts";
import type { BackendConfig, BackendFactory, SystemView } from "../src/core/types.ts";
import { BackendRouter } from "../src/logical/framework.ts";
import type { LeasedSecret, Operation, Request, Response } from "../src/logical/types.ts";
import { MemoryStorage } from "../src/storage/memory.ts";
import type { StorageOp } from "../src/storage/physical.ts";
import { Logger } from "../src/util/logger.ts";

/** A disk that can stop working, as when the process is killed. */
class FailingDisk extends MemoryStorage {
  /** Called with the keys of every write. Throwing loses the write. */
  onWrite: ((keys: string[]) => void) | undefined;

  override async commit(ops: readonly StorageOp[]): Promise<void> {
    this.onWrite?.(ops.map((op) => op.key));
    await super.commit(ops);
  }
}

/** One engine with a disk in memory, the parts of the system it asks for, and no server around it. */
export class MountKit {
  readonly disk = new FailingDisk();
  readonly log: string[] = [];
  readonly #barrier = new Barrier(this.disk, 1);
  readonly #factory: BackendFactory;
  #router!: BackendRouter;
  /** What templates get to know about a caller with an entity. */
  identity: TemplateIdentity = { groups: [] };
  entityId = "";
  #passwords = 0;

  private constructor(factory: BackendFactory) {
    this.#factory = factory;
  }

  static async start(factory: BackendFactory): Promise<MountKit> {
    const kit = new MountKit(factory);
    const rootKey = randomBytes(32);
    await kit.#barrier.initialize(rootKey);
    await kit.#barrier.unseal(rootKey);
    await kit.restart();
    return kit;
  }

  /** Starts the engine again with nothing but what is stored, on the active node unless told otherwise. */
  async restart(active = true): Promise<void> {
    await this.stop();
    this.#barrier.purgeCache();
    const system = {
      defaultTtl: () => 3600, maxTtl: () => 86_400, version: "2.2.3", templateIdentity: () => this.identity,
      generatePassword: async (policy: string) => {
        if (policy === "missing") throw new Error("policy does not exist");
        return `pw-${++this.#passwords}-${policy || "default"}`;
      },
    } as unknown as SystemView;
    const logger = new Logger("test", { level: "trace", write: (line) => { this.log.push(line); } });
    this.#router = new BackendRouter(await this.#factory({ storage: this.#barrier.view("engine/"), options: {}, logger, system } as unknown as BackendConfig));
    if (active) await this.#router.backend.initialize?.();
  }

  async stop(): Promise<void> {
    await this.#router?.backend.close?.();
  }

  async periodic(): Promise<void> {
    await this.#router.backend.periodic?.();
  }

  stored(prefix = ""): Promise<string[]> {
    return this.#barrier.view("engine/").listAll(prefix);
  }

  #request(operation: Operation, path: string, data: Record<string, unknown>): Request {
    return { id: "test", operation, path, data, headers: {}, displayName: "token", entityId: this.entityId, storage: this.#barrier.view("engine/") } as unknown as Request;
  }

  async call(operation: Operation, path: string, data: Record<string, unknown> = {}): Promise<Response> {
    const request = this.#request(operation, path, data);
    if (operation === "update") request.operation = await this.#router.writeOperation(request);
    return (await this.#router.handle(request)) ?? {};
  }

  async read(path: string): Promise<Record<string, unknown>> {
    return (await this.call("read", path)).data ?? {};
  }

  write(path: string, data?: Record<string, unknown>): Promise<Response> {
    return this.call("update", path, data);
  }

  async revoke(response: Response): Promise<void> {
    await this.#router.backend.secrets![response.secret!.type]!.revoke(this.#request("revoke" as Operation, "", {}), this.#leased(response));
  }

  async renew(response: Response, increment: number): Promise<void> {
    await this.#router.backend.secrets![response.secret!.type]!.renew!({ ...this.#request("renew" as Operation, "", {}), increment }, this.#leased(response));
  }

  #leased(response: Response): LeasedSecret {
    return { type: response.secret!.type, internalData: response.secret!.internalData ?? {}, issueTime: Date.now(), ttl: 3600, maxTtl: 0 };
  }
}
