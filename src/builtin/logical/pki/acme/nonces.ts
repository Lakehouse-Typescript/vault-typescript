import { createHmac, randomBytes } from "node:crypto";
import { safeEqual } from "../../../../util/random.ts";

const LIFETIME_MS = 60 * 60 * 1000;
const MOST_USED = 200_000;

/**
 * Numbers that are good once. A number carries its time and a seal, so that giving them out takes no memory; only
 * the used ones are remembered until they are too old anyway.
 */
export class Nonces {
  readonly #key = randomBytes(32);
  /** Used numbers in the order of their use. */
  #used = new Map<string, number>();
  /** Everything made before is refused. */
  #oldest = 0;

  create(): string {
    const body = Buffer.alloc(18);
    body.writeUIntBE(Date.now(), 0, 6);
    randomBytes(12).copy(body, 6);
    return Buffer.concat([body, this.#seal(body)]).toString("base64url");
  }

  /** True for a number from here that nobody used before. */
  use(nonce: string): boolean {
    if (!/^[\w-]{48}$/.test(nonce)) return false;
    const bytes = Buffer.from(nonce, "base64url");
    const body = bytes.subarray(0, 18);
    if (!safeEqual(bytes.subarray(18).toString("hex"), this.#seal(body).toString("hex"))) return false;
    const made = body.readUIntBE(0, 6);
    if (made < this.#oldest || made < Date.now() - LIFETIME_MS || this.#used.has(nonce)) return false;
    if (this.#used.size >= MOST_USED) this.#shrink();
    this.#used.set(nonce, made);
    return true;
  }

  #seal(body: Buffer): Buffer {
    return createHmac("sha256", this.#key).update(body).digest().subarray(0, 18);
  }

  /** Drops what is too old. When that is not enough, older numbers stop being good. */
  #shrink(): void {
    const times = [...this.#used.values()].sort((a, b) => a - b);
    this.#oldest = Math.max(Date.now() - LIFETIME_MS, times[times.length >> 1]! + 1);
    this.#used = new Map([...this.#used].filter(([, made]) => made >= this.#oldest));
  }
}
