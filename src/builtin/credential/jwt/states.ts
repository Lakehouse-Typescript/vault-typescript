import { base62 } from "../../../util/random.ts";

/** A sign-in that waits for the browser to come back. */
export interface Pending {
  readonly role: string;
  readonly redirectUri: string;
  readonly nonce: string;
  readonly verifier: string;
  /** Hash of the value only the client that started the login knows. Empty when it gave none. */
  readonly clientNonce: string;
  code?: string;
  idToken?: string;
}

const LIFE_MS = 10 * 60 * 1000;
/** Anybody can start a login, so there is a limit for all of them together. The oldest ones go first. */
const MAX_SIZE = 64 * 1024 * 1024;

const sizeOf = (pending: Pending): number => 500 + 2 * (pending.role.length + pending.redirectUri.length + (pending.code?.length ?? 0) + (pending.idToken?.length ?? 0));

/** Logins on their way through a browser, by their state. Each can be taken once. */
export class PendingLogins {
  readonly #entries = new Map<string, { pending: Pending; expires: number; size: number }>();
  #size = 0;

  add(pending: Pending): string {
    const state = `st_${base62(20)}`;
    this.#put(state, pending, Date.now() + LIFE_MS);
    return state;
  }

  #put(state: string, pending: Pending, expires: number): void {
    const size = sizeOf(pending);
    this.#entries.set(state, { pending, expires, size });
    this.#size += size;
    for (const [old, entry] of this.#entries) {
      if (this.#size <= MAX_SIZE && entry.expires > Date.now()) break;
      if (old !== state) this.take(old);
    }
  }

  get(state: string): Pending | undefined {
    const entry = this.#entries.get(state);
    return entry && entry.expires > Date.now() ? entry.pending : undefined;
  }

  /** Keeps what the provider sent by form until the client asks for it. */
  receive(state: string, code: string, idToken: string): Pending | undefined {
    const entry = this.#entries.get(state);
    if (!entry || !this.get(state)) return undefined;
    this.take(state);
    const pending = { ...entry.pending, code, idToken };
    this.#put(state, pending, entry.expires);
    return pending;
  }

  take(state: string): Pending | undefined {
    const pending = this.get(state);
    const entry = this.#entries.get(state);
    if (entry) {
      this.#entries.delete(state);
      this.#size -= entry.size;
    }
    return pending;
  }

  get count(): number {
    return this.#entries.size;
  }
}
