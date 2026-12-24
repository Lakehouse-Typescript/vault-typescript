type Release = () => void;

/** Async lock that hands over in arrival order. */
export class Mutex {
  #tail: Promise<void> | undefined;
  #waiting = 0;

  get busy(): boolean {
    return this.#waiting > 0;
  }

  async lock(): Promise<Release> {
    const previous = this.#tail;
    let open!: () => void;
    const mine = new Promise<void>((resolve) => { open = resolve; });
    this.#tail = mine;
    this.#waiting++;
    if (previous) await previous;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.#waiting--;
      if (this.#tail === mine) this.#tail = undefined;
      open();
    };
  }

  async run<T>(work: () => Promise<T> | T): Promise<T> {
    const release = await this.lock();
    try {
      return await work();
    } finally {
      release();
    }
  }
}

/** One lock per key. Keys take no memory while nobody uses them. */
export class KeyedMutex {
  readonly #locks = new Map<string, Mutex>();

  async lock(key: string): Promise<Release> {
    let mutex = this.#locks.get(key);
    if (!mutex) {
      mutex = new Mutex();
      this.#locks.set(key, mutex);
    }
    const held = mutex;
    const release = await held.lock();
    return () => {
      release();
      if (!held.busy && this.#locks.get(key) === held) this.#locks.delete(key);
    };
  }

  async run<T>(key: string, work: () => Promise<T> | T): Promise<T> {
    const release = await this.lock(key);
    try {
      return await work();
    } finally {
      release();
    }
  }
}

/** Many readers or one writer. Writers go first once they wait, so a stream of readers can't starve them. */
export class RwLock {
  #readers = 0;
  #writing = false;
  readonly #queue: { write: boolean; open: () => void }[] = [];

  #next(): void {
    while (this.#queue.length > 0) {
      const head = this.#queue[0]!;
      if (head.write ? this.#writing || this.#readers > 0 : this.#writing) return;
      this.#queue.shift();
      if (head.write) this.#writing = true;
      else this.#readers++;
      head.open();
      if (head.write) return;
    }
  }

  async read<T>(work: () => Promise<T> | T): Promise<T> {
    if (this.#writing || this.#queue.length > 0) {
      await new Promise<void>((open) => { this.#queue.push({ write: false, open }); });
    } else this.#readers++;
    try {
      return await work();
    } finally {
      this.#readers--;
      this.#next();
    }
  }

  async write<T>(work: () => Promise<T> | T): Promise<T> {
    if (this.#writing || this.#readers > 0 || this.#queue.length > 0) {
      await new Promise<void>((open) => { this.#queue.push({ write: true, open }); });
    } else this.#writing = true;
    try {
      return await work();
    } finally {
      this.#writing = false;
      this.#next();
    }
  }
}

export function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve();
    const done = (): void => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal?.addEventListener("abort", done, { once: true });
  });
}

/** Waits for work, but not forever. The work itself goes on. */
export async function withTimeout<T>(work: Promise<T>, ms: number, message: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([work, new Promise<never>((_resolve, reject) => { timer = setTimeout(() => reject(new Error(message)), ms); })]);
  } finally {
    clearTimeout(timer);
  }
}
