import { closeSync, fsyncSync, openSync, readFileSync, renameSync, writeSync } from "node:fs";
import { dirname, join } from "node:path";
import { mkdirSync, rmSync } from "node:fs";
import { syncDirectory } from "./log.ts";

/** Replaces a small file so that a crash leaves either the old or the new content. */
export function writeFileDurable(file: string, content: string): void {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const draft = `${file}.tmp`;
  rmSync(draft, { force: true });
  const fd = openSync(draft, "w", 0o600);
  try {
    writeSync(fd, content);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(draft, file);
  syncDirectory(dirname(file));
}

export interface TermState {
  readonly term: number;
  /** Server that got the vote in this term, or "". */
  readonly votedFor: string;
}

/** The promise of a server towards the others: the newest term it has seen and its vote in there. */
export class TermStore {
  readonly #file: string;
  #state: TermState = { term: 0, votedFor: "" };

  constructor(directory: string) {
    this.#file = join(directory, "term.json");
    try {
      this.#state = JSON.parse(readFileSync(this.#file, "utf8")) as TermState;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw new Error(`${this.#file} can't be read`, { cause: error });
    }
  }

  get state(): TermState {
    return this.#state;
  }

  save(state: TermState): void {
    if (state.term === this.#state.term && state.votedFor === this.#state.votedFor) return;
    writeFileDurable(this.#file, JSON.stringify(state));
    this.#state = state;
  }
}
