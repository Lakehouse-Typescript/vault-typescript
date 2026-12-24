import { closeSync, fstatSync, mkdirSync, openSync, readdirSync, renameSync, rmSync, writeSync } from "node:fs";
import { basename, dirname, extname, join } from "node:path";

export interface LogFileOptions {
  /** A file, or a directory with "/" at the end. */
  readonly path: string;
  readonly maxBytes?: number | undefined;
  /** Seconds. */
  readonly maxAge?: number | undefined;
  /** Old files to keep. Zero keeps all, a negative number none. */
  readonly maxFiles?: number | undefined;
}

/** Log file that starts anew when it gets too big or too old. */
export class LogFile {
  readonly #file: string;
  readonly #options: LogFileOptions;
  #fd = -1;
  #size = 0;
  #since = 0;

  constructor(options: LogFileOptions) {
    this.#options = options;
    this.#file = options.path.endsWith("/") ? join(options.path, "vault.log") : options.path;
    mkdirSync(dirname(this.#file), { recursive: true });
    this.reopen();
  }

  /** Opens the file again, after another program moved it away. */
  reopen(): void {
    if (this.#fd >= 0) closeSync(this.#fd);
    this.#fd = openSync(this.#file, "a", 0o600);
    const info = fstatSync(this.#fd);
    this.#size = info.size;
    this.#since = info.size > 0 ? info.birthtimeMs : Date.now();
  }

  write(line: string): void {
    const { maxBytes, maxAge = 86_400 } = this.#options;
    if (this.#size > 0 && ((maxBytes && this.#size + line.length > maxBytes) || (maxAge > 0 && Date.now() - this.#since > maxAge * 1000))) this.#rotate();
    this.#size += writeSync(this.#fd, line);
  }

  #rotate(): void {
    const ending = extname(this.#file);
    const stem = basename(this.#file, ending);
    renameSync(this.#file, join(dirname(this.#file), `${stem}-${Date.now()}000000${ending}`));
    this.reopen();
    this.#since = Date.now();
    const keep = this.#options.maxFiles ?? 0;
    if (keep === 0) return;
    const old = readdirSync(dirname(this.#file)).filter((name) => name.startsWith(`${stem}-`) && name.endsWith(ending) && /^\d+$/.test(name.slice(stem.length + 1, name.length - ending.length))).sort();
    for (const name of old.slice(0, Math.max(0, old.length - Math.max(0, keep)))) rmSync(join(dirname(this.#file), name), { force: true });
  }

  close(): void {
    if (this.#fd >= 0) closeSync(this.#fd);
    this.#fd = -1;
  }
}
