import { closeSync, openSync, readSync, writeSync } from "node:fs";

/** The outside world of a command. Tests put their own in place. */
export interface Io {
  readonly env: Readonly<Record<string, string | undefined>>;
  /** Writes to standard output, exactly as given. */
  out(data: string | Uint8Array): void;
  /** Writes to standard error, exactly as given. */
  err(text: string): void;
  /** All of standard input. A second call gives nothing, as the input is used up. */
  readStdin(): Promise<Buffer>;
  readonly stdinIsTty: boolean;
  readonly stdoutIsTty: boolean;
  readonly stderrIsTty: boolean;
  /** Reads one line without showing what is typed. */
  readHidden(prompt: string, to: "out" | "err"): Promise<string>;
  /** Reads one line. */
  readLine(prompt: string): Promise<string>;
}

const pause = new Int32Array(new SharedArrayBuffer(4));

/** Writes everything, also to a pipe whose reader is slow. */
function writeAll(fd: number, data: Uint8Array): void {
  for (let at = 0; at < data.length;) {
    try {
      at += writeSync(fd, data, at);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "EAGAIN") Atomics.wait(pause, 0, 0, 5);
      // The reader has seen enough, as in `vault-ts ... | head`.
      else if (code === "EPIPE") process.exit(141);
      else throw error;
    }
  }
}

function readFd(fd: number, buffer: Buffer): number {
  for (;;) {
    try {
      return readSync(fd, buffer);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "EOF") return 0;
      if (code !== "EAGAIN") throw error;
      Atomics.wait(pause, 0, 0, 10);
    }
  }
}

async function readTerminal(prompt: string, hidden: boolean, write: (text: string) => void): Promise<string> {
  write(prompt);
  const fd = openSync("/dev/tty", "r");
  const { ReadStream } = await import("node:tty");
  const stream = hidden ? new ReadStream(fd) : undefined;
  stream?.setRawMode(true);
  const byte = Buffer.alloc(1);
  const typed: number[] = [];
  try {
    for (;;) {
      if (readFd(fd, byte) === 0) break;
      const code = byte[0]!;
      if (code === 13 || code === 10) break;
      if (hidden && code === 3) throw new Error("interrupted");
      if (hidden && code === 4) break;
      if (hidden && (code === 127 || code === 8)) {
        // One character can be several bytes.
        while (typed.length > 0 && (typed.pop()! & 0xc0) === 0x80);
      } else if (hidden && code === 21) typed.length = 0;
      else typed.push(code);
    }
  } finally {
    if (stream) {
      stream.setRawMode(false);
      stream.destroy();
      write("\n");
    } else closeSync(fd);
  }
  return Buffer.from(typed).toString("utf8");
}

export async function processIo(): Promise<Io> {
  const { isatty } = await import("node:tty");
  const io: Io = {
    env: process.env,
    out: (data) => writeAll(1, typeof data === "string" ? Buffer.from(data) : data),
    err: (text) => writeAll(2, Buffer.from(text)),
    async readStdin() {
      const parts: Buffer[] = [];
      const buffer = Buffer.alloc(65_536);
      for (let size = readFd(0, buffer); size > 0; size = readFd(0, buffer)) parts.push(Buffer.from(buffer.subarray(0, size)));
      return Buffer.concat(parts);
    },
    get stdinIsTty() { return isatty(0); },
    get stdoutIsTty() { return isatty(1); },
    get stderrIsTty() { return isatty(2); },
    readHidden: async (prompt, to) => {
      const write = to === "out" ? io.out : io.err;
      if (io.stdinIsTty) return readTerminal(prompt, true, write);
      write(`${prompt}\n`);
      throw new Error("file descriptor 0 is not a terminal");
    },
    readLine: (prompt) => readTerminal(prompt, false, io.err),
  };
  return io;
}
