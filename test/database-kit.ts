import { createHash } from "node:crypto";
import { createServer, type AddressInfo, type Server, type Socket } from "node:net";

const sha = (text: string): string => createHash("sha256").update(text).digest("hex");

/** Starts a TCP server on a free port of this machine and forgets it when the test ends. */
export async function listen(onSocket: (socket: Socket) => void): Promise<{ port: number; server: Server; close: () => Promise<void> }> {
  const sockets = new Set<Socket>();
  const server = createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => undefined);
    onSocket(socket);
  });
  await new Promise<void>((resolve) => { server.listen(0, "127.0.0.1", resolve); });
  const close = (): Promise<void> => new Promise((resolve) => {
    server.close(() => { resolve(); });
    for (const socket of sockets) socket.destroy();
  });
  return { port: (server.address() as AddressInfo).port, server, close };
}

/** Speaks as much of the Redis protocol as the engine needs, and misbehaves on request. */
export class FakeRedis {
  readonly users = new Map<string, { password: string; rules: string[] }>([["root", { password: sha("rootpw"), rules: ["+@all"] }]]);
  readonly commands: string[][] = [];
  /** What happens to the next change: the connection ends before or after it, or the server refuses it. */
  trouble: "before" | "after" | "refuse" | undefined;
  /** Refuses logins, like a server that is starting. */
  down = false;
  connections = 0;
  port = 0;
  close: () => Promise<void> = async () => undefined;

  static async start(): Promise<FakeRedis> {
    const redis = new FakeRedis();
    const { port, close } = await listen((socket) => { redis.#serve(socket); });
    return Object.assign(redis, { port, close });
  }

  accepts(username: string, password: string): boolean {
    return this.users.get(username)?.password === sha(password);
  }

  #serve(socket: Socket): void {
    this.connections++;
    socket.on("close", () => { this.connections--; });
    let rest = Buffer.alloc(0);
    socket.on("data", (chunk: Buffer) => {
      rest = Buffer.concat([rest, chunk]);
      for (let command = this.#parse(rest); command; command = this.#parse(rest)) {
        rest = rest.subarray(command.length);
        const answer = this.#run(command.words);
        if (answer === undefined) {
          socket.destroy();
          return;
        }
        socket.write(answer);
      }
    });
  }

  #parse(data: Buffer): { words: string[]; length: number } | undefined {
    const text = data.toString("latin1");
    const head = /^\*(\d+)\r\n/.exec(text);
    if (!head) return undefined;
    let at = head[0].length;
    const words: string[] = [];
    for (let i = 0; i < Number(head[1]); i++) {
      const size = /^\$(\d+)\r\n/.exec(text.slice(at));
      if (!size) return undefined;
      at += size[0].length;
      const length = Number(size[1]);
      if (data.length < at + length + 2) return undefined;
      words.push(data.toString("utf8", at, at + length));
      at += length + 2;
    }
    return { words, length: at };
  }

  #run(words: string[]): string | undefined {
    const [command = "", sub = "", name = "", ...rules] = words;
    if (this.down) return undefined;
    if (command === "PING") return "+PONG\r\n";
    if (command === "AUTH") return this.accepts(sub, name) ? "+OK\r\n" : "-WRONGPASS invalid username-password pair or user is disabled.\r\n";
    this.commands.push(words);
    if (sub === "GETUSER") return this.users.has(name) ? "*2\r\n$5\r\nflags\r\n*1\r\n$2\r\non\r\n" : "$-1\r\n";
    const trouble = this.trouble;
    this.trouble = undefined;
    if (trouble === "before") return undefined;
    if (trouble === "refuse") return "-ERR not now\r\n";
    if (sub === "DELUSER") this.users.delete(name);
    else this.users.set(name, { password: sha(rules.find((rule) => rule.startsWith(">"))?.slice(1) ?? ""), rules: rules.filter((rule) => /^[~+&-]/.test(rule)) });
    return trouble === "after" ? undefined : "+OK\r\n";
  }
}

/** Waits until something is true, but not for long. */
export async function until(check: () => boolean | Promise<boolean>, what: string, milliseconds = 5000): Promise<void> {
  const end = Date.now() + milliseconds;
  while (!(await check())) {
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => { setTimeout(resolve, 20); });
  }
}
