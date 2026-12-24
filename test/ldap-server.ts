import { createServer, type Server, type Socket } from "node:net";
import { TLSSocket } from "node:tls";
import { TAG, children, enumerated, explicit, implicit, inside, integer, octetString, readInteger, readNode, sequence, setOf, tlv, type Asn1Node } from "../src/crypto/asn1.ts";

/** A small directory for tests, with the parts of Active Directory a login needs: names like a@b, tokenGroups, <SID=...>. */

export interface TestEntry {
  dn: string;
  password?: string;
  /** A second name to log in with. */
  upn?: string;
  attributes: Record<string, readonly (string | Buffer)[]>;
}

export interface TestDirectory {
  readonly port: number;
  readonly entries: TestEntry[];
  /** What clients asked for, one line for each request. */
  readonly log: string[];
  /** Answers no request while true. */
  silent: boolean;
  /** Runs before each request and may take over. */
  intercept: ((socket: Socket, tag: number) => boolean) | undefined;
  close(): Promise<void>;
}

type Match = (entry: TestEntry) => boolean;

const text = (value: string | Buffer): Buffer => octetString(Buffer.from(value));
const same = (a: string | Buffer, b: Buffer): boolean => Buffer.from(a).toString("latin1").toLowerCase() === b.toString("latin1").toLowerCase();
const valuesOf = (entry: TestEntry, name: string): readonly (string | Buffer)[] => Object.entries(entry.attributes).find(([key]) => key.toLowerCase() === name.toLowerCase())?.[1] ?? [];
const result = (tag: number, code: number, message = "", ...more: Buffer[]): Buffer => tlv(tag, enumerated(code), text(""), text(message), ...more);

/** The filter of a search as a test on entries, and as text for the log. */
function readFilter(node: Asn1Node): { match: Match; text: string } {
  const number = node.tag & 0x1f;
  if (number <= 2) {
    const parts = children(node).map(readFilter);
    const match: Match = number === 0 ? (entry) => parts.every((part) => part.match(entry)) : number === 1 ? (entry) => parts.some((part) => part.match(entry)) : (entry) => !parts[0]!.match(entry);
    return { match, text: `(${"&|!"[number]}${parts.map((part) => part.text).join("")})` };
  }
  if (number === 7) return { match: (entry) => node.content.toString().toLowerCase() === "objectclass" || valuesOf(entry, node.content.toString()).length > 0, text: `(${node.content.toString()}=*)` };
  if (number !== 3) return { match: () => false, text: `(?${number})` };
  const [name, value] = children(node);
  return { match: (entry) => valuesOf(entry, name!.content.toString()).some((item) => same(item, value!.content)), text: `(${name!.content.toString()}=${value!.content.toString()})` };
}

function sidText(sid: Buffer): string {
  const parts = Array.from({ length: sid[1]! }, (_, index) => sid.readUInt32LE(8 + index * 4));
  return `<SID=S-${sid[0]}-${sid.readUIntBE(2, 6)}-${parts.join("-")}>`;
}

export function sid(...parts: number[]): Buffer {
  const out = Buffer.alloc(8 + parts.length * 4);
  out[0] = 1;
  out[1] = parts.length;
  out[7] = 5;
  parts.forEach((part, index) => out.writeUInt32LE(part, 8 + index * 4));
  return out;
}

function search(directory: TestDirectory, operation: Asn1Node, page: { size: number; from: number } | undefined): { answers: Buffer[]; next: number } {
  const [base, scope, , , , , filter, wanted] = children(operation);
  const root = base!.content.toString().toLowerCase();
  const names = children(wanted!).map((name) => name.content.toString());
  const compiled = readFilter(filter!);
  directory.log.push(`search ${base!.content.toString()} ${["base", "one", "sub"][Number(readInteger(scope!))]} ${compiled.text} ${names.join(",")}`.trim());
  const inScope: Match = (entry) => {
    const dn = entry.dn.toLowerCase();
    if (root.startsWith("<sid=")) return valuesOf(entry, "objectSid").some((value) => sidText(Buffer.from(value)).toLowerCase() === root);
    return scope!.content[0] === 0 ? dn === root : dn === root || root === "" || dn.endsWith(`,${root}`);
  };
  const found = directory.entries.filter((entry) => inScope(entry) && compiled.match(entry));
  const until = page ? page.from + page.size : found.length;
  const answers = found.slice(page?.from ?? 0, until).map((entry) => {
    const shown = Object.entries(entry.attributes).filter(([key]) => names.length === 0 || names.some((name) => name.toLowerCase() === key.toLowerCase()));
    return tlv(0x64, text(entry.dn), sequence(...shown.map(([key, values]) => sequence(text(key), setOf(...values.map(text))))));
  });
  return { answers, next: until < found.length ? until : 0 };
}

function modify(directory: TestDirectory, operation: Asn1Node): Buffer {
  const [dn, changes] = children(operation);
  const entry = directory.entries.find((item) => item.dn.toLowerCase() === dn!.content.toString().toLowerCase());
  if (!entry) return result(0x67, 32);
  for (const change of children(changes!)) {
    const [name, values] = inside(children(change)[1], TAG.sequence);
    const key = name!.content.toString();
    const value = children(values!)[0]!.content;
    directory.log.push(`modify ${entry.dn} ${key}`);
    entry.password = key === "unicodePwd" ? Buffer.from(value).toString("utf16le").slice(1, -1) : value.toString();
  }
  return result(0x67, 0);
}

function bind(directory: TestDirectory, operation: Asn1Node): Buffer {
  const [, name, credentials] = children(operation);
  const who = name!.content.toString();
  directory.log.push(`bind ${who}`);
  if (who === "" || credentials!.content.length === 0) return result(0x61, 0);
  const entry = directory.entries.find((item) => item.dn.toLowerCase() === who.toLowerCase() || item.upn?.toLowerCase() === who.toLowerCase());
  return entry?.password !== undefined && entry.password === credentials!.content.toString() ? result(0x61, 0) : result(0x61, 49, "wrong name or password");
}

function serve(directory: TestDirectory, socket: Socket, tls: { key: string; cert: string } | undefined): void {
  let rest: Buffer = Buffer.alloc(0);
  let current = socket;
  const onData = (chunk: Buffer): void => {
    rest = Buffer.concat([rest, chunk]);
    for (let found = readNode(rest); found; found = readNode(rest)) {
      rest = rest.subarray(found.end);
      const [id, operation, controls] = children(found.node);
      const answer = (...operations: Buffer[]): void => { current.write(Buffer.concat(operations.map((item) => sequence(id!.raw, item)))); };
      if (directory.intercept?.(current, operation!.tag)) return;
      if (directory.silent) return;
      if (operation!.tag === 0x42) { current.end(); return; }
      if (operation!.tag === 0x60) answer(bind(directory, operation!));
      else if (operation!.tag === 0x66) answer(modify(directory, operation!));
      else if (operation!.tag === 0x77 && tls) {
        directory.log.push("starttls");
        answer(result(0x78, 0));
        socket.off("data", onData);
        current = new TLSSocket(socket, { isServer: true, ...tls });
        current.on("data", onData).on("error", () => undefined);
      } else if (operation!.tag === 0x63) {
        const control = controls ? readNode(children(children(controls)[0]!).at(-1)!.content)!.node : undefined;
        const [size, cookie] = control ? children(control) : [];
        const page = size ? { size: Number(readInteger(size)), from: Number(cookie!.content.toString() || 0) } : undefined;
        const { answers, next } = search(directory, operation!, page);
        if (answers.length > 0) answer(...answers);
        const done = result(0x65, 0);
        const marker = page ? [explicit(0, sequence(text("1.2.840.113556.1.4.319"), octetString(sequence(integer(0), text(next ? String(next) : "")))))] : [];
        current.write(sequence(id!.raw, done, ...marker));
      } else answer(result(operation!.tag + 1, 2, "", implicit(10, Buffer.alloc(0))));
    }
  };
  socket.on("data", onData).on("error", () => undefined);
}

/** Listens on a port, or on a free one from a small range when it is 0. */
export async function listenOn(server: Server, port: number): Promise<number> {
  for (let tries = 0; ; tries++) {
    const wanted = port || 25_200 + Math.floor(Math.random() * 600);
    const problem = await new Promise<NodeJS.ErrnoException | undefined>((resolve) => {
      server.once("error", resolve).listen(wanted, "127.0.0.1", () => { server.off("error", resolve); resolve(undefined); });
    });
    if (!problem) return wanted;
    if (port || problem.code !== "EADDRINUSE" || tries > 50) throw problem;
  }
}

/** Without a port the directory takes a free one. */
export async function startDirectory(port: number, entries: TestEntry[], tls?: { key: string; cert: string }): Promise<TestDirectory> {
  const sockets = new Set<Socket>();
  const server: Server = createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    serve(directory, socket, tls);
  });
  const actual = await listenOn(server, port);
  const directory: TestDirectory = {
    port: actual, entries, log: [], silent: false, intercept: undefined,
    close: () => new Promise((resolve) => {
      for (const socket of sockets) socket.destroy();
      server.close(() => resolve());
    }),
  };
  return directory;
}
