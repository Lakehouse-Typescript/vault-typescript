// Runs the same command lines with the reference program and with ours, and reports where output, exit code or requests differ.
// Each file gets two fresh servers, one per program, so that both work on the same state.
// Usage: VAULT_BIN=/path/to/vault node test/compat/cli.ts <file...>
//   SERVER=ours   our program talks to our server; by default both talk to the reference server
//   PORTBASE=n    first of the ports to use, SHOW=1 prints what the reference does, ONLY=1 runs nothing else, KEEP=1 keeps the directories
//   EXTRA=dir     more files for the work directory, WIDTH=n cuts the lines of the report later, CLI_TMP=dir holds the temporary files
// Lines are shell commands that call `vault`. Work directory and home are fresh and separate. The work directory starts with the files
// of cli-files and with new keys: aes.b64, rsa.b64, and id with id.pub.
// `START storage` in the first line of a file starts servers that are not initialized yet, with the storage inmem, file or raft.
// `DIFF reason` before a line accepts its differences, `NOREQ` compares everything but the requests, `ENV name=value` stays set,
// and so does `ANYORDER`, for commands that send their requests in no fixed order.
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, request, type Server } from "node:http";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";

const root = resolve(import.meta.dirname, "../..");
const reference = process.env["VAULT_BIN"] ?? "vault";

interface Side { name: string; dir: string; env: Record<string, string>; server: ChildProcess; proxy: Server; requests: string[]; url: string }
interface Result { out: string; err: string; code: number | null; requests: string[] }

const RULES: [RegExp, string][] = [
  [/(?:-----BEGIN CERTIFICATE-----[^-]+(?:-----END CERTIFICATE-----|$)(?:\\n|\s)*){2,}/g, "<chain>"],
  [/-----BEGIN ([A-Z\d ]+)-----[^]*?(?:-----END \1-----|$)/g, "<$1>"],
  [/("ciphertext":")[\w+/=]{300,}/g, "$1<ciphertext>"],
  [/(-cert-v01@openssh\.com )[\w+/=]+/g, "$1<certificate>"],
  [/(\bserial_number"?:? +"?)[\da-f]{10,16}\b/g, "$1<serial>"],
  [/\b(?:[\da-f]{2}[:-]){15,}[\da-f]{2}\b/g, "<serial>"],
  [/(?<![\w+/=.-])[A-Za-z0-9+/]{43}[A-Za-z0-9+/=](?![\w+/=.-])/g, "<random>"],
  [/( ID +bolt-snapshot\n Size +)\d+/g, "$1<number>"],
  [/("ID": "bolt-snapshot",\s+"Size": )\d+/g, "$1<number>"],
  [/(storage\/raft\/snapshot(?:-force)? \[[^\]]*\] )\x1f[^]*/g, "$1<gzip>"],
  [/\b[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}\b/g, "<uuid>"],
  [/\bhv[sbr]\.[\w-]+/g, "<token>"],
  [/\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d| \+0000 UTC)?/g, "<time>"],
  [/\b\d\d \w{3} \d\d \d\d:\d\d UTC/g, "<time>"],
  [/\b((?:auth_)?[a-z][a-z-]*)_[\da-f]{8}\b/g, "$1_<id>"],
  [/https?:\/\/127\.0\.0\.1:\d+/g, "<server>"],
  [/127\.0\.0\.1:\d{5}/g, "<server>"],
  [/\bvault-cluster-[\da-f]{8}/g, "<cluster>"],
  [/("(?:creation_time|issue_time|ttl|encryptions|last_renewal_time|expiration)": )\d+/g, "$1<number>"],
  [/((?:creation_time|encryptions|Encryption Count) +)\d+/g, "$1<number>"],
  [/\b(?:[A-Za-z0-9]{24}|[A-Za-z0-9]{28}|[A-Za-z0-9+/]{43}=)(?![A-Za-z0-9+/=])/g, (text: string) => (/\d/.test(text) && /[a-z]/.test(text) && /[A-Z]/.test(text) || /[a-z][A-Z]{2}|[A-Z]{3}[a-z]/.test(text) ? "<random>" : text)] as unknown as [RegExp, string],
  [/"nonce":"[A-Za-z0-9]{20}"/g, '"nonce":"<random>"'],
  [/\bvault-ts\b/g, "vault"],
  [/\((?:[\da-f]{40}|vault-typescript [\d.]+)\), built <time>/g, "<build>"],
  [/\/[\w./-]*\/(?:reference|ours)\/(home|work)\b/g, "<$1>"],
  [/\bh[\da-f]{64}\b/g, "<hash>"],
  [/\b[\da-f]{64,66}\b/g, "<hex>"],
];

function normalize(text: string): string {
  // Curl shows headers in no fixed order.
  const sorted = text.replace(/^curl .*$/gm, (line) => line.replace(/(?:-H "[^"]*(?:\$\([^)]*\))?" ?)+/, (part) => `${part.trim().split(/ (?=-H )/).sort().join(" ")} `));
  return RULES.reduce((all, [from, to]) => all.replace(from, to), sorted);
}

function wait(ms: number): Promise<void> {
  return new Promise((done) => setTimeout(done, ms));
}

/** Notes every request on its way to the server. */
function recorder(target: number, requests: string[]): Server {
  return createServer((incoming, outgoing) => {
    const parts: Buffer[] = [];
    incoming.on("data", (part: Buffer) => parts.push(part));
    incoming.on("end", () => {
      const body = Buffer.concat(parts);
      const headers = Object.keys(incoming.headers).filter((name) => (/^x-vault-/.test(name) && name !== "x-vault-request") || name === "content-type").sort().map((name) => `${name}: ${String(incoming.headers[name])}`);
      let shown = body.toString("latin1");
      try {
        shown = JSON.stringify(JSON.parse(body.toString("utf8")), (_, value: unknown) => (value && typeof value === "object" && !Array.isArray(value) ? Object.fromEntries(Object.entries(value).sort(([a], [b]) => (a < b ? -1 : 1))) : value));
      } catch { /* Shown as it is. */ }
      requests.push(`${incoming.method} ${incoming.url} [${headers.join(", ")}] ${shown.slice(0, 2000)}`);
      const call = request({ host: "127.0.0.1", port: target, method: incoming.method, path: incoming.url, headers: { ...incoming.headers, host: `127.0.0.1:${target}` } }, (answer) => {
        outgoing.writeHead(answer.statusCode ?? 502, answer.headers);
        answer.pipe(outgoing);
      });
      call.on("error", () => outgoing.destroy());
      outgoing.on("close", () => call.destroy());
      call.end(body);
    });
  });
}

/** Configuration of a server that starts without keys. */
function serverConfig(storage: string, dir: string, port: number): string {
  const path = join(dir, "server/data");
  mkdirSync(path);
  const block = storage === "raft" ? `storage "raft" { path = "${path}" node_id = "n1" }` : storage === "file" ? `storage "file" { path = "${path}" }` : `storage "inmem" {}`;
  const file = join(dir, "server/config.hcl");
  writeFileSync(file, `${block}\nlistener "tcp" { address = "127.0.0.1:${port}" tls_disable = true }\ndisable_mlock = true\napi_addr = "http://127.0.0.1:${port}"\ncluster_addr = "http://127.0.0.1:${port + 1}"\n`);
  return file;
}

/** Keys that both sides use. No key is kept with the sources. */
function writeKeys(dir: string): void {
  mkdirSync(dir);
  writeFileSync(join(dir, "aes.b64"), `${randomBytes(32).toString("base64")}\n`);
  writeFileSync(join(dir, "bad.b64"), "nope!\n");
  writeFileSync(join(dir, "rsa.b64"), generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"));
  spawnSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", join(dir, "id")], { stdio: "ignore" });
}

async function startSide(name: "reference" | "ours", base: string, port: number, ourServer: boolean, storage = ""): Promise<Side> {
  const dir = join(base, name);
  for (const part of ["home", "work", "bin", "server"]) mkdirSync(join(dir, part), { recursive: true });
  cpSync(join(import.meta.dirname, "cli-files"), join(dir, "work"), { recursive: true });
  cpSync(join(base, "keys"), join(dir, "work"), { recursive: true });
  if (process.env["EXTRA"]) cpSync(process.env["EXTRA"], join(dir, "work"), { recursive: true });
  writeFileSync(join(dir, "bin/vault"), name === "reference" ? `#!/bin/sh\nexec ${reference} "$@"\n` : `#!/bin/sh\nexec node --disable-warning=ExperimentalWarning ${root}/bin/vault-ts.js "$@"\n`);
  chmodSync(join(dir, "bin/vault"), 0o755);
  const env = { PATH: `${join(dir, "bin")}:${process.env["PATH"]}`, HOME: join(dir, "server") };
  const ours = ["--disable-warning=ExperimentalWarning", join(root, "bin/vault-ts.js")];
  const server = storage !== "" ? spawn(ourServer ? "node" : reference, [...(ourServer ? ours : []), "server", `-config=${serverConfig(storage, dir, port)}`], { env, stdio: "ignore" }) : ourServer
    ? spawn("node", ["--disable-warning=ExperimentalWarning", process.env["DEV"] ?? join(root, "test/compat/dev.ts")], { env: { ...env, PORT: String(port) }, stdio: "ignore" })
    : spawn(reference, ["server", "-dev", "-dev-root-token-id=root", `-dev-listen-address=127.0.0.1:${port}`], { env, stdio: "ignore" });
  // Also when the comparison is cut off, for example by the end of a pipe.
  process.on("exit", () => server.kill());
  server.once("exit", (code) => { if (code) throw new Error(`the server on port ${port} ended with ${code}`); });
  for (let i = 0; i < 100; i++) {
    const answer = await fetch(`http://127.0.0.1:${port}/v1/${storage === "" ? "sys/mounts/secret" : "sys/seal-status"}`, { headers: { "X-Vault-Token": "root" } }).catch(() => undefined);
    if (answer?.ok) break;
    await wait(100);
  }
  const requests: string[] = [];
  const proxy = recorder(port, requests);
  await new Promise<void>((done) => proxy.listen(port + 2, "127.0.0.1", done));
  const url = `http://127.0.0.1:${port + 2}`;
  return { name, dir, server, proxy, requests, url, env: { PATH: env.PATH, HOME: join(dir, "home"), VAULT_ADDR: url, VAULT_TOKEN: "root", LANG: "C.UTF-8", DIRECT: `http://127.0.0.1:${port}` } };
}

async function runLine(side: Side, line: string): Promise<Result> {
  side.requests.length = 0;
  const shell = spawn("bash", ["-c", line], { cwd: join(side.dir, "work"), env: side.env, stdio: ["ignore", "pipe", "pipe"], detached: true });
  const out: Buffer[] = [];
  const err: Buffer[] = [];
  shell.stdout.on("data", (part: Buffer) => out.push(part));
  shell.stderr.on("data", (part: Buffer) => err.push(part));
  // The shell leads a group of its own, so that nothing it has started stays behind.
  const timer = setTimeout(() => process.kill(-shell.pid!, "SIGKILL"), 30_000);
  const code = await new Promise<number | null>((done) => shell.on("close", done));
  clearTimeout(timer);
  return { out: normalize(Buffer.concat(out).toString("utf8")), err: normalize(Buffer.concat(err).toString("utf8")), code, requests: side.requests.map(normalize) };
}

function show(title: string, text: string): string {
  return text === "" ? "" : `    ${title}:\n${text.split("\n").map((line) => `      ${line}`).join("\n")}\n`;
}

function firstDifference(a: string, b: string): string {
  const left = a.split("\n");
  const right = b.split("\n");
  const at = left.findIndex((line, i) => line !== right[i]);
  const from = at < 0 ? left.length : at;
  const part = (lines: string[]): string => lines.slice(Math.max(0, from - 1), from + 6).map((line) => `      ${line.slice(0, Number(process.env["WIDTH"] ?? 260))}`).join("\n") || "      (nothing)";
  return `    line ${from + 1}, reference:\n${part(left)}\n    ours:\n${part(right)}\n`;
}

async function compareFile(file: string, port: number): Promise<{ lines: number; different: number; accepted: number }> {
  const base = mkdtempSync(join(process.env["CLI_TMP"] ?? tmpdir(), "cli-compare-"));
  writeKeys(join(base, "keys"));
  const ourServer = process.env["SERVER"] === "ours";
  const text = readFileSync(file, "utf8");
  const storage = /^START (\w+)/.exec(text)?.[1];
  const sides = await Promise.all([startSide("reference", base, port, false, storage), startSide("ours", base, port + 5, ourServer, storage)]);
  const count = { lines: 0, different: 0, accepted: 0 };
  let expected = "";
  let requestsMatter = true;
  let anyOrder = false;
  const requestsOf = (result: Result): string => (anyOrder ? [...result.requests].sort() : result.requests).join("\n");
  try {
    for (const raw of text.split("\n")) {
      const line = raw.trim();
      if (line === "" || line.startsWith("#") || line.startsWith("START ")) continue;
      if (line.startsWith("DIFF ")) { expected = line.slice(5); continue; }
      if (line === "ANYORDER") { anyOrder = true; continue; }
      if (line === "NOREQ") { requestsMatter = false; continue; }
      if (line.startsWith("ENV ")) { for (const side of sides) { const at = line.indexOf("="); side.env[line.slice(4, at)] = line.slice(at + 1); } continue; }
      const [a, b = a] = (await Promise.all((process.env["ONLY"] ? sides.slice(0, 1) : sides).map((side) => runLine(side, line)))) as [Result, Result?];
      count.lines++;
      const found = [
        a.code === b.code ? "" : `  exit code: reference ${a.code}, ours ${b.code}\n`, a.out === b.out ? "" : `  standard output\n${firstDifference(a.out, b.out)}`, a.err === b.err ? "" : `  standard error\n${firstDifference(a.err, b.err)}`,
        !requestsMatter || requestsOf(a) === requestsOf(b) ? "" : `  requests\n${firstDifference(requestsOf(a), requestsOf(b))}`,
      ].join("");
      if (process.env["SHOW"]) console.log(`$ ${line}  => ${a.code}\n${show("out", a.out)}${show("err", a.err)}${show("requests", a.requests.join("\n"))}`);
      if (found !== "" && expected === "") {
        count.different++;
        console.log(`> ${line}\n${found}`);
      } else if (found !== "") count.accepted++;
      expected = "";
      requestsMatter = true;
    }
  } finally {
    for (const side of sides) {
      side.server.kill();
      side.proxy.closeAllConnections();
      side.proxy.close();
    }
    if (process.env["KEEP"]) console.log(`kept: ${base}`);
    else rmSync(base, { recursive: true, force: true });
  }
  return count;
}

process.stdout.on("error", () => process.exit(1));
let failed = false;
let port = Number(process.env["PORTBASE"] ?? 28_100);
for (const file of process.argv.slice(2)) {
  const { lines, different, accepted } = await compareFile(file, port);
  console.log(`${basename(file)}: ${lines} command lines, ${different} different, ${accepted} accepted`);
  failed ||= different > 0;
  port += 10;
}
process.exitCode = failed ? 1 : 0;
