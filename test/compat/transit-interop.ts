/**
 * Moves transit keys between two servers, by backup and by export and import, and checks that both understand what
 * the other one makes:
 *   node test/compat/transit-interop.ts http://127.0.0.1:8200 http://127.0.0.1:8300
 * Both need the root token "root". The keys are left behind.
 */
import { constants, createCipheriv, createHash, createPrivateKey, publicEncrypt, randomBytes } from "node:crypto";

type Json = Record<string, unknown>;
interface Answer { readonly status: number; readonly data: Json; readonly text: string }

class Server {
  readonly #url: string;
  constructor(url: string) {
    this.#url = url;
  }

  async call(method: string, path: string, body?: Json): Promise<Answer> {
    const response = await fetch(`${this.#url}/v1/${path}`, { method, headers: { "x-vault-token": "root" }, ...(body ? { body: JSON.stringify(body) } : {}) });
    const text = await response.text();
    return { status: response.status, text, data: text ? ((JSON.parse(text) as { data?: Json }).data ?? {}) : {} };
  }

  post(path: string, body: Json = {}): Promise<Answer> {
    return this.call("POST", `transit/${path}`, body);
  }

  get(path: string): Promise<Answer> {
    return this.call("GET", `transit/${path}`);
  }
}

let checks = 0;
let wrong = 0;
function check(good: boolean, label: string, ...answers: Answer[]): void {
  checks++;
  if (good) return;
  wrong++;
  console.log(`${label}\n${answers.map((a) => `    ${a.status} ${a.text.trim().slice(0, 300)}`).join("\n")}`);
}

const b64 = (text: string | Uint8Array): string => Buffer.from(text as string).toString("base64");
const TEXT = b64("attack at dawn");
const HASHES = { sha1: "sha1", "sha2-224": "sha224", "sha2-256": "sha256", "sha2-384": "sha384", "sha2-512": "sha512", "sha3-224": "sha3-224", "sha3-256": "sha3-256", "sha3-384": "sha3-384", "sha3-512": "sha3-512" };

interface Kind { readonly type: string; readonly derived?: boolean; readonly convergent?: boolean }

const symmetric = ["aes128-gcm96", "aes256-gcm96", "chacha20-poly1305"];
const KINDS: Kind[] = [
  ...symmetric.flatMap((type) => [{ type }, { type, derived: true }, { type, derived: true, convergent: true }]),
  { type: "ed25519" }, { type: "ed25519", derived: true }, ...["ecdsa-p256", "ecdsa-p384", "ecdsa-p521", "rsa-2048", "rsa-3072", "rsa-4096", "hmac"].map((type) => ({ type })),
];
const encrypts = (type: string): boolean => symmetric.includes(type) || type.startsWith("rsa");
const signs = (type: string): boolean => !symmetric.includes(type) && type !== "hmac";

function signatureSettings(type: string): Json[] {
  if (type === "ed25519") return [{}];
  const settings = Object.keys(HASHES).flatMap((hash_algorithm): Json[] => type.startsWith("ecdsa")
    ? ["asn1", "jws"].map((marshaling_algorithm) => ({ hash_algorithm, marshaling_algorithm }))
    : [{ hash_algorithm, signature_algorithm: "pkcs1v15" }, ...["auto", "hash", "20"].map((salt_length) => ({ hash_algorithm, signature_algorithm: "pss", salt_length }))]);
  return settings.flatMap((one) => [one, { ...one, prehashed: true }]);
}

/** What `from` makes with its key, `to` has to understand with the same key under another name. */
async function understood(from: Server, name: string, to: Server, other: string, kind: Kind, macs: boolean): Promise<void> {
  const more = { ...(kind.derived ? { context: b64("tenant 1") } : {}), key_version: 1 };
  const settings: Json[] = kind.type.startsWith("rsa") ? [{}, { padding_scheme: "pkcs1v15" }, { hash_algorithm: "sha2-512" }] : [{}, { associated_data: b64("more") }];
  if (encrypts(kind.type)) {
    for (const one of settings) {
      const made = await from.post(`encrypt/${name}`, { ...more, ...one, plaintext: TEXT });
      const read = await to.post(`decrypt/${other}`, { ...more, ...one, ciphertext: made.data["ciphertext"] });
      check(read.data["plaintext"] === TEXT, `${name}: encrypt ${JSON.stringify(one)}`, made, read);
      if (kind.convergent) check((await to.post(`encrypt/${other}`, { ...more, ...one, plaintext: TEXT })).data["ciphertext"] === made.data["ciphertext"], `${name}: convergent`, made);
    }
  }
  for (const one of signs(kind.type) ? signatureSettings(kind.type) : []) {
    const input = one["prehashed"] ? createHash(HASHES[one["hash_algorithm"] as keyof typeof HASHES]).update("x").digest("base64") : TEXT;
    const made = await from.post(`sign/${name}`, { ...more, ...one, input });
    const read = await to.post(`verify/${other}`, { ...more, ...one, input, signature: made.data["signature"] });
    check(read.data["valid"] === true, `${name}: sign ${JSON.stringify(one)}`, made, read);
    const changed = await to.post(`verify/${other}`, { ...more, ...one, input: b64(randomBytes(Buffer.from(input, "base64").length)), signature: made.data["signature"] });
    check(changed.data["valid"] === false, `${name}: changed input ${JSON.stringify(one)}`, changed);
  }
  for (const hash of macs ? Object.keys(HASHES) : []) {
    const made = await from.post(`hmac/${name}/${hash}`, { input: TEXT, key_version: 1 });
    const read = await to.post(`verify/${other}/${hash}`, { input: TEXT, hmac: made.data["hmac"] });
    check(read.data["valid"] === true, `${name}: hmac ${hash}`, made, read);
  }
}

/** The bytes that an import expects, from the text of an export. */
function importable(type: string, text: string): Buffer {
  if (/^(?:rsa|ecdsa)/.test(type)) return createPrivateKey(text).export({ format: "der", type: "pkcs8" });
  const bytes = Buffer.from(text, "base64");
  return type === "ed25519" ? Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), bytes.subarray(0, 32)]) : bytes;
}

function wrapped(publicKey: string, material: Buffer): string {
  const key = randomBytes(32);
  const cipher = createCipheriv("id-aes256-wrap-pad", key, Buffer.from("a65959a6", "hex"));
  return b64(Buffer.concat([publicEncrypt({ key: publicKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" }, key), cipher.update(material), cipher.final()]));
}

async function move(from: Server, to: Server, name: string, kind: Kind): Promise<void> {
  const { type } = kind;
  const made = await from.post(`keys/${name}`, { type, exportable: true, allow_plaintext_backup: true, derived: kind.derived, convergent_encryption: kind.convergent, ...(type === "hmac" ? { key_size: 48 } : {}) });
  check(made.status === 200, `${name}: create`, made);
  await from.post(`keys/${name}/rotate`);
  const backup = await from.get(`backup/${name}`);
  const restored = await to.post(`restore/${name}-backup`, { backup: backup.data["backup"] });
  check(restored.status === 204, `${name}: restore`, backup, restored);
  const copies: [string, boolean][] = [[`${name}-backup`, true]];
  // An import can't tell that a key is convergent. It also makes a new key for HMACs.
  if (!kind.convergent) {
    const exported = await from.get(`export/${type === "hmac" ? "hmac" : signs(type) && !encrypts(type) ? "signing" : "encryption"}-key/${name}/1`);
    const wrapping = (await to.get("wrapping_key")).data["public_key"] as string;
    const imported = await to.post(`keys/${name}-import/import`, { type, derived: kind.derived, ciphertext: wrapped(wrapping, importable(type, (exported.data["keys"] as Record<string, string>)["1"]!)) });
    check(imported.status === 204, `${name}: import`, exported, imported);
    copies.push([`${name}-import`, type === "hmac"]);
  }
  for (const [copy, macs] of copies) {
    await understood(from, name, to, copy, kind, macs);
    await understood(to, copy, from, name, kind, macs);
  }
}

const [one, two] = process.argv.slice(2, 4).map((url) => new Server(url));
if (!one || !two) throw new Error("give the addresses of two servers");
const run = randomBytes(3).toString("hex");
for (const server of [one, two]) await server.call("POST", "sys/mounts/transit", { type: "transit" });
for (const kind of KINDS) {
  const name = `${run}-${kind.type}${kind.derived ? "-derived" : ""}${kind.convergent ? "-convergent" : ""}`;
  await move(one, two, `${name}-1`, kind);
  await move(two, one, `${name}-2`, kind);
}
console.log(`${checks} checks, ${wrong} wrong`);
process.exitCode = wrong > 0 ? 1 : 0;
