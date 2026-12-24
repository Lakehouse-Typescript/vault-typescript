import { createCipheriv, createHash, createPublicKey, diffieHellman, generateKeyPairSync, publicEncrypt, randomBytes, constants, type KeyObject } from "node:crypto";

/** The part of an OpenPGP public key that is needed to write to its owner (RFC 4880 and RFC 9580). */
export interface PgpKey {
  /** Fingerprint of the main key in hex. */
  readonly fingerprint: string;
  readonly encryption: { readonly keyId: Buffer; readonly algorithm: number; readonly key: KeyObject; readonly ecdh?: { fingerprint: Buffer; oid: Buffer; hash: number; cipher: number } };
}

interface Packet {
  tag: number;
  body: Buffer;
}

const OID_CURVE25519 = Buffer.from("2b060104019755010501", "hex");
const HASHES: Record<number, string> = { 8: "sha256", 9: "sha384", 10: "sha512" };

function decodeArmor(text: string): Buffer {
  const match = /-----BEGIN PGP PUBLIC KEY BLOCK-----([\s\S]*?)-----END PGP PUBLIC KEY BLOCK-----/.exec(text);
  if (!match) {
    const compact = text.replace(/\s+/g, "");
    const wrong = /[^A-Za-z0-9+/=]/.exec(compact);
    if (compact === "" || wrong || compact.replace(/=+$/, "").length % 4 === 1 || (compact.length % 4 !== 0)) throw new Error(`error decoding given PGP key: illegal base64 data at input byte ${wrong ? wrong.index : 0}`);
    return Buffer.from(compact, "base64");
  }
  const lines = match[1]!.replace(/\r/g, "").split("\n");
  const start = lines.findIndex((line, i) => i > 0 && line.trim() === "");
  const body = lines.slice(start < 0 ? 0 : start + 1).filter((line) => !line.startsWith("=") && line.trim() !== "");
  return Buffer.from(body.join(""), "base64");
}

function packets(data: Buffer): Packet[] {
  const out: Packet[] = [];
  let at = 0;
  const need = (count: number): void => {
    if (at + count > data.length) throw new Error("unexpected end of the key");
  };
  while (at < data.length) {
    const head = data[at++]!;
    if (!(head & 0x80)) throw new Error("error reading public key: the data is not an OpenPGP key");
    let tag: number;
    let length: number;
    if (head & 0x40) {
      tag = head & 0x3f;
      need(1);
      const first = data[at++]!;
      if (first < 192) length = first;
      else if (first < 224) {
        need(1);
        length = ((first - 192) << 8) + data[at++]! + 192;
      } else if (first === 255) {
        need(4);
        length = data.readUInt32BE(at);
        at += 4;
      } else throw new Error("keys in partial packets are not supported");
    } else {
      tag = (head >> 2) & 0x0f;
      const size = head & 3;
      if (size === 3) length = data.length - at;
      else {
        const bytes = 1 << size;
        need(bytes);
        length = data.readUIntBE(at, bytes);
        at += bytes;
      }
    }
    need(length);
    out.push({ tag, body: data.subarray(at, at + length) });
    at += length;
  }
  return out;
}

interface PublicKeyPacket {
  fingerprint: Buffer;
  keyId: Buffer;
  algorithm: number;
  material: Buffer;
}

function parseKeyPacket(body: Buffer): PublicKeyPacket {
  const version = body[0];
  if (version !== 4 && version !== 6) throw new Error(`keys of version ${version} are not supported`);
  const algorithm = body[5]!;
  if (version === 6) {
    const head = Buffer.alloc(5);
    head[0] = 0x9b;
    head.writeUInt32BE(body.length, 1);
    const fingerprint = createHash("sha256").update(head).update(body).digest();
    return { fingerprint, keyId: fingerprint.subarray(0, 8), algorithm, material: body.subarray(10) };
  }
  const head = Buffer.from([0x99, body.length >> 8, body.length & 0xff]);
  const fingerprint = createHash("sha1").update(head).update(body).digest();
  return { fingerprint, keyId: fingerprint.subarray(12), algorithm, material: body.subarray(6) };
}

function mpi(data: Buffer, at: number): { value: Buffer; next: number } {
  const bytes = (data.readUInt16BE(at) + 7) >> 3;
  return { value: data.subarray(at + 2, at + 2 + bytes), next: at + 2 + bytes };
}

/** Key flags of a binding or self signature. */
function keyFlags(signature: Buffer): number | undefined {
  if (signature[0] !== 4 && signature[0] !== 6) return undefined;
  const wide = signature[0] === 6;
  const size = wide ? signature.readUInt32BE(4) : signature.readUInt16BE(4);
  let at = wide ? 8 : 6;
  const end = at + size;
  while (at < end) {
    let length = signature[at++]!;
    if (length === 255) {
      length = signature.readUInt32BE(at);
      at += 4;
    } else if (length >= 192) length = ((length - 192) << 8) + signature[at++]! + 192;
    if ((signature[at]! & 0x7f) === 27) return signature[at + 1];
    at += length;
  }
  return undefined;
}

function usable(key: PublicKeyPacket): PgpKey["encryption"] | undefined {
  const { material, algorithm, keyId } = key;
  if (algorithm === 1 || algorithm === 2) {
    const n = mpi(material, 0);
    const e = mpi(material, n.next);
    return { keyId, algorithm, key: createPublicKey({ key: { kty: "RSA", n: n.value.toString("base64url"), e: e.value.toString("base64url") }, format: "jwk" }) };
  }
  if (algorithm === 18) {
    const oid = material.subarray(1, 1 + material[0]!);
    if (!oid.equals(OID_CURVE25519)) return undefined;
    const point = mpi(material, 1 + oid.length);
    const kdf = material.subarray(point.next);
    if (point.value[0] !== 0x40 || !HASHES[kdf[2]!]) return undefined;
    return {
      keyId, algorithm, key: createPublicKey({ key: { kty: "OKP", crv: "X25519", x: point.value.subarray(1).toString("base64url") }, format: "jwk" }),
      ecdh: { fingerprint: key.fingerprint, oid, hash: kdf[2]!, cipher: kdf[3]! },
    };
  }
  return undefined;
}

/** Reads a public key in base64 or with the usual text armor. */
export function parsePublicKey(text: string): PgpKey {
  if (text.startsWith("keybase:")) throw new Error("keybase names have to be looked up by the client");
  const list = packets(decodeArmor(text));
  const main = list.find((p) => p.tag === 6);
  if (!main) throw new Error("no public key found");
  const primary = parseKeyPacket(main.body);
  let encryption: PgpKey["encryption"] | undefined;
  let current: PublicKeyPacket | undefined = primary;
  let isMain = true;
  let flags: number | undefined;
  const consider = (): void => {
    if (!current) return;
    // Without flags, a subkey is for encryption and the main key is a last resort.
    const good = flags === undefined ? !isMain || (current.algorithm === 1 && !encryption) : (flags & 0x0c) !== 0;
    if (good && !(isMain && encryption)) encryption = usable(current) ?? encryption;
  };
  for (const packet of list.slice(list.indexOf(main) + 1)) {
    if (packet.tag === 14) {
      consider();
      current = parseKeyPacket(packet.body);
      isMain = false;
      flags = undefined;
    } else if (packet.tag === 2) flags = keyFlags(packet.body) ?? flags;
    else if (packet.tag === 6) break;
  }
  consider();
  if (!encryption) throw new Error("the key can't be used for encryption");
  return { fingerprint: primary.fingerprint.toString("hex"), encryption };
}

function packet(tag: number, body: Buffer): Buffer {
  const length = body.length;
  const size = length < 192 ? Buffer.from([length]) : length < 8384 ? Buffer.from([((length - 192) >> 8) + 192, (length - 192) & 0xff]) : Buffer.from([255, length >>> 24, (length >> 16) & 0xff, (length >> 8) & 0xff, length & 0xff]);
  return Buffer.concat([Buffer.from([0xc0 | tag]), size, body]);
}

function toMpi(value: Buffer): Buffer {
  let start = 0;
  while (start < value.length - 1 && value[start] === 0) start++;
  const bytes = value.subarray(start);
  const bits = bytes.length * 8 - (Math.clz32(bytes[0]!) - 24);
  return Buffer.concat([Buffer.from([bits >> 8, bits & 0xff]), bytes]);
}

/** Key wrap of RFC 3394. */
function wrapKey(kek: Buffer, data: Buffer): Buffer {
  const cipher = createCipheriv(`id-aes${kek.length * 8}-wrap` as "aes-256-cbc", kek, Buffer.alloc(8, 0xa6));
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

/** Encrypts a message to the owner of the key. The result is a binary OpenPGP message that `gpg --decrypt` opens. */
export async function encryptToKey(target: PgpKey, plain: Buffer): Promise<Buffer> {
  const { encryption } = target;
  const session = randomBytes(32);
  const sum = session.reduce((a, b) => (a + b) & 0xffff, 0);
  const secret = Buffer.concat([Buffer.from([9]), session, Buffer.from([sum >> 8, sum & 0xff])]);
  let wrapped: Buffer;
  if (encryption.ecdh) {
    const own = generateKeyPairSync("x25519");
    const shared = diffieHellman({ privateKey: own.privateKey, publicKey: encryption.key });
    const { oid, hash, cipher, fingerprint } = encryption.ecdh;
    const size = cipher === 7 ? 16 : cipher === 8 ? 24 : 32;
    const parameters = Buffer.concat([Buffer.from([oid.length]), oid, Buffer.from([18, 3, 1, hash, cipher]), Buffer.from("Anonymous Sender    "), fingerprint]);
    const kek = createHash(HASHES[hash]!).update(Buffer.from([0, 0, 0, 1])).update(shared).update(parameters).digest().subarray(0, size);
    const fill = 8 - (secret.length % 8);
    const box = wrapKey(kek, Buffer.concat([secret, Buffer.alloc(fill, fill)]));
    const point = Buffer.from(own.publicKey.export({ format: "jwk" }).x!, "base64url");
    wrapped = Buffer.concat([toMpi(Buffer.concat([Buffer.from([0x40]), point])), Buffer.from([box.length]), box]);
  } else wrapped = toMpi(publicEncrypt({ key: encryption.key, padding: constants.RSA_PKCS1_PADDING }, secret));
  const literal = packet(11, Buffer.concat([Buffer.from("b"), Buffer.from([0]), Buffer.alloc(4), plain]));
  const start = randomBytes(16);
  const prefix = Buffer.concat([start, start.subarray(14)]);
  const body = Buffer.concat([prefix, literal, Buffer.from([0xd3, 0x14])]);
  const check = createHash("sha1").update(body).digest();
  const cipher = createCipheriv("aes-256-cfb", session, Buffer.alloc(16));
  const sealed = Buffer.concat([cipher.update(Buffer.concat([body, check])), cipher.final()]);
  return Buffer.concat([
    packet(1, Buffer.concat([Buffer.from([3]), encryption.keyId, Buffer.from([encryption.algorithm]), wrapped])),
    packet(18, Buffer.concat([Buffer.from([1]), sealed])),
  ]);
}
