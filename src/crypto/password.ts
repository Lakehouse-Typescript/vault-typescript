import { randomBytes, scrypt, type ScryptOptions } from "node:crypto";
import { safeEqual } from "../util/random.ts";
import { bcryptVerify } from "./bcrypt.ts";

const COST: ScryptOptions = { N: 16384, r: 8, p: 3 };

function derive(password: string, salt: Uint8Array, length: number, options: ScryptOptions): Promise<Buffer> {
  return new Promise((resolve, reject) => scrypt(password, salt, length, { ...options, maxmem: 256 * (options.N ?? 1) * (options.r ?? 1) }, (error, key) => (error ? reject(error) : resolve(key))));
}

/** Makes a slow, salted hash of a password. The work happens off the main thread. */
export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  const key = await derive(password, salt, 32, COST);
  return `$scrypt$${COST.N}$${COST.r}$${COST.p}$${salt.toString("base64")}$${key.toString("base64")}`;
}

/** Checks a password against a hash from `hashPassword`, or one in bcrypt format. */
export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  if (!hash.startsWith("$scrypt$")) return bcryptVerify(password, hash);
  const [, , n, r, p, salt = "", key = ""] = hash.split("$");
  const wanted = Buffer.from(key, "base64");
  return safeEqual(await derive(password, Buffer.from(salt, "base64"), wanted.length, { N: Number(n), r: Number(r), p: Number(p) }), wanted);
}

const NOBODY = `$scrypt$${COST.N}$${COST.r}$${COST.p}$${Buffer.alloc(16).toString("base64")}$${Buffer.alloc(32).toString("base64")}`;

/** Takes as long as a check that fails, for users that don't exist. */
export async function pretendToVerify(password: string): Promise<void> {
  await verifyPassword(password, NOBODY);
}
