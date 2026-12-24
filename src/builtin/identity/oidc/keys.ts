import { createPrivateKey, createPublicKey, generateKeyPair, type KeyObject } from "node:crypto";
import { promisify } from "node:util";
import { JWT_ALGORITHMS, publicJwk, signJwt, type Jwk, type JwtAlgorithm } from "../../../crypto/jwt.ts";
import { uuid } from "../../../util/random.ts";
import { DEFAULT_KEY, type KeyPair, type NamedKey, type OidcSpace, type RetiredKey } from "./space.ts";

const generate = promisify(generateKeyPair) as (type: string, options: object) => Promise<{ privateKey: KeyObject }>;
const CURVES: Partial<Record<JwtAlgorithm, string>> = { ES256: "P-256", ES384: "P-384", ES512: "P-521" };

export const SIGNING_ALGORITHMS = JWT_ALGORITHMS.filter((name) => !name.startsWith("PS"));

export function isSigningAlgorithm(name: string): name is JwtAlgorithm {
  return SIGNING_ALGORITHMS.includes(name as JwtAlgorithm);
}

async function newPair(algorithm: JwtAlgorithm): Promise<KeyPair> {
  const { privateKey } = algorithm === "EdDSA" ? await generate("ed25519", {}) : CURVES[algorithm] ? await generate("ec", { namedCurve: CURVES[algorithm] }) : await generate("rsa", { modulusLength: 2048 });
  return { kid: uuid(), algorithm, jwk: privateKey.export({ format: "jwk" }) as Jwk };
}

const publicParts = new WeakMap<KeyPair, Jwk>();

function publicPart(pair: KeyPair): Jwk {
  let found = publicParts.get(pair);
  if (!found) publicParts.set(pair, found = publicJwk(createPublicKey({ key: pair.jwk, format: "jwk" })));
  return found;
}

const alive = (key: NamedKey, now: number): RetiredKey[] => key.retired.filter((old) => old.expires > now);

function retire(pair: KeyPair | undefined, ttl: number, now: number): RetiredKey[] {
  return pair && ttl > 0 ? [{ kid: pair.kid, algorithm: pair.algorithm, jwk: publicPart(pair), expires: now + ttl * 1000 }] : [];
}

/** Makes the key pairs of a key that has none yet, or none of the right kind. */
export async function furnish(key: NamedKey): Promise<NamedKey> {
  if (key.signing?.algorithm === key.algorithm && key.next?.algorithm === key.algorithm) return key;
  const now = Date.now();
  const [signing, next] = [await newPair(key.algorithm), await newPair(key.algorithm)];
  // Clients may have seen the unused pair too, so both stay for a while.
  return { ...key, signing, next, retired: [...alive(key, now), ...retire(key.signing, key.verificationTtl, now), ...retire(key.next, key.verificationTtl, now)], nextRotation: now + key.rotationPeriod * 1000 };
}

/** Lets the waiting pair take over and prepares another one. */
export async function rotate(key: NamedKey, verificationTtl = key.verificationTtl): Promise<NamedKey> {
  const ready = await furnish(key);
  // A key that never signed anything gets its first pair this way.
  if (!key.signing) return ready;
  const now = Date.now();
  return { ...ready, signing: ready.next!, next: await newPair(key.algorithm), retired: [...alive(ready, now), ...retire(ready.signing, verificationTtl, now)], nextRotation: now + key.rotationPeriod * 1000 };
}

/** Finds a key and gives it its pairs on first use. Runs with the lock of the space held. */
export async function usableKey(space: OidcSpace, name: string): Promise<NamedKey | undefined> {
  const key = space.keys.get(name);
  if (!key || (key.signing && key.next)) return key;
  const ready = await furnish(key);
  await space.keys.put(ready);
  return ready;
}

/** Private keys ready for signing, so that a busy key is not parsed again for each token. */
const parsed = new WeakMap<KeyPair, KeyObject>();

export function sign(pair: KeyPair, claims: Record<string, unknown>): string {
  let key = parsed.get(pair);
  if (!key) {
    key = createPrivateKey({ key: pair.jwk, format: "jwk" });
    parsed.set(pair, key);
  }
  return signJwt(claims, key, pair.algorithm, { kid: pair.kid });
}

/** Public keys that tokens of a named key may be checked with right now. */
export function publicKeys(key: NamedKey): Jwk[] {
  const now = Date.now();
  const current = [key.signing, key.next].flatMap((pair) => (pair ? [{ kid: pair.kid, algorithm: pair.algorithm, jwk: publicPart(pair) }] : []));
  return [...current, ...alive(key, now)].map(({ kid, algorithm, jwk }) => ({ use: "sig", ...jwk, kid, alg: algorithm }));
}

/** Rotates every key whose time has come. */
export async function rotateDue(space: OidcSpace): Promise<void> {
  for (const { name } of space.keys.all()) {
    await space.lock.run(async () => {
      const key = space.keys.get(name);
      if (key?.signing && key.nextRotation <= Date.now()) await space.keys.put(await rotate(key));
    });
  }
}

/** Keys that identity tokens can be signed with: those some role uses, and the default one. */
export function roleKeys(space: OidcSpace): NamedKey[] {
  const used = new Set([DEFAULT_KEY, ...space.roles.all().map((role) => role.key)]);
  return space.keys.all().filter((key) => used.has(key.name));
}
