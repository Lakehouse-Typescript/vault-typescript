import { createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject } from "node:crypto";
import { JwtError, jwsClaims, parseJws, signJwt, verifyJws } from "../crypto/jwt.ts";
import type { Storage } from "../logical/storage.ts";
import { LogicalError } from "../util/errors.ts";

/** Seconds that clocks of readers may be behind. */
const EARLY = 5;

const invalid = (why: string): LogicalError => new LogicalError(403, `error validating wrapping token: ${why}`);

/** Whether a token has the form of a signed JWT. Ordinary tokens never start like this. */
export const isWrappingJwt = (token: string): boolean => token.startsWith("eyJ") && token.split(".", 4).length === 3;

/**
 * Wrapping tokens as signed JWTs, for clients that want to see where a token comes from before they use it.
 * The token inside is what counts. The key is made when the first client asks for this form.
 */
export class WrappingJwt {
  readonly #storage: () => Storage;
  #key: Promise<KeyObject> | undefined;

  constructor(storage: () => Storage) {
    this.#storage = storage;
  }

  unload(): void {
    this.#key = undefined;
  }

  #load(): Promise<KeyObject> {
    this.#key ??= this.#read().catch((error: unknown) => {
      this.#key = undefined;
      throw error;
    });
    return this.#key;
  }

  async #read(): Promise<KeyObject> {
    const storage = this.#storage();
    const saved = await storage.getJson<{ key: string }>("wrapping-key");
    if (saved) return createPrivateKey(saved.key);
    const { privateKey } = generateKeyPairSync("ec", { namedCurve: "secp521r1" });
    await storage.putJson("wrapping-key", { key: privateKey.export({ type: "pkcs8", format: "pem" }) });
    return privateKey;
  }

  /** `accessor` is that of the token that was wrapped, if it was one. */
  async sign(token: string, accessor: string, address: string, ttl: number): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    return signJwt({ accessor, addr: address, exp: now + ttl, iat: now, jti: token, nbf: now - EARLY, type: "wrapping" }, await this.#load(), "ES512", { typ: "JWT" });
  }

  /** The token inside of a JWT that was made here. */
  async open(jwt: string): Promise<string> {
    let claims: Record<string, unknown> | undefined;
    try {
      const parsed = parseJws(jwt, ["ES512"]);
      if (!verifyJws(parsed, createPublicKey(await this.#load()))) throw invalid("wrapping token signature could not be validated: go-jose/go-jose: error in cryptographic primitive");
      claims = jwsClaims(parsed);
    } catch (error) {
      throw error instanceof JwtError ? invalid(`wrapping token could not be parsed: ${error.message}`) : error;
    }
    if (claims?.["type"] !== "wrapping" || typeof claims["jti"] !== "string") throw invalid("wrapping token has no token inside");
    return claims["jti"];
  }
}
