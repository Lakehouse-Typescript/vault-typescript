import { JwtError, jwsClaims, parseJws, type Jws } from "../../../crypto/jwt.ts";
import type { KeyObject } from "node:crypto";
import { verifyJws } from "../../../crypto/jwt.ts";
import { errorMessage } from "../../../util/errors.ts";
import { ClaimError, type Claims } from "./claims.ts";
import { discover, jwksPairs, kindOfConfig, type JwtConfig } from "./config.ts";
import { KeysError, RemoteKeys, publicKeys } from "./keys.ts";

export interface VerifiedToken {
  readonly alg: string;
  readonly claims: Claims;
}

/** Checks the signature of a token and gives back its claims, or throws a `ClaimError`. */
export type Verifier = (token: string) => Promise<VerifiedToken>;

/** The place the keys come from can't be used at the moment. */
export class SourceError extends Error {
  override readonly name = "SourceError";
}

const badSignature = (why: string): ClaimError => new ClaimError(`error verifying token signature: ${why}`);

function parse(token: string, wrap: (why: string) => ClaimError): Jws {
  try {
    return parseJws(token);
  } catch (error) {
    throw error instanceof JwtError ? wrap(error.message) : error;
  }
}

function claimsOf(token: Jws, problem: string): VerifiedToken {
  const claims = jwsClaims(token);
  if (!claims) throw badSignature(problem);
  return { alg: token.alg, claims };
}

function withKeys(keys: readonly KeyObject[]): Verifier {
  return async (text) => {
    const token = parse(text, badSignature);
    const nothingFits = "no known key successfully validated the token signature";
    if (!keys.some((key) => verifyJws(token, key))) throw badSignature(nothingFits);
    return claimsOf(token, nothingFits);
  };
}

async function verifyRemote(keys: RemoteKeys, token: Jws): Promise<VerifiedToken> {
  let good: boolean;
  try {
    good = await keys.verify(token);
  } catch (error) {
    throw error instanceof KeysError ? badSignature(`fetching keys ${error.message}`) : error;
  }
  if (!good) throw badSignature("failed to verify id token signature");
  return claimsOf(token, "oidc: failed to unmarshal claims");
}

const malformed = (why: string): ClaimError => badSignature(`oidc: malformed jwt: ${why}`);

function withPairs(config: JwtConfig): Verifier {
  const sets = jwksPairs(config.jwks_pairs).map(({ jwks_url, jwks_ca_pem }) => new RemoteKeys(jwks_url, jwks_ca_pem));
  const find = async (kid: string): Promise<RemoteKeys | undefined> => {
    for (const keys of sets) if (await keys.has(kid)) return keys;
    return undefined;
  };
  return async (text) => {
    const token = parse(text, (why) => new ClaimError(`error parsing token: ${why}`));
    if (token.kid === "") throw new ClaimError("token missing kid header parameter");
    let keys = await find(token.kid);
    if (!keys) {
      // One of them may be down. The others can still know the key.
      await Promise.allSettled(sets.map((set) => set.refresh()));
      keys = await find(token.kid);
    }
    if (!keys) throw new ClaimError(`error searching for key set with kid ${token.kid}: no key found with kid ${token.kid} in any JWKS endpoint`);
    return verifyRemote(keys, token);
  };
}

/** Builds the verifier for a configuration. Remote keys are fetched when the first token comes. */
export function newVerifier(config: JwtConfig): Verifier {
  switch (kindOfConfig(config)) {
    case "keys": return withKeys(config.jwt_validation_pubkeys.flatMap(publicKeys));
    case "pairs": return withPairs(config);
    case "jwks": {
      const keys = new RemoteKeys(config.jwks_url, config.jwks_ca_pem);
      return async (text) => verifyRemote(keys, parse(text, malformed));
    }
    case "oidc-discovery": return withDiscovery(config);
    case "oidc-flow": return async () => { throw new SourceError("unsupported config type"); };
  }
}

function withDiscovery(config: JwtConfig): Verifier {
  let keys: Promise<RemoteKeys> | undefined;
  const load = (): Promise<RemoteKeys> => discover(config).then(({ jwks_uri }) => new RemoteKeys(jwks_uri, config.oidc_discovery_ca_pem), (error: unknown) => {
    keys = undefined;
    throw new SourceError(`keyset configuration error: ${errorMessage(error)}`);
  });
  return async (text) => verifyRemote(await (keys ??= load()), parse(text, malformed));
}
