import type { BackendConfig } from "../../core/types.ts";
import { bcryptCost } from "../../crypto/bcrypt.ts";
import { hashPassword, pretendToVerify, verifyPassword } from "../../crypto/password.ts";
import { listResponse, named, type Backend, type FieldData, type FieldSpec, type PathSpec } from "../../logical/framework.ts";
import type { Request, Response } from "../../logical/types.ts";
import { LogicalError, badRequest, internalError, notFound } from "../../util/errors.ts";
import { KeyedMutex } from "../../util/sync.ts";
import { TOKEN_FIELDS, applyTokenParams, checkRenewal, emptyTokenParams, parsePolicies, readTokenParams, showTokenParams, type TokenParams } from "../token-fields.ts";
import { PAGE_FIELDS, pageOf } from "../token.ts";
import { ALIAS_METADATA, LEGACY_FIELDS, NOT_RENEWED, checkTokenAddress, hasEntries, readLegacy, showLegacy, type LegacyNames } from "./common.ts";

interface User {
  passwordHash: string;
  params: TokenParams;
  aliasMetadata: Record<string, string>;
  /** Old names of settings that reads show next to the new ones. */
  legacy: string[];
}

const LEGACY: LegacyNames = { policies: "token_policies", ttl: "token_ttl", max_ttl: "token_max_ttl", bound_cidrs: "token_bound_cidrs" };
/** A higher cost would keep the server busy for minutes with every login. */
const MAX_BCRYPT_COST = 18;

const USERNAME: FieldSpec = { type: "lowercase-string", description: "Name of the user." };
const PASSWORDS: Record<string, FieldSpec> = {
  password: { type: "string", description: "Password of the user, 72 bytes at most." },
  password_hash: { type: "string", description: "Password as a bcrypt hash, in place of 'password'." },
};
const SUMMARY = "Users who may log in.";

/** Takes the password out of a request, hashed. Nothing when none was sent. */
async function readPassword(data: FieldData): Promise<string | undefined> {
  const password = data.string("password");
  const hash = data.string("password_hash");
  if (password) {
    if (Buffer.byteLength(password) > 72) throw internalError("bcrypt: password length exceeds 72 bytes");
    return hashPassword(password);
  }
  if (hash) {
    if (hash.length !== 60) throw internalError("password hash has incorrect length");
    if (!/^\$2[aby]\$/.test(hash)) throw internalError("password hash has incorrect prefix");
    if ((bcryptCost(hash) ?? 0) > MAX_BCRYPT_COST) throw badRequest(`password hash has a cost above ${MAX_BCRYPT_COST}`);
    return hash;
  }
  return undefined;
}

function checkPasswordSent(data: FieldData, required: boolean): void {
  if (data.string("password") && data.string("password_hash")) throw badRequest('"password" and "password_hash" cannot be supplied together');
  if (required && !data.string("password") && !data.string("password_hash")) throw badRequest('"password" or "password_hash" must be supplied');
}

/** The userpass login method: names and passwords kept by the server itself. */
export function userpassBackend(config: BackendConfig): Backend {
  const { storage } = config;
  const locks = new KeyedMutex();

  const key = (name: string): string => `user/${name.toLowerCase()}`;
  const load = (name: string): Promise<User | undefined> => storage.getJson<User>(key(name));

  /** Changes a user that has to exist. */
  const change = (name: string, work: (user: User) => void | Promise<void>): Promise<void> => locks.run(name, async () => {
    const user = await load(name);
    if (!user) throw internalError("username does not exist");
    await work(user);
    await storage.putJson(key(name), user);
  });

  const writeUser = async (data: FieldData): Promise<void> => {
    const name = data.string("username");
    await locks.run(name, async () => {
      const found = await load(name);
      checkPasswordSent(data, !found);
      const user = found ?? { passwordHash: "", params: emptyTokenParams(), aliasMetadata: {}, legacy: [] };
      readTokenParams(data, user.params);
      user.aliasMetadata = data.pairs("alias_metadata");
      user.passwordHash = (await readPassword(data)) ?? user.passwordHash;
      user.legacy = readLegacy(data, LEGACY, user.params, user.legacy);
      await storage.putJson(key(name), user);
    });
  };

  const login = async (request: Request, data: FieldData): Promise<Response> => {
    const name = data.string("username");
    const password = data.string("password");
    const refuse = (text: string, known: boolean): LogicalError => new LogicalError(400, text, known ? { invalidCredentials: true } : undefined);
    if (password === "") throw refuse("invalid credentials", true);
    const user = await load(name);
    if (!user) {
      await pretendToVerify(password);
      throw refuse("invalid username or password", false);
    }
    if (!(await verifyPassword(password, user.passwordHash))) throw refuse("invalid username or password", true);
    checkTokenAddress(request.connection?.remoteAddress, user.params.token_bound_cidrs);
    return {
      auth: applyTokenParams(user.params, {
        displayName: name, metadata: { username: name }, renewable: true,
        alias: { name, ...(hasEntries(user.aliasMetadata) ? { customMetadata: user.aliasMetadata } : {}) },
      }),
    };
  };

  const paths: PathSpec[] = [
    {
      pattern: "users", summary: SUMMARY,
      fields: PAGE_FIELDS, operations: { list: async (_request, data) => listResponse(await storage.list("user/", pageOf(data))) },
    },
    {
      pattern: `users/${named("username")}/password`, fields: { username: USERNAME, ...PASSWORDS }, summary: "Change the password of a user.",
      operations: {
        update: (_request, data) => change(data.string("username"), async (user) => {
          checkPasswordSent(data, true);
          user.passwordHash = (await readPassword(data))!;
        }),
      },
    },
    {
      pattern: `users/${named("username")}/policies`, summary: "Change the policies of a user.",
      fields: { username: USERNAME, policies: LEGACY_FIELDS.policies, token_policies: TOKEN_FIELDS.token_policies },
      operations: {
        update: (_request, data) => change(data.string("username"), (user) => {
          if (data.has("token_policies")) user.params.token_policies = parsePolicies(data.list("token_policies"));
          user.legacy = readLegacy(data, LEGACY, user.params, user.legacy);
        }),
      },
    },
    {
      pattern: `users/${named("username")}`, summary: SUMMARY,
      fields: { username: USERNAME, ...PASSWORDS, policies: LEGACY_FIELDS.policies, ttl: LEGACY_FIELDS.ttl, max_ttl: LEGACY_FIELDS.max_ttl, bound_cidrs: LEGACY_FIELDS.bound_cidrs, alias_metadata: ALIAS_METADATA, ...TOKEN_FIELDS },
      exists: async (_request, data) => (await load(data.string("username"))) !== undefined,
      operations: {
        read: async (_request, data) => {
          const user = await load(data.string("username"));
          if (!user) throw notFound();
          return { data: { ...showTokenParams(user.params), alias_metadata: user.aliasMetadata, ...showLegacy(LEGACY, user.params, user.legacy) } };
        },
        update: (_request, data) => writeUser(data),
        delete: (_request, data) => locks.run(data.string("username"), () => storage.delete(key(data.string("username")))),
      },
    },
    {
      pattern: `login/${named("username")}`, fields: { username: USERNAME, password: { type: "string", description: "Password of the user." } }, summary: "Log in with a name and a password.",
      operations: {
        update: login,
        "alias-lookahead": (_request, data) => ({ auth: { alias: { name: data.string("username") } } }),
      },
    },
  ];

  return {
    help: "Logs people in with a name and a password that this server keeps.",
    paths,
    special: { unauthenticated: ["login/*"] },
    renewAuth: async (_request, auth) => {
      const user = await load(auth.metadata?.["username"] ?? "");
      if (!user) return NOT_RENEWED;
      checkRenewal(auth.policies, user.params.token_policies);
      return { auth: { ttl: user.params.token_ttl, maxTtl: user.params.token_max_ttl, period: user.params.token_period } };
    },
  };
}
