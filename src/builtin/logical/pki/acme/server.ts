/** The ACME server, RFC 8555. Each combination of issuer and role has a directory of its own. */
import type { KeyObject } from "node:crypto";
import type { BackendConfig } from "../../../../core/types.ts";
import { keyFromJwk } from "../../../../crypto/jwt.ts";
import { parseCertificate, publicKeyDer } from "../../../../crypto/x509.ts";
import { named, type FieldData, type PathSpec } from "../../../../logical/framework.ts";
import type { Request, Response } from "../../../../logical/types.ts";
import { LogicalError, errorMessage } from "../../../../util/errors.ts";
import { uuid } from "../../../../util/random.ts";
import type { Certificates } from "../revoke.ts";
import type { Issuance } from "../issue.ts";
import type { Role, Roles } from "../roles.ts";
import { dashSerial, findIssuer, signerFor, type CaState, type CaStore, type Signer } from "../state.ts";
import type { ResolvedUrls, Urls } from "../urls.ts";
import { AcmeSettings, acmeRole, directoryPolicy } from "./config.ts";
import { AcmeError, problem, refuse, refuseWith } from "./errors.ts";
import { checkBinding, keyOf, parseSigned, thumbprintOf, verifySigned, type SignedRequest } from "./jws.ts";
import { UUID, managementPaths } from "./manage.ts";
import { typeName } from "./names.ts";
import { Nonces } from "./nonces.ts";
import { Orders, type Result } from "./orders.ts";
import { ChallengeRunner, now } from "./runner.ts";
import type { Account, AcmeStore, EabKey } from "./store.ts";

export interface Directory {
  /** Beginning of its paths below the mount, "" or such as "issuer/a/roles/b/". */
  readonly prefix: string;
  /** Address of the directory without the last part. */
  readonly base: string;
  readonly role: Role | undefined;
  readonly roleName: string;
  readonly signer: Signer;
  readonly urls: ResolvedUrls;
  state(): Promise<CaState>;
}

/** A request whose signature was checked. */
export interface Context {
  readonly directory: Directory;
  readonly key: KeyObject;
  readonly thumbprint: string;
  readonly signed: SignedRequest;
  readonly account: Account | undefined;
  readonly payload: Readonly<Record<string, unknown>> | undefined;
}

interface Parts {
  readonly config: BackendConfig;
  readonly ca: CaStore;
  readonly urls: Urls;
  readonly roles: Roles;
  readonly issuance: Issuance;
  readonly certificates: Certificates;
  readonly store: AcmeStore;
}

const PREFIXES = ["", "issuer/+/", "roles/+/", "issuer/+/roles/+/"];
const OPEN = [
  "directory", "new-nonce", "new-account", "new-order", "revoke-cert", "key-change", "account/+", "account/+/orders", "authorization/+", "challenge/+/+", "orders", "order/+", "order/+/finalize", "order/+/cert",
];
/** Reasons a client may give for a revocation. */
const REASONS = [0, 1, 2, 3, 4, 5, 6, 8, 9, 10];
const OFF: Response = { raw: { status: 404, contentType: "application/json", body: "" } };
const SIGNED_FIELDS = {
  protected: { type: "string", description: "Header of the signed request." }, payload: { type: "string", description: "Content of the signed request." }, signature: { type: "string", description: "Signature over both." },
} as const;

/** Whom a request has to be from: an account, anybody with a key, or either. */
type From = "account" | "key" | "either";

export class AcmeServer {
  readonly #parts: Parts;
  readonly #settings: AcmeSettings;
  readonly #nonces = new Nonces();
  readonly #runner: ChallengeRunner;
  readonly #orders: Orders;

  constructor(parts: Parts) {
    this.#parts = parts;
    this.#settings = new AcmeSettings(parts.config, parts.ca, parts.urls, parts.roles);
    this.#runner = new ChallengeRunner(parts.config, parts.store, () => this.#settings.current());
    this.#orders = new Orders(parts.store, this.#settings, parts.issuance, this.#runner);
  }

  close(): void {
    this.#runner.close();
  }

  async periodic(): Promise<void> {
    if ((await this.#settings.current()).enabled) await this.#runner.resume();
  }

  openPaths(): string[] {
    return PREFIXES.flatMap((prefix) => OPEN.map((path) => `${prefix}acme/${path}`));
  }

  // ---- Directories ----------------------------------------------------------------------------------------------

  /** Works out which role and issuer a directory stands for, or says why it can't be used. */
  async #directory(data: FieldData): Promise<Directory> {
    const settings = await this.#settings.current();
    const { cluster } = await this.#parts.urls.settings();
    const [issuerName, givenRole] = [data.has("issuer_ref") ? data.string("issuer_ref") : "", data.has("role") ? data.string("role") : ""];
    const prefix = `${issuerName === "" ? "" : `issuer/${issuerName}/`}${givenRole === "" ? "" : `roles/${givenRole}/`}`;
    const policy = directoryPolicy(settings.default_directory_policy);
    if (givenRole === "" && policy.kind === "forbid") throw refuseWith("serverInternal", "default directory not allowed by ACME policy");
    const roleName = givenRole || (policy.kind === "role" ? policy.role : "");
    const role = roleName === "" ? undefined : await acmeRole(this.#parts.roles, roleName);
    if (roleName !== "" && !settings.allowed_roles.includes("*") && !settings.allowed_roles.includes(roleName)) throw refuseWith("serverInternal", "specified role not allowed by ACME policy");
    const state = await this.#parts.ca.state();
    const signer = this.#signer(state, issuerName || role?.issuer_ref || "default", settings.allowed_issuers);
    return { prefix, base: `${cluster.path.replace(/\/$/, "")}/${prefix}acme`, role, roleName, signer, urls: await this.#parts.urls.resolve(signer, signer.record.id), state: () => this.#parts.ca.state() };
  }

  #signer(state: CaState, name: string, allowed: readonly string[]): Signer {
    try {
      findIssuer(state, name);
    } catch {
      throw refuseWith("malformed", "issuer does not exist");
    }
    let signer: Signer;
    try {
      signer = signerFor(state, name, "issuing-certificates");
    } catch (error) {
      throw refuseWith("serverInternal", errorMessage(error));
    }
    const isAllowed = allowed.includes("*") || allowed.some((one) => {
      try {
        return findIssuer(state, one).record.id === signer.record.id;
      } catch {
        return false;
      }
    });
    if (!isAllowed) throw refuseWith("serverInternal", "specified issuer not allowed by ACME policy");
    return signer;
  }

  /** Runs a handler for clients: problems get the form of RFC 7807, and nothing is there while ACME is off. */
  async #serve(data: FieldData, work: (directory: Directory) => Promise<Response>): Promise<Response> {
    const settings = await this.#settings.current();
    if (!settings.enabled || (await this.#parts.urls.settings()).cluster.path === "") return OFF;
    try {
      return await work(await this.#directory(data));
    } catch (error) {
      if (!(error instanceof AcmeError) && !(error instanceof LogicalError)) this.#parts.config.logger.warn("an ACME request failed", { error: errorMessage(error) });
      const answer = problem(error);
      // A client that lost its number gets the next one with the problem, RFC 8555, section 6.5.
      return data.has("protected") ? { ...answer, headers: { "Replay-Nonce": this.#nonces.create() } } : answer;
    }
  }

  // ---- Signed requests ------------------------------------------------------------------------------------------

  /** Checks a signed request and answers it. */
  #signed(from: From, work: (context: Context, data: FieldData) => Promise<Result>): (request: Request, data: FieldData) => Promise<Response> {
    return (request, data) => this.#serve(data, async (directory) => {
      const context = await this.#context(from, request, directory);
      const result = await work(context, data);
      const { base } = directory;
      const index = `<${base}/directory>;rel="index"`;
      return {
        raw: { status: result.status ?? 200, contentType: result.contentType ?? "application/json", body: typeof result.body === "string" ? result.body : JSON.stringify(result.body) },
        headers: { "Replay-Nonce": this.#nonces.create(), Link: result.up === undefined ? index : `<${result.up}>;rel="up", ${index}`, ...(result.location === undefined ? {} : { Location: result.location }) },
      };
    });
  }

  async #context(from: From, request: Request, directory: Directory): Promise<Context> {
    const signed = parseSigned(request.data);
    const account = signed.kid === "" ? undefined : await this.#accountOf(signed.kid, directory);
    const key = account ? keyFromJwk(account.jwk) : keyOf(signed.jwk!);
    const expected = `${directory.base}/${request.path.slice(directory.prefix.length + "acme/".length)}`;
    const url = signed.header["url"];
    if (url === undefined || url === "") throw refuse("malformed", "missing required parameter 'url' in 'protected'");
    if (url !== expected) throw refuse("unauthorized", `invalid value for 'url' in 'protected': got '${String(url)}' expected '${expected}'`);
    const payload = verifySigned(signed, key);
    // The number counts as used only once it is clear who used it.
    if (!this.#nonces.use(String(signed.header["nonce"] ?? ""))) throw refuse("badNonce", "invalid or reused nonce");
    if (from === "account") await this.#checkAccount(account);
    return { directory, key, thumbprint: account?.thumbprint ?? thumbprintOf(key), signed, account, payload };
  }

  async #accountOf(kid: string, directory: Directory): Promise<Account> {
    const account = await this.#parts.store.account(/\/acme\/account\/([^/]+)$/.exec(kid)?.[1] ?? "");
    if (!account) throw refuse("accountDoesNotExist", "failed to json unmarshal 'protected': account not found");
    if (account.directory !== directory.prefix || kid !== `${directory.base}/account/${account.id}`) throw new AcmeError("malformed", "failed to json unmarshal 'protected': The request message was malformed: account part of different ACME directory path");
    return account;
  }

  async #checkAccount(account: Account | undefined): Promise<void> {
    if (!account) throw refuse("malformed", "cannot process request without a 'kid'");
    if ((await this.#settings.eabPolicy()) === "always-required" && !account.eab) throw refuseWith("externalAccountRequired");
  }

  /** For everything an account does once it is there. */
  #forAccount(work: (context: Context, data: FieldData) => Promise<Result>): (request: Request, data: FieldData) => Promise<Response> {
    return this.#signed("account", (context, data) => {
      if (context.account!.status !== "valid") throw refuseWith("unauthorized", `account in status: ${context.account!.status}`);
      return work(context, data);
    });
  }

  // ---- Accounts -------------------------------------------------------------------------------------------------

  #showAccount(context: Context, account: Account, more: { status?: number; body?: Record<string, unknown> } = {}): Result {
    const url = `${context.directory.base}/account/${account.id}`;
    return { ...(more.status ? { status: more.status } : {}), location: url, body: { ...more.body, orders: `${url}/orders`, status: account.status } };
  }

  async #register(context: Context): Promise<Result> {
    const { payload, thumbprint, directory } = context;
    if (context.account) throw refuse("malformed", "cannot submit to newAccount with 'kid'");
    const onlyExisting = payload?.["onlyReturnExisting"] ?? false;
    if (typeof onlyExisting !== "boolean") throw refuse("malformed", `invalid type (${typeName(onlyExisting)}) for field 'onlyReturnExisting'`);
    const contact = contactsFrom(payload) ?? [];
    const { store } = this.#parts;
    return store.locks.run(`${directory.prefix} ${thumbprint}`, async () => {
      const policy = await this.#settings.eabPolicy();
      const known = await store.accountByKey(directory.prefix, thumbprint);
      if (known) {
        if (policy === "always-required" && !known.eab) throw refuseWith("externalAccountRequired");
        return this.#showAccount(context, known);
      }
      if (onlyExisting) throw refuseWith("accountDoesNotExist");
      const given = payload?.["externalAccountBinding"];
      const isEmpty = given !== null && typeof given === "object" && Object.keys(given).length === 0;
      if ((given === undefined || isEmpty) && policy !== "not-required") throw refuseWith("externalAccountRequired");
      const url = `${directory.base}/new-account`;
      const eab = given === undefined || isEmpty ? undefined : await checkBinding(given, { url, thumbprint }, (id) => this.#eab(id, directory.prefix));
      const create = async (): Promise<Result> => {
        if (eab && !(await store.eab(eab.id))) throw refuseWith("unauthorized", "failed to verify eab");
        const account: Account = {
          id: uuid(), directory: directory.prefix, jwk: context.key.export({ format: "jwk" }), thumbprint, status: "valid", contact, created: now(), revoked_at: "",
          eab: eab ? { id: eab.id, key_type: eab.key_type, directory: eab.directory, created: eab.created_on } : null,
        };
        await store.createAccount(account, eab);
        return this.#showAccount(context, account, { status: 201, body: { ...(contact.length > 0 ? { contact } : {}), ...(eab ? { externalAccountBinding: given } : {}) } });
      };
      return eab ? store.locks.run(eab.id, create) : create();
    });
  }

  async #eab(id: string, directory: string): Promise<EabKey | undefined> {
    const found = await this.#parts.store.eab(id);
    return found?.directory === directory ? found : undefined;
  }

  async #updateAccount(context: Context): Promise<Result> {
    const { store } = this.#parts;
    const contact = contactsFrom(context.payload);
    return store.locks.run(context.account!.id, async () => {
      const current = (await store.account(context.account!.id)) ?? context.account!;
      if (current.status !== "valid") throw refuseWith("unauthorized");
      const next: Account = { ...current, ...(contact ? { contact } : {}), ...(context.payload?.["status"] === "deactivated" ? { status: "deactivated" as const } : {}) };
      if (contact || next.status !== current.status) await store.saveAccount(next);
      return this.#showAccount(context, next, { body: next.contact.length > 0 && next.status === "valid" ? { contact: next.contact } : {} });
    });
  }

  // ---- Revocation -----------------------------------------------------------------------------------------------

  /** Revokes a certificate for the account that ordered it, or for the one who has its key. */
  async #revoke(context: Context): Promise<Result> {
    const { payload, account } = context;
    const { store, certificates } = this.#parts;
    if (account) {
      await this.#checkAccount(account);
      if (account.status !== "valid") throw refuseWith("unauthorized", `account in status: ${account.status}`);
    }
    const text = payload?.["certificate"];
    if (text === undefined) throw refuse("malformed", "bad request was lacking required field 'certificate'");
    if (typeof text !== "string") throw refuse("malformed", `invalid type (${typeName(text)}; expected string) for field 'certificate'`);
    let certificate;
    try {
      certificate = parseCertificate(Buffer.from(text, "base64url"));
    } catch {
      throw refuse("malformed", "failed to parse certificate: x509: malformed certificate");
    }
    const reason = payload?.["reason"] ?? 0;
    if (typeof reason !== "number") throw refuse("malformed", `invalid type (${typeName(reason)}; expected float64) for field 'reason'`);
    if (!REASONS.includes(reason)) throw refuse("badRevocationReason", `invalid revocation reason code ${reason}`);
    const serial = dashSerial(certificate.serial);
    const stored = await certificates.find(serial);
    if (!stored?.equals(certificate.der)) throw refuse("serverInternal", "unable to revoke certificate: no global cert entry found");
    if (await certificates.isRevoked(serial)) throw new AcmeError("alreadyRevoked", "unable to revoke certificate: The request specified a certificate to be revoked that has already been revoked");
    if (account && (await store.ownerOf(serial))?.account !== account.id) throw refuse("malformed", "unable to revoke certificate: no certificate with this serial was issued for this account");
    if (!account && !publicKeyDer(context.key).equals(certificate.publicKeyDer)) throw refuse("unauthorized", "unable to revoke certificate: the request is not signed with the key of the certificate");
    const answer = await certificates.revoke(stored, reason);
    if (!answer.data) throw refuse("malformed", "unable to revoke certificate: it has expired");
    return { body: answer.data };
  }

  // ---- Paths ----------------------------------------------------------------------------------------------------

  paths(): PathSpec[] {
    const prefix = `(?:issuer/${named("issuer_ref")}/)?(?:roles/${named("role")}/)?acme/`;
    const names = { issuer_ref: { type: "string", description: "Name or id of an issuer." }, role: { type: "string", description: "Name of a role." } } as const;
    const post = (path: string, summary: string, run: (request: Request, data: FieldData) => Promise<Response>, more: PathSpec["fields"] = {}): PathSpec => ({
      pattern: prefix + path, summary, fields: { ...names, ...SIGNED_FIELDS, ...more }, operations: { update: run }, unchecked: true,
    });
    const id = { id: { type: "string", description: "Id from an earlier answer." } } as const;
    const orders = this.#orders;
    return [
      ...this.#settings.paths(),
      {
        pattern: `${prefix}directory`, summary: "Shows where the parts of the ACME server are.", fields: names,
        operations: { read: (_r, data) => this.#serve(data, async ({ base }) => ({ raw: { status: 200, contentType: "application/json", body: JSON.stringify(await this.#index(base)) } })) },
      },
      { pattern: `${prefix}new-nonce`, summary: "Gives out a number for the next request.", fields: names, operations: { read: (_r, data) => this.#nonce(data, 204), header: (_r, data) => this.#nonce(data, 200) } },
      post("new-account", "Makes or finds an ACME account.", this.#signed("key", (context) => this.#register(context))),
      post(`account/(?<id>${UUID})`, "Shows or changes an ACME account.", this.#signed("account", (context) => this.#updateAccount(context)), id),
      post(`account/(?<id>${UUID})/orders`, "Lists the orders of an ACME account.", this.#forAccount((context) => orders.list(context)), id),
      post("orders", "Lists the orders of an ACME account.", this.#forAccount((context) => orders.list(context))),
      post("new-order", "Orders a certificate.", this.#forAccount((context) => orders.create(context))),
      post(`order/(?<id>${UUID})`, "Shows an order.", this.#forAccount((context, data) => orders.read(context, data.string("id"))), id),
      post(`order/(?<id>${UUID})/finalize`, "Sends the certificate request for an order.", this.#forAccount((context, data) => orders.finalize(context, data.string("id"))), id),
      post(`order/(?<id>${UUID})/cert`, "Fetches the certificate of an order.", this.#forAccount((context, data) => orders.certificate(context, data.string("id"), (serial) => this.#parts.certificates.find(serial))), id),
      post("authorization/(?<id>[^/]+)", "Shows an authorization or gives it up.", this.#forAccount((context, data) => orders.authorization(context, data.string("id"))), id),
      post("challenge/(?<id>[^/]+)/(?<kind>[^/]+)", "Shows a challenge or has it checked.", this.#forAccount((context, data) => orders.challenge(context, data.string("id"), data.string("kind"))), { ...id, kind: { type: "string" } }),
      post("revoke-cert", "Revokes a certificate over ACME.", this.#signed("either", (context) => this.#revoke(context))),
      ...managementPaths(this.#parts.store, orders, prefix),
    ];
  }

  async #index(base: string): Promise<Record<string, unknown>> {
    const url = (name: string): string => `${base}/${name}`;
    return {
      keyChange: url("key-change"), meta: { externalAccountRequired: (await this.#settings.eabPolicy()) !== "not-required" }, newAccount: url("new-account"), newNonce: url("new-nonce"), newOrder: url("new-order"), revokeCert: url("revoke-cert"),
    };
  }

  #nonce(data: FieldData, status: number): Promise<Response> {
    return this.#serve(data, async ({ base }) => ({ raw: { status, body: "" }, headers: { "Replay-Nonce": this.#nonces.create(), Link: `<${base}/directory>;rel="index"`, "Cache-Control": "no-store" } }));
  }
}

function contactsFrom(payload: Readonly<Record<string, unknown>> | undefined): string[] | undefined {
  const given = payload?.["contact"];
  if (given === undefined) return undefined;
  if (!Array.isArray(given)) throw refuse("malformed", `invalid type (${typeName(given)}) for field 'contact'`);
  const bad = given.findIndex((one) => typeof one !== "string");
  if (bad >= 0) throw refuse("malformed", `invalid type (${typeName(given[bad])}) for field 'contact' item ${bad}`);
  if (given.length > 20 || given.some((one: string) => one.length > 500)) throw refuse("malformed", "the field 'contact' is too long");
  return given as string[];
}
