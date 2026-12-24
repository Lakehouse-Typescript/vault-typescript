/** Orders, from the names a client wants to the certificate it gets. */
import { randomBytes } from "node:crypto";
import { parseRequest, type ParsedRequest } from "../../../../crypto/pkcs.ts";
import { OID, altNames, certificatePem, isCa, publicKeyDer } from "../../../../crypto/x509.ts";
import { errorMessage } from "../../../../util/errors.ts";
import { uuid } from "../../../../util/random.ts";
import { checkKeySize } from "../generate.ts";
import { checkKey, type Issuance } from "../issue.ts";
import { nameAllowed } from "../names.ts";
import { dashSerial } from "../state.ts";
import type { AcmeSettings } from "./config.ts";
import { AcmeError, refuse, refuseWith } from "./errors.ts";
import { identifiersFrom, sameIp, typeName } from "./names.ts";
import { stamp, type ChallengeRunner } from "./runner.ts";
import type { Context } from "./server.ts";
import type { AcmeStore, Authorization, Challenge, ChallengeType, Order } from "./store.ts";

const ORDER_LIFETIME_MS = 24 * 60 * 60 * 1000;

/** The answer to a signed request before the headers are added. */
export interface Result {
  readonly status?: number;
  readonly body: Record<string, unknown> | string;
  readonly contentType?: string;
  readonly location?: string;
  readonly up?: string;
}

export class Orders {
  readonly #store: AcmeStore;
  readonly #settings: AcmeSettings;
  readonly #issuance: Issuance;
  readonly #runner: ChallengeRunner;

  constructor(store: AcmeStore, settings: AcmeSettings, issuance: Issuance, runner: ChallengeRunner) {
    this.#store = store;
    this.#settings = settings;
    this.#issuance = issuance;
    this.#runner = runner;
  }

  // ---- Orders ---------------------------------------------------------------------------------------------------

  async create(context: Context): Promise<Result> {
    const { payload, account, directory } = context;
    const identifiers = identifiersFrom(payload);
    for (const name of ["notBefore", "notAfter"]) checkDate(payload, name);
    if (payload?.["notBefore"] || payload?.["notAfter"]) throw refuseWith("malformed", "NotBefore and NotAfter are not supported");
    const { role, roleName } = directory;
    if (role) {
      for (const { type, value } of identifiers) {
        const allowed = type === "ip" ? role.allow_ip_sans : nameAllowed(role, { displayName: "", identity: undefined }, value);
        if (!allowed) throw refuseWith("rejectedIdentifier", `role (${roleName}) will not issue certificate for name ${value}`);
      }
    }
    const expires = stamp(Date.now() + ORDER_LIFETIME_MS);
    const authorizations = identifiers.map((identifier): Authorization => {
      const wildcard = identifier.value.startsWith("*.");
      const types: ChallengeType[] = identifier.type === "ip" ? ["http-01"] : wildcard ? ["dns-01"] : ["http-01", "dns-01", "tls-alpn-01"];
      const challenges = types.map((type): Challenge => ({ type, status: "pending", token: randomBytes(16).toString("base64url"), validated: "", error: null }));
      return { id: uuid(), account: account!.id, identifier: { type: identifier.type, value: wildcard ? identifier.value.slice(2) : identifier.value }, wildcard, status: "pending", expires, challenges };
    });
    const order: Order = { id: uuid(), account: account!.id, status: "pending", identifiers, authorizations: authorizations.map((one) => one.id), expires, serial: "", certificate_expires: "", issuer: "" };
    await this.#store.createOrder(order, authorizations);
    return { status: 201, ...this.#show(context, order) };
  }

  /** The order with the status that follows from its authorizations. */
  async #load(context: Context, id: string): Promise<Order> {
    const order = await this.#store.order(context.account!.id, id);
    if (!order) throw refuse("malformed", "order does not exist");
    return this.#settle(order);
  }

  async #settle(order: Order): Promise<Order> {
    if (order.status !== "pending" && order.status !== "ready") return order;
    if (Date.parse(order.expires) < Date.now()) return { ...order, status: "invalid" };
    const states = await Promise.all(order.authorizations.map(async (id) => (await this.#store.authorization(id))?.status ?? "invalid"));
    if (states.some((state) => state === "invalid" || state === "deactivated")) return { ...order, status: "invalid" };
    return { ...order, status: states.every((state) => state === "valid") ? "ready" : "pending" };
  }

  #show(context: Context, order: Order): Result {
    const { base } = context.directory;
    const url = `${base}/order/${order.id}`;
    return {
      location: url,
      body: {
        authorizations: order.status === "invalid" ? null : order.authorizations.map((id) => `${base}/authorization/${id}`), ...(order.status === "valid" ? { certificate: `${url}/cert` } : {}), expires: order.expires, finalize: `${url}/finalize`,
        identifiers: order.identifiers, status: order.status,
      },
    };
  }

  async read(context: Context, id: string): Promise<Result> {
    return this.#show(context, await this.#load(context, id));
  }

  async list(context: Context): Promise<Result> {
    const orders = await this.ofAccount(context.account!.id);
    return { body: { orders: orders.filter((order) => order.status !== "invalid").map((order) => `${context.directory.base}/order/${order.id}`) } };
  }

  async ofAccount(account: string): Promise<Order[]> {
    const orders = await Promise.all((await this.#store.orderIds(account)).map((id) => this.#store.order(account, id)));
    return Promise.all(orders.filter((order) => order !== undefined).map((order) => this.#settle(order)));
  }

  // ---- Certificates ---------------------------------------------------------------------------------------------

  finalize(context: Context, id: string): Promise<Result> {
    return this.#store.locks.run(id, async () => {
      const order = await this.#load(context, id);
      if (order.status !== "ready") throw refuseWith("orderNotReady", `order is status ${order.status}, needs to be in ready state`);
      const csr = requestFrom(context.payload);
      checkRequest(csr, order, context);
      const { directory } = context;
      const settings = await this.#settings.current();
      if (directory.role) {
        try {
          checkKey(directory.role, csr);
        } catch (error) {
          throw refuseWith("badCSR", `refusing to sign CSR: ${errorMessage(error)}`);
        }
      } else {
        try {
          checkKeySize(csr.publicKey);
        } catch (error) {
          throw refuseWith("badCSR", errorMessage(error));
        }
      }
      const names = { dns: order.identifiers.filter((one) => one.type === "dns").map((one) => one.value), ips: order.identifiers.filter((one) => one.type === "ip").map((one) => sameIp(one.value)) };
      const issued = this.#issuance.forOrder(directory, csr, names, { ownUsages: settings.allow_role_ext_key_usage, maxTtl: settings.max_ttl });
      const done: Order = { ...order, status: "valid", serial: dashSerial(issued.serial), certificate_expires: stamp(issued.expiration * 1000), issuer: directory.signer.record.id };
      await this.#store.saveOrder(done, { key: `certs/${done.serial}`, value: issued.der });
      return this.#show(context, done);
    });
  }

  async certificate(context: Context, id: string, find: (serial: string) => Promise<Buffer | undefined>): Promise<Result> {
    const order = await this.#load(context, id);
    if (order.status !== "valid") throw refuseWith("orderNotReady", `order is status ${order.status}, needs to be in valid state`);
    const der = await find(order.serial);
    if (!der) throw refuseWith("serverInternal", "the certificate of this order is no longer stored");
    const issuer = (await context.directory.state()).issuers.get(order.issuer);
    return { body: [`${certificatePem(der)}\n`, ...(issuer?.chain ?? []).map((one) => one.pem)].join(""), contentType: "application/pem-certificate-chain" };
  }

  // ---- Authorizations -------------------------------------------------------------------------------------------

  async #authorization(context: Context, id: string): Promise<Authorization> {
    const found = await this.#store.authorization(id);
    if (!found || found.account !== context.account!.id) throw refuse("malformed", "failed to load authorization: authorization does not exist");
    return found;
  }

  #showAuthorization(context: Context, one: Authorization): Record<string, unknown> {
    return {
      challenges: one.challenges.map((challenge) => this.#showChallenge(context, one, challenge)), ...(one.status === "valid" ? { expires: one.expires } : {}), identifier: one.identifier, status: one.status, wildcard: one.wildcard,
    };
  }

  #showChallenge(context: Context, one: Authorization, challenge: Challenge): Record<string, unknown> {
    const { type, status, token, validated, error } = challenge;
    return { ...(error ? { error } : {}), status, token, type, url: `${context.directory.base}/challenge/${one.id}/${type}`, ...(validated === "" ? {} : { validated }) };
  }

  /** Shows an authorization, or gives it up when the client says so. */
  async authorization(context: Context, id: string): Promise<Result> {
    const found = await this.#authorization(context, id);
    const status = context.payload?.["status"];
    if (status === undefined) return { body: this.#showAuthorization(context, found) };
    if (status !== "deactivated") throw refuseWith("malformed");
    return this.#store.locks.run(id, async () => {
      const current = await this.#authorization(context, id);
      if (current.status !== "pending" && current.status !== "valid") throw refuse("malformed", `unable to deactivate authorization in '${current.status}' status`);
      const next: Authorization = { ...current, status: "deactivated", challenges: current.challenges.map((one) => ({ ...one, status: "invalid" })) };
      await this.#store.saveAuthorization(next, null);
      return { body: this.#showAuthorization(context, next) };
    });
  }

  /** Shows a challenge. With a payload the client says that its answer is in place. */
  async challenge(context: Context, id: string, type: string): Promise<Result> {
    let found = await this.#authorization(context, id);
    const at = found.challenges.findIndex((one) => one.type === type);
    if (at < 0) throw refuse("malformed", `unknown challenge of type '${type}' in authorization`);
    if (context.payload) found = await this.#runner.accept(id, type as ChallengeType, context.account!.id, context.account!.thumbprint);
    return { body: this.#showChallenge(context, found, found.challenges[at]!), up: `${context.directory.base}/authorization/${id}` };
  }
}

function checkDate(payload: Readonly<Record<string, unknown>> | undefined, name: string): void {
  const value = payload?.[name];
  if (value === undefined) return;
  if (typeof value !== "string") throw refuse("malformed", `invalid type (${typeName(value)}) for field '${name}'`);
  if (value !== "" && !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(value)) throw refuse("malformed", `failed parsing field '${name}' (${value}): it is no time as in RFC 3339`);
}

function requestFrom(payload: Readonly<Record<string, unknown>> | undefined): ParsedRequest {
  const text = payload?.["csr"];
  if (text === undefined) throw refuseWith("malformed", "missing csr in payload");
  if (typeof text !== "string") throw refuseWith("malformed", `csr in payload not the expected type: ${typeName(text)}`);
  const bad = text.search(/[^\w-]/);
  if (bad >= 0 || text.length % 4 === 1) throw refuseWith("malformed", `failed base64 decoding csr: illegal base64 data at input byte ${bad >= 0 ? bad : text.length - 1}`);
  try {
    return parseRequest(Buffer.from(text, "base64url"));
  } catch (error) {
    throw refuseWith("malformed", `failed to parse csr: ${errorMessage(error)}`);
  }
}

/** Holds a certificate request against its order: it may name these names and no others. */
function checkRequest(csr: ParsedRequest, order: Order, context: Context): void {
  const fail = (why: string): AcmeError => refuseWith("badCSR", why);
  let signed = false;
  try {
    signed = csr.signedByOwnKey;
  } catch { /* An unknown kind of signature. */ }
  if (!signed) throw fail("the signature of the CSR is invalid");
  if (isCa({ extensions: csr.extensions } as Parameters<typeof isCa>[0])) throw fail("refusing to accept CSR with Basic Constraints extension with CA set to true");
  const names = altNames(csr);
  if (names.some((name) => name.type === "email")) throw fail("CSR contains email SANs which are not validated by ACME; use sign-verbatim-unsafe to allow");
  if (names.some((name) => name.type === "uri")) throw fail("CSR contains URI SANs which are not validated by ACME; use sign-verbatim-unsafe to allow");
  if (names.some((name) => name.type !== "dns" && name.type !== "ip")) throw fail("CSR contains other SANs which are not validated by ACME; use sign-verbatim-unsafe to allow");
  const commonNames = csr.subject.filter(([type]) => type === OID.commonName).map(([, value]) => value);
  const wantedIps = new Set(order.identifiers.filter((one) => one.type === "ip").map((one) => sameIp(one.value)));
  const wanted = new Set(order.identifiers.filter((one) => one.type === "dns").map((one) => one.value));
  const ips = new Set(names.flatMap((name) => (name.type === "ip" ? [name.value] : [])));
  const dns = new Set(names.flatMap((name) => (name.type === "dns" ? [name.value.toLowerCase()] : [])));
  for (const name of commonNames) if (wantedIps.has(name)) ips.add(name); else if (name !== "") dns.add(name.toLowerCase());
  if (dns.size !== wanted.size) throw fail(`Order (${wanted.size}) and CSR (${dns.size}) mismatch on number of DNS identifiers`);
  if (ips.size !== wantedIps.size) throw fail(`Order (${wantedIps.size}) and CSR (${ips.size}) mismatch on number of IP identifiers`);
  for (const name of wanted) if (!dns.has(name)) throw fail(`CSR is missing order DNS identifier ${name}`);
  for (const ip of wantedIps) if (!ips.has(ip)) throw fail(`CSR is missing order IP identifier ${ip}`);
  if (publicKeyDer(csr.publicKey).equals(publicKeyDer(context.key))) throw fail("certificate public key must not match account key");
}

