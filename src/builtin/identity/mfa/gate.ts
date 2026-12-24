import type { MfaLogin } from "../../../core/types.ts";
import { resolveTemplate, type TemplateIdentity } from "../../../core/policy.ts";
import { validateTotp } from "../../../crypto/totp.ts";
import type { Connection, MfaRequirement } from "../../../logical/types.ts";
import { formatDuration } from "../../../util/duration.ts";
import { LogicalError, errorMessage, multiError } from "../../../util/errors.ts";
import { sha256Hex, uuid } from "../../../util/random.ts";
import type { EntityRecord, IdentityStore } from "../store.ts";
import { keyOf } from "./methods.ts";
import { REMOTE_DEFAULTS, askDuo, askOkta, askPing, type RemoteOptions } from "./remote.ts";
import type { Enforcement, MfaMethod, MfaRegistry, TotpMethod } from "./space.ts";
import { quote } from "../../../util/quote.ts";

/** Entries that end by themselves. The oldest come first. */
class Expiring<T> {
  readonly #entries = new Map<string, { value: T; expires: number }>();

  get(key: string): T | undefined {
    const entry = this.#entries.get(key);
    return entry && entry.expires > Date.now() ? entry.value : undefined;
  }

  set(key: string, value: T, milliseconds: number): void {
    const now = Date.now();
    for (const [old, { expires }] of this.#entries) {
      if (expires > now) break;
      this.#entries.delete(old);
    }
    this.#entries.delete(key);
    this.#entries.set(key, { value, expires: now + milliseconds });
  }

  delete(key: string): void {
    this.#entries.delete(key);
  }
}

/** Decides which logins need a second factor, and checks it. */
export class MfaGate {
  readonly #registry: MfaRegistry;
  readonly #store: IdentityStore;
  readonly #template: (entityId: string) => TemplateIdentity;
  readonly #remote: RemoteOptions;
  /** Codes that did their work, by entity, method, secret and counter. */
  readonly #used = new Expiring<true>();
  /** Wrong codes in a row, by entity and method. */
  readonly #failed = new Expiring<number>();

  constructor(registry: MfaRegistry, store: IdentityStore, template: (entityId: string) => TemplateIdentity, remote: RemoteOptions = REMOTE_DEFAULTS) {
    this.#registry = registry;
    this.#store = store;
    this.#template = template;
    this.#remote = remote;
  }

  #applying({ namespace, mount, entityId }: MfaLogin): Enforcement[] {
    const all = this.#registry.enforcements(namespace);
    if (all.length === 0) return [];
    const { direct, inherited } = this.#store.membership(entityId);
    const groups = new Set([...direct, ...inherited].map((group) => group.id));
    return all.filter((row) => row.accessors.includes(mount.accessor) || row.types.includes(mount.type) || row.entityIds.includes(entityId) || row.groupIds.some((id) => groups.has(id)));
  }

  #methods(login: MfaLogin, row: Enforcement): MfaMethod[] {
    return row.methodIds.flatMap((id) => this.#registry.method(login.namespace, id) ?? []);
  }

  requirement(login: MfaLogin): MfaRequirement | undefined {
    const rows = this.#applying(login);
    if (rows.length === 0) return undefined;
    const constraints = rows.map((row) => {
      const any = this.#methods(login, row).map((method) => ({
        type: method.type, id: method.id, ...(method.type === "totp" || (method.type === "duo" && method.usePasscode) ? { uses_passcode: true } : {}), ...(method.name ? { name: method.name } : {}),
      }));
      return [row.name, any.length > 0 ? { any } : {}] as const;
    });
    return { mfa_request_id: uuid(), mfa_constraints: Object.fromEntries(constraints) };
  }

  /** Every enforcement needs one method that agrees. */
  async validate(login: MfaLogin, payload: Readonly<Record<string, readonly string[]>>, connection: Connection | undefined): Promise<void> {
    const entity = this.#store.resolve(login.entityId);
    const rows = this.#applying(login);
    if (!entity || rows.length === 0) throw new LogicalError(500, "found nil or empty MFAEnforcement configuration");
    // One code can serve several enforcements of the same login.
    const passed = new Set<string>();
    for (const row of rows) {
      const refuse = (why: string): LogicalError => new LogicalError(403, `failed to satisfy enforcement ${row.name}. error: ${why}`);
      const methods = this.#methods(login, row);
      if (methods.some((method) => passed.has(method.id))) continue;
      const given = methods.flatMap((method) => {
        const key = [method.id, this.#registry.pathOf(method) + method.name].find((name) => Object.hasOwn(payload, name));
        const credentials = key === undefined ? undefined : payload[key];
        return credentials ? [{ method, credentials }] : [];
      });
      if (given.length === 0) {
        throw refuse(`failed to sanitize MFA creds, ${methods.length === 0 ? "<nil>" : multiError(...methods.map((method) => `failed to find MFA credentials associated with an MFA method ID ${method.id}, method name ${method.name}`))}`);
      }
      const problems: string[] = [];
      for (const { method, credentials } of given) {
        try {
          await this.#check(method, entity, passcodeOf(credentials), connection);
          passed.add(method.id);
          break;
        } catch (error) {
          problems.push(errorMessage(error));
        }
      }
      if (problems.length === given.length) throw refuse(multiError(...problems, `login MFA validation failed for methodID: [${methods.map((method) => method.id).join(" ")}]`));
    }
  }

  async #check(method: MfaMethod, entity: EntityRecord, passcode: string, connection: Connection | undefined): Promise<void> {
    if (method.type === "totp") return this.#checkTotp(method, entity, passcode);
    const login = { username: usernameOf(method.usernameFormat, entity, this.#template), passcode, address: connection?.remoteAddress ?? "" };
    if (method.type === "duo") return askDuo(method, login, this.#remote);
    return method.type === "okta" ? askOkta(method, login, this.#remote) : askPing(method, login, this.#remote);
  }

  /** Nothing here waits, so two requests can't use the same code. */
  #checkTotp(method: TotpMethod, entity: EntityRecord, passcode: string): void {
    const secret = entity.totp?.[method.id];
    if (!secret) throw new Error(`MFA secret for method ID ${quote(method.id)} not present in entity ${quote(entity.id)} or cached MFA auth response`);
    if (!passcode) throw new Error("MFA credentials not supplied");
    const wrong = new Error("failed to validate TOTP passcode");
    if (passcode.length !== secret.digits) throw wrong;
    const who = `${entity.id}\0${method.id}`;
    const pause = secret.period * 1000;
    const limit = (count: number): void => {
      this.#failed.set(who, count, pause);
      if (count > method.maxAttempts) throw new Error(`maximum TOTP validation attempts ${count} exceeded the allowed attempts ${method.maxAttempts}. Please try again in ${formatDuration(secret.period)} seconds`);
    };
    const failed = this.#failed.get(who) ?? 0;
    if (failed > method.maxAttempts) limit(failed);
    const key = keyOf(secret);
    const counter = validateTotp(key, passcode);
    // A new secret starts afresh.
    const code = `${who}\0${sha256Hex(secret.secret)}\0${counter}`;
    if (counter !== undefined && this.#used.get(code)) throw wrong;
    limit(failed + 1);
    if (counter === undefined) throw wrong;
    this.#used.set(code, true, pause * (2 * key.skew + 2));
    this.#failed.delete(who);
  }
}

/** Reads what a client sent for one method: a passcode, "passcode=…" or nothing. */
function passcodeOf(credentials: readonly string[]): string {
  let found = "";
  for (const credential of credentials) {
    const at = credential.indexOf("=");
    if (at >= 0 && credential.slice(0, at) !== "passcode") throw new Error(`failed to parse MFA factor, found an invalid MFA cred: ${credential}`);
    const value = credential.slice(at + 1);
    if (at >= 0 && value === "") throw new Error("failed to parse MFA factor, invalid passcode");
    if (found !== "") throw new Error("failed to parse MFA factor, found multiple passcodes for the same MFA method");
    found = value;
  }
  return found;
}

function usernameOf(format: string, entity: EntityRecord, template: (entityId: string) => TemplateIdentity): string {
  if (format === "") return entity.name;
  const identity = template(entity.id);
  return format.split("{{").map((piece, i) => {
    const halves = piece.split("}}");
    if (halves.length !== (i === 0 ? 1 : 2)) throw new Error("unbalanced templating characters");
    if (i === 0) return piece;
    const value = resolveTemplate(halves[0]!, identity);
    if (!value) throw new Error("no value could be found for one of the template directives");
    return value + halves[1]!;
  }).join("");
}
