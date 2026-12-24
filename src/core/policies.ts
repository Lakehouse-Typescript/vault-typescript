import type { Storage } from "../logical/storage.ts";
import { badRequest } from "../util/errors.ts";
import { DEFAULT_POLICY, parsePolicy, type Policy } from "./policy.ts";
import { quote } from "../util/quote.ts";

/** Policies with a meaning of their own that nobody can change. */
const FIXED = new Set(["root", "response-wrapping", "control-group"]);

interface StoredPolicy { name: string; raw: string }

/** Access policies of all namespaces, parsed and in memory. */
export class PolicyStore {
  readonly #byNamespace = new Map<string, Map<string, Policy>>();
  readonly #storage: (namespaceId: string) => Storage | undefined;
  /** Grows with every change, so that cached decisions can be dropped. */
  epoch = 0;

  constructor(storage: (namespaceId: string) => Storage | undefined) {
    this.#storage = storage;
  }

  #view(namespaceId: string): Storage {
    const storage = this.#storage(namespaceId);
    if (!storage) throw new Error("namespace not found");
    return storage.view("policy/acl/");
  }

  async load(namespaceId: string): Promise<void> {
    const policies = new Map<string, Policy>();
    if (namespaceId === "root") policies.set("root", { name: "root", raw: "", rules: [], templated: false });
    const view = this.#view(namespaceId);
    for (const key of await view.listAll()) {
      const stored = await view.getJson<StoredPolicy>(key);
      if (stored) policies.set(stored.name, parsePolicy(stored.name, stored.raw));
    }
    this.#byNamespace.set(namespaceId, policies);
    this.epoch++;
    if (!policies.has("default")) await this.set(namespaceId, "default", DEFAULT_POLICY);
  }

  unload(namespaceId?: string): void {
    if (namespaceId === undefined) this.#byNamespace.clear();
    else this.#byNamespace.delete(namespaceId);
    this.epoch++;
  }

  get(namespaceId: string, name: string): Policy | undefined {
    return this.#byNamespace.get(namespaceId)?.get(name.toLowerCase());
  }

  names(namespaceId: string): string[] {
    const names = [...(this.#byNamespace.get(namespaceId)?.keys() ?? [])];
    // The policy of the root token is the last one on the list.
    return [...names.filter((name) => name !== "root").sort(), ...names.filter((name) => name === "root")];
  }

  async set(namespaceId: string, name: string, raw: string): Promise<void> {
    const key = name.toLowerCase();
    const policy = parsePolicy(key, raw);
    if (FIXED.has(key)) throw badRequest(`cannot update ${quote(key)} policy`);
    await this.#view(namespaceId).putJson(encodeURIComponent(key), { name: key, raw } satisfies StoredPolicy);
    this.#byNamespace.get(namespaceId)?.set(key, policy);
    this.epoch++;
  }

  async delete(namespaceId: string, name: string): Promise<void> {
    const key = name.toLowerCase();
    if (FIXED.has(key)) throw badRequest(`cannot delete ${quote(key)} policy`);
    if (key === "default") throw badRequest("cannot delete default policy");
    await this.#view(namespaceId).delete(encodeURIComponent(key));
    this.#byNamespace.get(namespaceId)?.delete(key);
    this.epoch++;
  }
}
