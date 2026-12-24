import { Area, absent, callOptions, typed } from "./area.ts";
import type { VaultConnection } from "./connection.ts";
import { invalidArgument } from "./errors.ts";
import type { CallOptions, WithRaw } from "./types.ts";

/** The private store of the current token. It disappears together with the token. */
export class Cubbyhole extends Area {
  constructor(vault: VaultConnection) {
    super(vault, "cubbyhole");
  }

  async read<T = Record<string, unknown>>(path: string, options?: CallOptions): Promise<WithRaw<{ readonly data: T }> | undefined> {
    const answer = await absent(this.vault.request<T>("GET", this.at(named(path)), callOptions(options)));
    return answer && typed({ data: answer.data }, answer.raw);
  }

  async write(path: string, data: object, options?: CallOptions): Promise<void> {
    await this.vault.request("PUT", this.at(named(path)), { ...callOptions(options), body: data, idempotent: true });
  }

  list(folder = "", options?: CallOptions): Promise<string[]> {
    return this.names(folder, options);
  }

  delete(path: string, options?: CallOptions): Promise<void> {
    return this.tell("DELETE", named(path), undefined, options);
  }
}

function named(path: string): string {
  if (path.replace(/\//g, "") === "") throw invalidArgument("The path is empty.");
  return path;
}
