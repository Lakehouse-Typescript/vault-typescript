import type { Core } from "../../core/core.ts";
import type { BackendConfig, NamespaceRecord } from "../../core/types.ts";
import type { Handler, PathSpec } from "../../logical/framework.ts";
import type { Operation } from "../../logical/types.ts";
import { LogicalError } from "../../util/errors.ts";

export interface SystemContext {
  readonly core: Core;
  readonly namespace: NamespaceRecord;
  readonly config: BackendConfig;
}

export const TIDY_STARTED = "Tidy operation successfully started. Any information from the operation will be printed to Vault's server logs.";

/** The same handler for several operations. */
export function on(operations: readonly Operation[], handler: Handler): Partial<Record<Operation, Handler>> {
  return Object.fromEntries(operations.map((op) => [op, handler]));
}

export function enterpriseOnly(): never {
  throw new LogicalError(404, "enterprise-only feature");
}

/** Endpoints that exist in the paid edition only answer with this. */
export function enterprise(pattern: string, summary: string, ...operations: Operation[]): PathSpec {
  return { pattern, summary, unchecked: true, takesArbitraryInput: true, operations: on(operations, enterpriseOnly) };
}
