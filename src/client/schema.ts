import { VaultError } from "./errors.ts";

/** A validator that follows Standard Schema (https://standardschema.dev), such as one of Zod, Valibot or ArkType. */
export interface StandardSchema<Input = unknown, Output = Input> {
  readonly "~standard": {
    readonly version: 1;
    readonly vendor: string;
    readonly validate: (value: unknown) => StandardResult<Output> | Promise<StandardResult<Output>>;
    readonly types?: { readonly input: Input; readonly output: Output } | undefined;
  };
}

/** The checked value, or the reasons against it. */
export type StandardResult<Output> = { readonly value: Output; readonly issues?: undefined } | { readonly issues: readonly StandardIssue[] };

/** One reason why a value does not fit. */
export interface StandardIssue {
  readonly message: string;
  readonly path?: readonly (PropertyKey | { readonly key: PropertyKey })[] | undefined;
}

/** The type a schema returns. */
export type InferOutput<S extends StandardSchema> = NonNullable<S["~standard"]["types"]>["output"];

/** Runs a secret through a schema. Reasons may quote the secret, so the message has the fields only, and the issues are in the hidden `raw`. */
export async function validate<S extends StandardSchema>(schema: S, value: unknown, path: string): Promise<InferOutput<S>> {
  const { issues, ...result } = await schema["~standard"].validate(value) as { issues?: readonly StandardIssue[]; value?: unknown };
  if (!issues) return result.value as InferOutput<S>;
  const fields = [...new Set(issues.map((issue) => (issue.path ?? []).map((part) => String(typeof part === "object" ? part.key : part)).join(".") || "the secret itself"))];
  throw new VaultError("INVALID_DATA", `${path} does not fit its schema at: ${fields.join(", ")}`, { path, raw: issues });
}
