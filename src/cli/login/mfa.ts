import type { Context } from "../command.ts";
import type { Fields, Secret } from "../http.ts";

interface Factor {
  readonly type: string;
  readonly id: string;
  readonly uses_passcode?: boolean;
}

function onlyFactor(requirement: Fields): Factor | undefined {
  const constraints = Object.values((requirement["mfa_constraints"] ?? {}) as Record<string, { any?: Factor[] }>);
  const factors = constraints.flatMap((constraint) => constraint.any ?? []);
  return constraints.length === 1 && factors.length === 1 ? factors[0] : undefined;
}

/**
 * Goes on with a sign-in that needs a second factor. With one possible factor and a terminal this is done right away.
 * Without, undefined tells that someone else has to send the validation.
 */
export async function validateFactor(context: Context, secret: Secret): Promise<Secret | undefined> {
  const requirement = (secret.auth?.["mfa_requirement"] ?? {}) as Fields;
  const factor = onlyFactor(requirement);
  if (!factor || context.flags.bool("non-interactive") || !context.io.stdinIsTty) return undefined;
  const passcode = factor.uses_passcode ? (await context.attempt("Error reading the passcode", context.io.readHidden(`Enter the passphrase for methodID ${JSON.stringify(factor.id)} of type ${JSON.stringify(factor.type)}: `, "err"))).trim() : "";
  if (!factor.uses_passcode) context.warn("Asking for the second factor. Confirm the sign-in on your device.");
  const client = await context.client();
  const body = { mfa_request_id: requirement["mfa_request_id"], mfa_payload: { [factor.id]: factor.uses_passcode ? [passcode] : [] } };
  return context.attempt("Error validating the second factor", client.json("PUT", "sys/mfa/validate", { json: body, token: "" }));
}
