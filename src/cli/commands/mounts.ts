import { FORMAT_FLAG, outputFlags, commandFlags, type Command, type Context } from "../command.ts";
import { Fail } from "../fail.ts";
import { flag, type FlagGroup, type FlagSpec } from "../flags.ts";
import { delay, type Fields } from "../http.ts";
import { printStructured, printTable } from "../output.ts";
import { durationText, Ordered, pick, sortedKeys, toText } from "../values.ts";

/** What differs between secrets engines and auth methods. */
export interface MountKind {
  /** Path of the API, such as "sys/mounts". */
  readonly api: string;
  readonly noun: string;
  readonly auth: boolean;
}

const LIST_FLAGS: readonly FlagSpec[] = [
  flag("allowed-response-headers", "list", "Response header the plugin may set.", { whole: true }),
  flag("audit-non-hmac-request-keys", "list", "Request field to write to the audit log in clear text.", { whole: true }),
  flag("audit-non-hmac-response-keys", "list", "Response field to write to the audit log in clear text.", { whole: true }),
  flag("passthrough-request-headers", "list", "Request header to hand to the plugin.", { whole: true }),
];
const ENGINE_LIST_FLAGS: readonly FlagSpec[] = [
  flag("allowed-managed-keys", "list", "Managed key the mount may use.", { whole: true }),
  flag("delegated-auth-accessors", "list", "Accessor of an auth method the engine may hand sign-ins to.", { whole: true }),
];
const COMMON_FLAGS: readonly FlagSpec[] = [
  flag("default-lease-ttl", "duration", "Lifetime of leases and tokens when nothing else is said."),
  flag("description", "string", "Text for people."),
  flag("identity-token-key", "string", "Key that signs identity tokens for the plugin.", { initial: "default" }),
  flag("listing-visibility", "string", "\"unauth\" shows the mount to users who have not signed in."),
  flag("max-lease-ttl", "duration", "Longest lifetime of leases and tokens."),
  flag("options", "pairs", "Option for the mount as key=value."),
  flag("override-pinned-version", "maybe", "Use -plugin-version even though another version is pinned."),
  flag("plugin-version", "string", "Version of the plugin."),
  flag("trim-request-trailing-slashes", "maybe", "Remove a slash at the end of request paths."),
  flag("version", "int", "Version of the mount, such as 2 for the key/value store."),
];
const TOKEN_TYPE = flag("token-type", "string", "Kind of the tokens: service, batch, default-service or default-batch.");

function kindFlags(kind: MountKind): readonly FlagSpec[] {
  return [...COMMON_FLAGS, ...LIST_FLAGS, ...(kind.auth ? [TOKEN_TYPE] : ENGINE_LIST_FLAGS)];
}

export function enableFlags(kind: MountKind): FlagGroup {
  return commandFlags(
    ...kindFlags(kind), flag("external-entropy-access", "bool", "Let the mount use an outside source of randomness."), flag("local", "bool", "Do not replicate the mount."),
    flag("path", "string", "Where to mount. The type is the default."), flag("plugin-name", "string", "Name of the plugin when TYPE is \"plugin\"."), flag("seal-wrap", "bool", "Encrypt critical values with the seal as well."),
    ...(kind.auth ? [] : [flag("force-no-cache", "bool", "Do not cache what the engine stores.")]),
  );
}

export function tuneFlags(kind: MountKind): FlagGroup {
  return commandFlags(
    ...kindFlags(kind), flag("seal-wrap", "maybe", "Encrypt critical values with the seal as well."),
    ...(kind.auth ? [
      flag("user-lockout-counter-reset-duration", "duration", "Time after which failed sign-ins are forgotten."), flag("user-lockout-disable", "bool", "Never lock out a user."),
      flag("user-lockout-duration", "duration", "How long a user is locked out."), flag("user-lockout-threshold", "uint", "Failed sign-ins until a user is locked out."),
    ] : []),
  );
}

function underscored(name: string): string {
  return name.replaceAll("-", "_");
}

/** Settings that are only sent when their flag is there. */
function givenSettings(context: Context, kind: MountKind): Fields {
  const { flags } = context;
  const found: Record<string, unknown> = {};
  for (const { name } of [...LIST_FLAGS, ...(kind.auth ? [] : ENGINE_LIST_FLAGS)]) if (flags.given(name)) found[underscored(name)] = flags.list(name);
  for (const name of ["listing-visibility", "identity-token-key", "plugin-version", ...(kind.auth ? ["token-type"] : [])]) if (flags.given(name)) found[underscored(name)] = flags.string(name);
  for (const name of ["override-pinned-version", "trim-request-trailing-slashes"]) if (flags.maybe(name) !== undefined) found[underscored(name)] = flags.maybe(name);
  return found;
}

function mountOptions(context: Context): Fields | null {
  const options = { ...context.flags.pairs("options"), ...(context.flags.given("version") ? { version: String(context.flags.number("version")) } : {}) };
  return Object.keys(options).length === 0 ? null : options;
}

export function withSlash(path: string): string {
  return path.endsWith("/") ? path : `${path}/`;
}

function trimmed(path: string): string {
  return path.trim().replace(/^\/+|\/+$/g, "");
}

export async function enable(context: Context, kind: MountKind): Promise<void> {
  context.expect(1, 1);
  const { flags } = context;
  const given = context.args[0]!.trim();
  const type = given === "plugin" ? flags.string("plugin-name") : given;
  const path = withSlash(flags.string("path") || type);
  const time = (name: string): string => durationText(flags.duration(name) ?? 0n);
  const body = {
    type, description: flags.string("description"),
    config: { options: null, default_lease_ttl: time("default-lease-ttl"), max_lease_ttl: time("max-lease-ttl"), force_no_cache: flags.declares("force-no-cache") && flags.bool("force-no-cache"), ...givenSettings(context, kind), seal_wrap: null },
    local: flags.bool("local"), seal_wrap: flags.bool("seal-wrap"), external_entropy_access: flags.bool("external-entropy-access"), options: mountOptions(context),
  };
  const client = await context.client();
  await context.attempt(kind.auth ? `Error enabling ${type} auth` : "Error enabling", client.json("POST", `${kind.api}/${trimmed(path)}`, { json: body }));
  context.print(kind.auth ? `Success! Enabled ${type} auth method at: ${path}` : `Success! Enabled the ${type} secrets engine at: ${path}`);
}

function lockoutSettings(context: Context): Fields {
  const { flags } = context;
  const found: Record<string, unknown> = {};
  if (flags.given("user-lockout-threshold")) found["lockout_threshold"] = String(flags.number("user-lockout-threshold"));
  if (flags.given("user-lockout-duration")) found["lockout_duration"] = durationText(flags.duration("user-lockout-duration") ?? 0n);
  if (flags.given("user-lockout-counter-reset-duration")) found["lockout_counter_reset_duration"] = durationText(flags.duration("user-lockout-counter-reset-duration") ?? 0n);
  if (flags.given("user-lockout-disable")) found["lockout_disable"] = flags.bool("user-lockout-disable");
  return found;
}

export async function tune(context: Context, kind: MountKind): Promise<void> {
  context.expect(1, 1);
  const { flags } = context;
  const path = withSlash(context.args[0]!.trim());
  const time = (name: string): string => (flags.given(name) ? durationText(flags.duration(name) ?? 0n) : "");
  const lockout = kind.auth ? lockoutSettings(context) : {};
  const body = {
    default_lease_ttl: time("default-lease-ttl"), max_lease_ttl: time("max-lease-ttl"), ...(flags.given("description") ? { description: flags.string("description") } : {}), ...(kind.auth ? {} : { force_no_cache: false }),
    options: mountOptions(context), ...givenSettings(context, kind), ...(Object.keys(lockout).length > 0 ? { user_lockout_config: lockout } : {}), seal_wrap: null,
  };
  const client = await context.client();
  await context.attempt(`Error tuning ${kind.noun} ${path}`, client.json("POST", `sys/mounts/${kind.auth ? "auth/" : ""}${trimmed(path)}/tune`, { json: body }));
  context.print(`Success! Tuned the ${kind.noun} at: ${path}`);
}

export async function disable(context: Context, kind: MountKind): Promise<void> {
  context.expect(1, 1);
  const path = withSlash(context.args[0]!.trim());
  const client = await context.client();
  await context.attempt(`Error disabling ${kind.noun} at ${path}`, client.json("DELETE", `${kind.api}/${trimmed(path)}`));
  context.print(`Success! Disabled the ${kind.noun} (if it existed) at: ${path}`);
}

export async function move(context: Context, kind: MountKind): Promise<void> {
  context.expect(2, 2);
  const [from, to] = context.args.map((path) => withSlash(path.trim())) as [string, string];
  const client = await context.client();
  const secret = await context.attempt(`Error moving ${kind.noun} ${from} to ${to}`, client.json("POST", "sys/remount", { json: { from, to } }));
  const id = toText(secret?.data?.["migration_id"] ?? secret?.["migration_id"] ?? "");
  const what = `${kind.noun} ${from} to ${to}, with migration ID ${id}`;
  context.print(`Started moving ${what}`);
  for (;;) {
    const state = await context.attempt(`Error checking the status of the move of ${what}`, client.json("GET", `sys/remount/status/${id}`));
    const result = (state?.data?.["migration_info"] ?? {}) as Fields;
    if (result["status"] === "success") return context.print(`Success! Finished moving ${what}`);
    if (result["status"] === "failure") throw new Fail(`Failure! Error encountered moving ${what}`, 0);
    context.print(`Waiting for terminal status in migration of ${what}`);
    await delay(1000);
  }
}

const CONFIG_FIELDS = [
  "default_lease_ttl", "max_lease_ttl", "force_no_cache", "audit_non_hmac_request_keys?", "audit_non_hmac_response_keys?", "listing_visibility?", "passthrough_request_headers?", "allowed_response_headers?", "token_type?", "allowed_managed_keys?",
  "user_lockout_config?", "delegated_auth_accessors?", "identity_token_key?", "trim_request_trailing_slashes?",
];
const MOUNT_FIELDS = ["uuid", "type", "description", "accessor", "config", "options", "local", "seal_wrap", "external_entropy_access", "plugin_version", "running_plugin_version", "running_sha256", "deprecation_status"];

function mountFields(mount: Fields): Ordered {
  return pick({ deprecation_status: "", ...mount, config: pick({ force_no_cache: false, ...(mount["config"] as Fields) }, CONFIG_FIELDS) }, MOUNT_FIELDS);
}

function ttl(mount: Fields, name: string, auth: boolean): string {
  const seconds = Number((mount["config"] as Fields)[name] ?? 0);
  if (!auth && (mount["type"] === "system" || mount["type"] === "cubbyhole")) return "";
  return seconds === 0 ? "system" : String(seconds);
}

function detailedRow(path: string, mount: Fields, auth: boolean): string[] {
  const config = (mount["config"] ?? {}) as Fields;
  const text = (name: string): string => toText(mount[name] ?? "");
  const type = text("type") === "plugin" ? toText(config["plugin_name"] ?? "") : text("type");
  return [
    path, type, text("accessor"), ttl(mount, "default_lease_ttl", auth), ttl(mount, "max_lease_ttl", auth), auth ? toText(config["token_type"] ?? "") : toText(config["force_no_cache"] ?? false), mount["local"] === true ? "local" : "replicated",
    text("seal_wrap"), text("external_entropy_access"), toText(mount["options"] ?? {}), text("description"), text("uuid"), text("plugin_version"), text("running_plugin_version"), text("running_sha256"), text("deprecation_status"),
  ];
}

export async function list(context: Context, kind: MountKind): Promise<void> {
  context.expect(0, 0);
  const client = await context.client();
  const secret = await context.attempt(kind.auth ? "Error listing enabled authentications" : "Error listing secrets engines", client.json("GET", kind.api));
  const mounts = (secret?.data ?? {}) as Record<string, Fields>;
  const paths = sortedKeys(mounts);
  if (context.format !== "table") return printStructured(context, new Ordered(paths.map((path) => [path, mountFields(mounts[path]!)])));
  if (context.flags.bool("detailed")) {
    const headings = ["Path", "Plugin", "Accessor", "Default TTL", "Max TTL", kind.auth ? "Token Type" : "Force No Cache", "Replication", "Seal Wrap", "External Entropy Access", "Options", "Description", "UUID", "Version", "Running Version", "Running SHA256", "Deprecation Status"];
    return printTable(context, headings, paths.map((path) => detailedRow(path, mounts[path]!, kind.auth)));
  }
  const fields = ["type", "accessor", "description", ...(kind.auth ? ["plugin_version"] : [])];
  await printTable(context, ["Path", "Type", "Accessor", "Description", ...(kind.auth ? ["Version"] : [])], paths.map((path) => [path, ...fields.map((name) => toText(mounts[path]![name] ?? ""))]));
}

export const DETAILED_LIST: Pick<Command, "usage" | "flags"> = { usage: "[options]", flags: [outputFlags(FORMAT_FLAG), commandFlags(flag("detailed", "bool", "Also show settings, versions and IDs."))] };
