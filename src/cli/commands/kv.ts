import { commandFlags, entries, FIELD_FLAG, FORMAT_FLAG, outputFlags, type Command, type CommandGroup, type Context } from "../command.ts";
import { Fail } from "../fail.ts";
import { flag, type FlagGroup, type FlagSpec } from "../flags.ts";
import { ApiError, cleanPath, type CliClient, type Fields, type Secret } from "../http.ts";
import { readPairs } from "../input.ts";
import { cell, dataRows, done, printAnswer, printField, printRaw, printSecret } from "../output.ts";
import { headed } from "../table.ts";
import { durationText, sortedKeys, toJson, toText } from "../values.ts";
import { nothingAt, printList } from "./basic.ts";
import { withSlash } from "./mounts.ts";

const MOUNT_FLAG = flag("mount", "string", "Where the store is mounted. The argument is then the path inside it, without the mount.");
const VERSIONS_FLAG = flag("versions", "list", "Numbers of the versions.");

function kvFlags(...flags: FlagSpec[]): FlagGroup {
  return { ...commandFlags(MOUNT_FLAG, ...flags), title: "Common Options" };
}

/** Where a secret lives. */
interface Place {
  readonly client: CliClient;
  readonly mount: string;
  readonly key: string;
  readonly versioned: boolean;
  /** Path of an API of the store, such as "data" or "metadata". A store of version 1 has only one. */
  path(api: string): string;
}

async function locate(context: Context, argument: string): Promise<Place> {
  const client = await context.client();
  const given = cleanPath(context.flags.string("mount"));
  const path = cleanPath(argument);
  const asked = given === "" ? path : given;
  const secret = await context.attempt("", client.json("GET", `sys/internal/ui/mounts/${asked}`, { always: true, wrapTtl: "" }));
  const data = secret?.data ?? {};
  const mount = cleanPath(toText(data["path"] ?? asked));
  const versioned = toText(((data["options"] ?? {}) as Fields)["version"] ?? "") === "2";
  const key = given === "" ? (path === mount ? "" : path.slice(mount.length + 1)) : path;
  return { client, mount, key, versioned, path: (api) => [mount, ...(versioned ? [api] : []), key].filter((part) => part !== "").join("/") };
}

/** A line with a title in the middle, about as wide as what stands below. */
function titled(title: string, width: number): string {
  const count = Math.ceil((width - title.length - 2) / 2);
  const line = "=".repeat(count > 0 ? count : 2);
  return `${line} ${title} ${line}`;
}

function titledTable(title: string, rows: readonly (readonly string[])[]): string {
  const width = Math.max(0, ...rows.map((row) => Buffer.byteLength(row[0]!)));
  return `${titled(title, width + 9)}\n${headed(["Key", "Value"], rows)}`;
}

function printPath(context: Context, title: string, path: string): void {
  context.print(`${titled(title, path.length)}\n${path}\n`);
}

async function printWritten(context: Context, secret: Secret | undefined, path: string, place: Place): Promise<void> {
  if (!secret) return context.flags.string("field") === "" ? done(context, `Success! Data written to: ${path}`) : undefined;
  if (context.flags.string("field") !== "" || context.format !== "table" || !place.versioned || secret.wrap_info) return printAnswer(context, secret);
  printPath(context, "Secret Path", path);
  context.print(titledTable("Metadata", dataRows(secret.data)));
  context.warnings(secret.warnings);
}

async function readData(context: Context, args: readonly string[]): Promise<Fields> {
  return (await readPairs(args, context.io)) ?? {};
}

const put: Command = {
  synopsis: "Store a secret", usage: "[options] KEY [DATA]",
  about: "Stores a secret. In a store with versions this makes a new version, else the old value is replaced. Data is given as\nfor `{vault} write`.\n\n    $ {vault} kv put -mount=secret foo bar=baz\n\nFrom a JSON file:\n\n    $ {vault} kv put -mount=secret foo @data.json",
  flags: [outputFlags(FIELD_FLAG, FORMAT_FLAG), kvFlags(flag("cas", "int", "Write only if this is the current version. 0 means that the secret must not exist.", { initial: "-1" }))],
  async run(context) {
    context.expect(1, Infinity, ">1");
    if (context.args.length === 1) throw new Fail("Must supply data", 1);
    const data = await readData(context, context.args.slice(1));
    const place = await locate(context, context.args[0]!);
    const cas = context.flags.number("cas") ?? -1;
    const path = place.path("data");
    const json = place.versioned ? { data, options: cas > -1 ? { cas } : {} } : data;
    await printWritten(context, await context.attempt(`Error writing data to ${path}`, place.client.json("PUT", path, { json })), path, place);
  },
};

/** Reads the current version, changes it and writes it back. The version it was read from must still be the current one. */
async function readAndWrite(context: Context, place: Place, changes: Fields, removed: readonly string[]): Promise<Secret | undefined> {
  const path = place.path("data");
  const secret = await context.attempt(`Error doing pre-read at ${path}`, place.client.read(path));
  if (!secret) throw nothingAt(path);
  const version = Number(((secret.data?.["metadata"] ?? {}) as Fields)["version"] ?? 0);
  if (!secret.data?.["data"]) throw new Fail(`No data found at ${path}`, 2);
  const data = { ...(secret.data["data"] as Fields), ...changes };
  const kept = Object.fromEntries(Object.entries(data).filter(([name]) => !removed.includes(name)));
  return context.attempt(`Error writing data to ${path}`, place.client.json("PUT", path, { json: { data: kept, options: { cas: version } } }));
}

const patch: Command = {
  synopsis: "Change some fields of a secret", usage: "[options] KEY [DATA]",
  about: "Makes a new version in which only the named fields differ. The store must keep versions.\n\n    $ {vault} kv patch -mount=secret foo bar=baz\n\nBy default the server does the merge. When the token may not do that, the secret is read, changed and written back.",
  flags: [outputFlags(FIELD_FLAG, FORMAT_FLAG), kvFlags(
    flag("cas", "int", "Write only if this is the current version. For the method \"patch\" only."), flag("method", "string", "\"patch\" lets the server do the merge, \"rw\" reads and writes. By default \"rw\" is tried when \"patch\" is not allowed."),
    flag("remove-data", "list", "Name of a field to remove.", { whole: true }),
  )],
  async run(context) {
    context.expect(1, Infinity, ">1");
    const { flags } = context;
    const removed = flags.list("remove-data");
    if (context.args.length === 1 && removed.length === 0) throw new Fail("Must supply data", 1);
    const changes = await readData(context, context.args.slice(1));
    const place = await locate(context, context.args[0]!);
    if (!place.versioned) throw new Fail("KV engine mount must be version 2 for patch support", 2);
    const method = flags.string("method");
    if (!["", "patch", "rw"].includes(method)) throw new Fail(`Unsupported method provided to -method flag: ${method}`, 2);
    const path = place.path("data");
    if (method === "rw") return printWritten(context, await readAndWrite(context, place, changes, removed), path, place);
    const cas = flags.given("cas") ? { cas: flags.number("cas") } : {};
    const json = { data: { ...changes, ...Object.fromEntries(removed.map((name) => [name, null])) }, options: cas };
    const work = place.client.json("PATCH", path, { json }).catch((error: unknown) => {
      const refused = error instanceof ApiError && (error.status === 403 || error.status === 405);
      if (method === "" && refused) return readAndWrite(context, place, changes, removed);
      throw error;
    });
    await printWritten(context, await context.attempt(`Error writing data to ${path}`, work), path, place);
  },
};

async function printVersion(context: Context, secret: Secret, path: string): Promise<void> {
  const data = (secret.data?.["data"] ?? null) as Fields | null;
  const field = context.flags.string("field");
  if (field !== "") {
    if (!data) throw new Fail(`No data found at ${path}`, 2);
    if (field === "data" && data["data"] === undefined) return printRaw(context, data);
    return printField(context, { data }, field);
  }
  printPath(context, "Secret Path", path);
  if (secret.data?.["metadata"]) context.print(`${titledTable("Metadata", dataRows(secret.data["metadata"] as Fields))}\n`);
  if (data) context.print(titledTable("Data", dataRows(data)));
  context.warnings(secret.warnings);
}

const get: Command = {
  synopsis: "Show a secret", usage: "[options] KEY",
  about: "Shows a secret, and in a store with versions also when it was written.\n\n    $ {vault} kv get -mount=secret foo\n\nOne field of an older version:\n\n    $ {vault} kv get -mount=secret -version=1 -field=bar foo",
  flags: [outputFlags(FIELD_FLAG, FORMAT_FLAG), kvFlags(flag("version", "int", "Number of the version. The newest is the default."))],
  async run(context) {
    context.expect(1, 1);
    const place = await locate(context, context.args[0]!);
    const path = place.path("data");
    const version = context.flags.number("version") ?? 0;
    const secret = await context.attempt(`Error reading ${path}`, place.client.read(path, place.versioned && version > 0 ? { version: String(version) } : {}));
    if (!secret) throw nothingAt(path);
    if (secret.wrap_info || (context.format !== "table" && context.flags.string("field") === "")) return printSecret(context, secret);
    if (place.versioned) return printVersion(context, secret, path);
    if (context.flags.string("field") !== "") return printField(context, secret, context.flags.string("field"));
    context.print(titledTable("Data", dataRows(secret.data)));
    context.warnings(secret.warnings);
  },
};

const list: Command = {
  synopsis: "List secrets", usage: "[options] PATH", about: "Lists the names below a path. Names that end with \"/\" are folders.\n\n    $ {vault} kv list -mount=secret my-app/",
  flags: [outputFlags(FORMAT_FLAG), kvFlags()],
  async run(context) {
    if (context.flags.string("mount") === "") context.expect(1, 1);
    else context.expect(0, 1);
    const place = await locate(context, context.args[0] ?? "");
    const path = place.path("metadata");
    await printList(context, await context.attempt(`Error listing ${path}`, place.client.list(path)), path);
  },
};

async function remove(context: Context, place: Place, path: string, versions: readonly string[]): Promise<void> {
  const work = versions.length > 0 && place.versioned ? place.client.json("PUT", place.path("delete"), { json: { versions } }) : place.client.json("DELETE", path);
  const secret = await context.attempt(`Error deleting ${path}`, work);
  if (secret) await printAnswer(context, secret);
  else done(context, `Success! Data deleted (if it existed) at: ${path}`);
}

const deleteSecret: Command = {
  synopsis: "Delete versions of a secret", usage: "[options] PATH",
  about: "Marks the newest version as deleted, or those named with -versions. In a store with versions `{vault} kv undelete` brings\nthem back, and `{vault} kv destroy` removes them for good.\n\n    $ {vault} kv delete -mount=secret -versions=1,2 foo",
  flags: [outputFlags(FIELD_FLAG, FORMAT_FLAG), kvFlags(VERSIONS_FLAG)],
  async run(context) {
    context.expect(1, 1);
    const place = await locate(context, context.args[0]!);
    await remove(context, place, place.path("data"), context.flags.list("versions"));
  },
};

/** `undelete` and `destroy` differ only in names. */
function versionCommand(name: "undelete" | "destroy", synopsis: string, about: string): Command {
  return {
    synopsis, usage: "[options] KEY", about: `${about}\n\n    $ {vault} kv ${name} -mount=secret -versions=3 foo`, flags: [outputFlags(FORMAT_FLAG), kvFlags(VERSIONS_FLAG)],
    async run(context) {
      context.expect(1, 1);
      const versions = context.flags.list("versions");
      if (versions.length === 0) throw new Fail(`No versions provided, use the "-versions" flag to specify the version to ${name}.`, 1);
      const place = await locate(context, context.args[0]!);
      if (!place.versioned) throw new Fail(`${name === "destroy" ? "Destroy" : "Undelete"} not supported on KV Version 1`, 1);
      const path = place.path(name);
      const secret = await context.attempt(`Error writing data to ${path}`, place.client.json("PUT", path, { json: { versions } }));
      if (secret) await printSecret(context, secret);
      else done(context, `Success! Data written to: ${path}`);
    },
  };
}

const rollback: Command = {
  synopsis: "Bring back an older version", usage: "[options] KEY", about: "Makes a new version with the data of an older one.\n\n    $ {vault} kv rollback -mount=secret -version=2 foo",
  flags: [outputFlags(FORMAT_FLAG), kvFlags(flag("version", "int", "Number of the version to bring back."))],
  async run(context) {
    context.expect(1, 1);
    const version = context.flags.number("version");
    if (version === undefined) throw new Fail("Version flag must be specified", 1);
    if (version <= 0) throw new Fail(`Invalid value ${version} for the version flag`, 1);
    const place = await locate(context, context.args[0]!);
    if (!place.versioned) throw new Fail("KV engine mount must be version 2 for rollback support", 2);
    const path = place.path("data");
    const current = await context.attempt(`Error doing pre-read at ${path}`, place.client.read(path));
    if (!current) throw nothingAt(path);
    const cas = Number(((current.data?.["metadata"] ?? {}) as Fields)["version"] ?? 0);
    const old = await context.attempt(`Error doing pre-read at ${path}`, place.client.read(path, { version: String(version) }));
    if (!old) throw nothingAt(path);
    if (!old.data?.["data"]) throw new Fail(`No data found at ${path}; the version may be deleted or destroyed`, 2);
    const secret = await context.attempt(`Error writing data to ${path}`, place.client.json("PUT", path, { json: { data: old.data["data"], options: { cas } } }));
    if (secret) await printSecret(context, secret);
  },
};

const enableVersioning: Command = {
  synopsis: "Turn on versions for a store", usage: "[options] KEY", about: "Changes a store of version 1 to version 2. The argument is where the store is mounted. While it converts, it can't be used.\n\n    $ {vault} kv enable-versioning secret",
  flags: [outputFlags(FORMAT_FLAG)],
  async run(context) {
    context.expect(1, 1);
    const path = withSlash(context.args[0]!.trim());
    const client = await context.client();
    await context.attempt(`Error tuning secrets engine ${path}`, client.json("POST", `sys/mounts/${cleanPath(path)}/tune`, { json: { default_lease_ttl: "", max_lease_ttl: "", force_no_cache: false, options: { version: "2" }, seal_wrap: null } }));
    done(context, `Success! Tuned the secrets engine at: ${path}`);
  },
};

async function metadataPlace(context: Context): Promise<Place> {
  context.expect(1, 1);
  const place = await locate(context, context.args[0]!);
  if (!place.versioned) throw new Fail("Metadata not supported on KV Version 1", 1);
  return place;
}

const metadataGet: Command = {
  synopsis: "Show the metadata of a secret", usage: "[options] KEY", about: "Shows the settings of a secret and all its versions, without the data.\n\n    $ {vault} kv metadata get -mount=secret foo",
  flags: [outputFlags(FORMAT_FLAG), kvFlags()],
  async run(context) {
    const place = await metadataPlace(context);
    const path = place.path("metadata");
    const secret = await context.attempt(`Error reading ${path}`, place.client.read(path));
    if (!secret) throw nothingAt(path);
    if (context.format !== "table" || secret.wrap_info) return printSecret(context, secret);
    const { versions, ...rest } = secret.data ?? {};
    if (versions === undefined || versions === null) throw new Fail(`No value found at ${path}`, 2);
    const all = versions as Record<string, Fields>;
    printPath(context, "Metadata Path", path);
    const parts = [titledTable("Metadata", dataRows(rest)), ...sortedKeys(all).sort((a, b) => Number(a) - Number(b)).map((version) => {
      const rows = sortedKeys(all[version]!).map((name) => {
        const value = all[version]![name];
        return [name, value !== null && typeof value === "object" ? toJson(value, false) : cell(name, value)];
      });
      return titledTable(`Version ${version}`, rows);
    })];
    context.print(parts.join("\n\n"));
    context.warnings(secret.warnings);
  },
};

const METADATA_FLAGS: readonly FlagSpec[] = [
  flag("cas-required", "maybe", "Every write must name the current version."), flag("custom-metadata", "pairs", "Data to keep next to the secret, in clear text."),
  flag("delete-version-after", "duration", "Delete every version after this time.", { initial: "-1ns" }), flag("max-versions", "int", "Number of versions to keep. 0 takes the setting of the store.", { initial: "-1" }),
];

function metadataSettings({ flags }: Context): Fields {
  const after = flags.duration("delete-version-after") ?? -1n;
  const max = flags.number("max-versions") ?? -1;
  return { ...(max >= 0 ? { max_versions: max } : {}), ...(after >= 0n ? { delete_version_after: durationText(after) } : {}), ...(flags.maybe("cas-required") === undefined ? {} : { cas_required: flags.maybe("cas-required") }) };
}

async function writeMetadata(context: Context, method: "PUT" | "PATCH", json: Fields): Promise<void> {
  const place = await metadataPlace(context);
  const path = place.path("metadata");
  const secret = await context.attempt(`Error writing data to ${path}`, place.client.json(method, path, { json }));
  if (secret) await printSecret(context, secret);
  else done(context, `Success! Data written to: ${path}`);
}

const metadataPut: Command = {
  synopsis: "Set the metadata of a secret", usage: "[options] KEY", about: "Sets how many versions are kept, when they are deleted and which data stands next to the secret. A secret that does not\nexist yet gets an entry without versions.\n\n    $ {vault} kv metadata put -mount=secret -max-versions=5 foo",
  flags: [outputFlags(FORMAT_FLAG), kvFlags(...METADATA_FLAGS)],
  async run(context) {
    const custom = context.flags.pairs("custom-metadata");
    await writeMetadata(context, "PUT", { ...metadataSettings(context), ...(Object.keys(custom).length > 0 ? { custom_metadata: custom } : {}) });
  },
};

const metadataPatch: Command = {
  synopsis: "Change some metadata of a secret", usage: "[options] KEY", about: "Changes only the settings that are named.\n\n    $ {vault} kv metadata patch -mount=secret -custom-metadata=owner=ops foo",
  flags: [outputFlags(FORMAT_FLAG), kvFlags(...METADATA_FLAGS, flag("remove-custom-metadata", "list", "Name of a value to remove."))],
  async run(context) {
    const removed = Object.fromEntries(context.flags.list("remove-custom-metadata").map((name) => [name, null]));
    await writeMetadata(context, "PATCH", { ...metadataSettings(context), custom_metadata: { ...context.flags.pairs("custom-metadata"), ...removed } });
  },
};

const metadataDelete: Command = {
  synopsis: "Delete a secret with all versions", usage: "[options] PATH", about: "Deletes all versions and the metadata for good. There is no way back.\n\n    $ {vault} kv metadata delete -mount=secret foo",
  flags: [kvFlags()],
  async run(context) {
    const place = await metadataPlace(context);
    const path = place.path("metadata");
    await context.attempt(`Error deleting ${path}`, place.client.json("DELETE", path));
    context.print(`Success! Data deleted (if it existed) at: ${path}`);
  },
};

const metadata: CommandGroup = {
  synopsis: "Work with the metadata of secrets", about: "Commands for what a store with versions keeps besides the data.\n\n    $ {vault} kv metadata get -mount=secret foo",
  commands: entries({ delete: metadataDelete, get: metadataGet, patch: metadataPatch, put: metadataPut }),
};

export const kv: CommandGroup = {
  synopsis: "Work with the key/value store",
  about: "Commands for the key/value store. They find out on their own which version of the store is mounted.\n\nStore a secret:\n\n    $ {vault} kv put -mount=secret foo bar=baz\n\nShow it:\n\n    $ {vault} kv get -mount=secret foo",
  commands: entries({
    delete: deleteSecret, destroy: versionCommand("destroy", "Remove versions for good", "Removes the data of versions for good. There is no way back."), "enable-versioning": enableVersioning, get, list, metadata, patch, put, rollback,
    undelete: versionCommand("undelete", "Bring back deleted versions", "Brings back versions that were deleted, but not destroyed."),
  }),
};
