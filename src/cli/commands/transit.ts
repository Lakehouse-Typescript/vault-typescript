import { createCipheriv, publicEncrypt, randomBytes } from "node:crypto";
import { open, readFile } from "node:fs/promises";
import { commandFlags, entries, type CommandGroup, type Context } from "../command.ts";
import { Fail, reason } from "../fail.ts";
import { flag } from "../flags.ts";
import { fileProblem, type CliClient } from "../http.ts";
import { readPairs } from "../input.ts";
import { toText } from "../values.ts";

/** Decodes base64 and tells where a text stops to be some. Line breaks do not count. */
export function decodeBase64(text: string): Buffer {
  const problem = (at: number): Error => new Error(`illegal base64 data at input byte ${at}`);
  const end = /^[A-Za-z\d+/\r\n]*/.exec(text)![0].length;
  const digits = text.slice(0, end).replace(/[\r\n]/g, "").length;
  const padding = /^(?:[\r\n]*=){0,2}[\r\n]*/.exec(text.slice(end))![0];
  const signs = padding.replace(/[\r\n]/g, "").length;
  if (end + padding.length < text.length) throw problem(signs > 0 && (digits + signs) % 4 !== 0 ? end : end + (digits % 4 === 0 ? 0 : padding.length));
  if ((digits + signs) % 4 !== 0) throw problem(signs > 0 ? text.length : digits - (digits % 4));
  if (signs > 0 && digits % 4 === 0) throw problem(end);
  return Buffer.from(text, "base64");
}

async function readKey(argument: string): Promise<Buffer> {
  let text = argument;
  if (argument.startsWith("@")) {
    const path = argument.slice(1);
    text = await readFile(path, "utf8").catch((error: unknown) => {
      throw new Fail(`error reading key material file: ${fileProblem("open", path, error)}`, 1);
    });
  }
  try {
    return decodeBase64(text);
  } catch (error) {
    throw new Fail(`error base64 decoding source key material: ${reason(error)}`, 1);
  }
}

const HASHES: Record<string, string> = { SHA1: "sha1", SHA224: "sha224", SHA256: "sha256", SHA384: "sha384", SHA512: "sha512" };

/** Encrypts a key with a fresh AES key (RFC 5649), and that one with the public key of the server. */
export function wrapKey(key: Uint8Array, publicKey: string, hash: string): string {
  const fresh = randomBytes(32);
  try {
    const cipher = createCipheriv("id-aes256-wrap-pad", fresh, Buffer.from("a65959a6", "hex"));
    const wrapped = Buffer.concat([cipher.update(key), cipher.final()]);
    return Buffer.concat([publicEncrypt({ key: publicKey, oaepHash: hash }, fresh), wrapped]).toString("base64");
  } finally {
    fresh.fill(0);
  }
}

interface Target {
  readonly pattern: RegExp;
  readonly wrong: string;
}

const TRANSIT: Target = { pattern: /^(.+)\/keys\/([^/]+)$/, wrong: "expected transit path and key name in the form :path:/keys/:name:" };
const TRANSFORM: Target = { pattern: /^(.+)\/transformations\/(?:fpe|tokenization)\/([^/]+)$/, wrong: "expected transform path and key name in the form :path:/transformations/fpe|tokenization/:name:" };

async function importKey(context: Context, target: Target, action: "import" | "import_version"): Promise<void> {
  const { args, io } = context;
  if (args.length < 2) throw new Fail(`Incorrect argument count (expected 2+, got ${args.length}). Wanted PATH to import into and KEY material.`, 1);
  const [path, material, ...rest] = args as [string, string, ...string[]];
  const mount = target.pattern.exec(path)?.[1];
  if (mount === undefined || path.startsWith("/")) throw new Fail(target.wrong, 1);
  const key = await readKey(material);
  const client = await context.client();
  context.print("Retrieving wrapping key.");
  const publicKey = toText((await context.attempt("failed to fetch wrapping key: error fetching wrapping key", client.read(`${mount}/wrapping_key`), 3))?.data?.["public_key"] ?? "");
  if (publicKey === "") throw new Fail(`failed to fetch wrapping key: no mount found at ${mount}: <nil>`, 3);
  context.print("Wrapping source key with ephemeral key.");
  if (key.length < 2) throw new Fail("failure wrapping source key: the key is too short", 2);
  context.print("Encrypting ephemeral key with wrapping key.");
  const fields = (await readPairs(rest, io, "Failed to parse extra K=V data")) ?? {};
  const ciphertext = wrapKey(key, publicKey, HASHES[toText(fields["hash_function"] ?? "SHA256").toUpperCase()] ?? "sha256");
  key.fill(0);
  context.print("Submitting wrapped key.");
  try {
    await client.json("PUT", `${path}/${action}`, { json: { ...fields, ciphertext } });
  } catch (error) {
    throw new Fail(`failed to call import:${reason(error)}`, 3);
  }
  context.print("Success!");
}

const KEY_NOTE = "KEY is the key in base64, or @file with such a text. Keep in mind that arguments can end up in the history of the shell. The\nkey leaves this machine only encrypted: a fresh AES key wraps it, and the public key of the mount wraps the AES key.";

function importCommands(target: Target, example: string, more: string): CommandGroup["commands"] {
  return entries({
    import: { synopsis: "Bring your own key", usage: "[options] PATH KEY [K=V...]", about: `Creates a key from one that exists already.\n\n    $ {vault} ${example}\n\n${KEY_NOTE}\n\n${more}`, run: (context) => importKey(context, target, "import") },
    "import-version": { synopsis: "Bring your own key as a new version", usage: "[options] PATH KEY [K=V...]", about: `Adds a version to a key that was imported before.\n\n    $ {vault} ${example.replace("import ", "import-version ").replace(/ type=.*| template=.*/, "")}\n\n${KEY_NOTE}`, run: (context) => importKey(context, target, "import_version") },
  });
}

function keyPath(context: Context): RegExpExecArray {
  const found = TRANSIT.pattern.exec(context.args[0]!);
  if (!found) throw new Fail(`could not parse transit path and key: ${TRANSIT.wrong}`, 1);
  return found;
}

async function knowKey(client: CliClient, context: Context, path: string): Promise<void> {
  const key = await context.attempt("could not initialize transit key provider", client.read(path));
  if (!key?.data) throw new Fail("could not initialize transit key provider: key not found", 2);
}

/** Looks whether a file starts like one of these files. "-" is standard input. */
async function readMagic(context: Context, path: string): Promise<void> {
  let start: Buffer;
  if (path === "-") start = await context.io.readStdin();
  else {
    const file = await open(path).catch((error: unknown) => {
      throw new Fail(fileProblem("open", path, error), 2);
    });
    try {
      const { buffer, bytesRead } = await file.read(Buffer.alloc(4), 0, 4, 0);
      start = buffer.subarray(0, bytesRead);
    } finally {
      await file.close();
    }
  }
  if (start.length === 0) throw new Fail("error reading magic value: EOF", 3);
  throw new Fail("invalid envelope encryption magic value", 3);
}

const NOT_HERE = "Files that were encrypted this way belong to the Enterprise edition of the server. This command knows neither their format\nnor how to write them. It exists to give the same answers for other servers.";
const ENVELOPE_FLAGS = [commandFlags(
  flag("aad", "string", "More data for the authentication tag, in base64 or as @file."), flag("context", "string", "Context for a derived key, in base64."), flag("key-bits", "int", "Size of the AES key."), flag("metadata", "string", "JSON to keep in the header, in base64 or as @file."),
  flag("mime-type", "string", "Type of the content."), flag("omit-key-data", "bool", "Keep the path of the key out of the header."), flag("output", "string", "File to write to, - for standard output.", { aliases: ["o"] }), flag("quiet", "bool", "Say nothing.", { aliases: ["q"] }),
  flag("suffix", "string", "Ending of encrypted files.", { aliases: ["s"] }), flag("time-window-keys-per-day", "int", "Number of data keys per day."),
)];

const envelope: CommandGroup = {
  synopsis: "Encrypt files with a key of their own", about: `Encrypts files on this machine, with a data key that the server encrypts.\n\n${NOT_HERE}`,
  commands: entries({
    encrypt: {
      synopsis: "Encrypt files", usage: "[options] KEY-PATH [FILE...]", about: `Encrypts files with a data key.\n\n${NOT_HERE}`, flags: ENVELOPE_FLAGS,
      async run(context) {
        if (context.args.length < 1) throw new Fail("Incorrect argument count (expected 2+, got 0). Wanted transit key path (:mount:/keys/:key_name:)", 1);
        const [path, mount, name] = keyPath(context) as unknown as [string, string, string];
        const client = await context.client();
        await knowKey(client, context, path);
        for (const file of context.args.slice(1)) {
          if (file !== "-") await open(file).then((handle) => handle.close(), (error: unknown) => { throw new Fail(fileProblem("open", file, error), 2); });
          await context.attempt("error processing stream: error getting key pair", client.json("PUT", `${mount}/datakeys/plaintext/${name}`, { json: { count: 1, key_version: 0 } }), 5);
          throw new Fail("This command cannot write encrypted files", 5);
        }
      },
    },
    decrypt: {
      synopsis: "Decrypt files", usage: "[options] KEY-PATH [FILE...]", about: `Decrypts files.\n\n${NOT_HERE}`, flags: ENVELOPE_FLAGS,
      async run(context) {
        if (context.args.length < 1) throw new Fail("Incorrect argument count (expected 1+, got 0). Wanted transit key path (:mount:/keys/:key_name:)", 1);
        const [path] = keyPath(context);
        await knowKey(await context.client(), context, path);
        for (const file of context.args.slice(1)) await readMagic(context, file);
      },
    },
    header: {
      synopsis: "Show the header of an encrypted file", usage: "FILE...", about: `Shows what the header of an encrypted file says.\n\n${NOT_HERE}`, local: true,
      async run(context) {
        if (context.args.length < 1) throw new Fail("Incorrect argument count (expected 1+ files/streams, got 0)", 1);
        for (const file of context.args) await readMagic(context, file);
      },
    },
  }),
};

export const transit: CommandGroup = {
  synopsis: "Work with the transit engine", about: "Brings own keys into the transit engine.\n\n    $ {vault} transit import transit/keys/own @key.b64 type=rsa-2048",
  commands: { ...importCommands(TRANSIT, "transit import transit/keys/own @key.b64 type=rsa-2048", "What follows KEY goes to the server, for example type=aes256-gcm96, exportable=true or allow_rotation=true."), ...entries({ envelope }) },
};

export const transform: CommandGroup = {
  synopsis: "Work with the transform engine", about: "Brings own keys into the transform engine, which is part of the Enterprise edition of the server.\n\n    $ {vault} transform import transform/transformations/fpe/own @key.b64 template=identifier",
  commands: importCommands(TRANSFORM, "transform import transform/transformations/fpe/own @key.b64 template=identifier", "What follows KEY goes to the server, for example template=NAME or allowed_roles=ROLE."),
};
