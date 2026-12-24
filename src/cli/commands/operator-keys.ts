import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { commandFlags, FORMAT_FLAG, outputFlags, type Command, type Context } from "../command.ts";
import { Fail, reason } from "../fail.ts";
import { flag, type FlagGroup } from "../flags.ts";
import { fileProblem, type CliClient, type Fields } from "../http.ts";
import { printRaw, printStructured, printTable } from "../output.ts";
import { table, wrap } from "../table.ts";
import { ordered, pick, toText } from "../values.ts";
import { printState, readLeader } from "./status.ts";

const NEW_ROOT = "sys/generate-root";

function titled(title: string, group: FlagGroup): FlagGroup {
  return { ...group, title };
}

/** Public keys from files, in base64 as the server wants them. Armored, binary and base64 files all work. */
async function readKeys(name: string, files: readonly string[]): Promise<string[] | null> {
  const keys: string[] = [];
  for (const file of files) {
    const fail = (why: string): Fail => new Fail(`invalid value ${JSON.stringify(files.join(","))} for flag -${name}: ${why}`, 1);
    if (file.startsWith("keybase:")) throw fail("names of keybase.io are not supported; save the key to a file and give its path");
    const path = file.replace(/^@/, "");
    const bytes = await readFile(path).catch((error: unknown) => {
      throw fail(fileProblem("open", path, error));
    });
    const text = bytes.toString("latin1");
    const armor = /-----BEGIN PGP PUBLIC KEY BLOCK-----[^\n]*\n(?:[^\n]*:[^\n]*\n)*\s*([\s\S]*?)(?:\n=[\w+/=]{4})?\s*-----END/.exec(text);
    if (armor) keys.push(Buffer.from(armor[1]!, "base64").toString("base64"));
    else if (/^[A-Za-z0-9+/\s]+=*\s*$/.test(text) && text.replace(/\s/g, "").length % 4 === 0) keys.push(text.replace(/\s/g, ""));
    else keys.push(bytes.toString("base64"));
  }
  return keys.length === 0 ? null : keys;
}

/** A key from the arguments, from standard input ("-") or typed on the terminal. */
async function readShare(context: Context, given: string | undefined, prompt: { nonce?: string; what: string }): Promise<string> {
  if (given === "-") return (await context.io.readStdin()).toString("utf8").trim();
  if (given !== undefined && given !== "") return given.trim();
  if (prompt.nonce !== undefined) context.print(`Operation nonce: ${prompt.nonce}`);
  try {
    return (await context.io.readHidden("Unseal Key (will be hidden): ", "out")).trim();
  } catch (error) {
    throw new Fail(wrap(`An error occurred attempting to ask for ${prompt.what}. The raw error message is shown below, but usually this is because you attempted to pipe a value into the command or you are executing outside of a terminal (tty). If you want to pipe the value, pass "-" as the argument to read from stdin. The raw error was: ${reason(error)}`, 78), 1);
  }
}

export const init: Command = {
  synopsis: "Set up a new server", usage: "[options]",
  about: "Sets up a server that has no data yet. It makes the root key, splits it into shares and prints those together with the\nfirst root token. They are shown only once.\n\n    $ {vault} operator init\n\nEncrypt the shares for their owners:\n\n    $ {vault} operator init -key-shares=3 -key-threshold=2 -pgp-keys=\"a.asc,b.asc,c.asc\"\n\nThe exit code of -status is 0 when the server is set up, 1 after an error and 2 when it is not set up.",
  flags: [
    outputFlags(FORMAT_FLAG),
    titled("Common Options", commandFlags(
      flag("key-shares", "int", "Number of shares to split the root key into. 5 when nothing is said.", { aliases: ["n"] }), flag("key-threshold", "int", "Number of shares that unseal the server. 3 when nothing is said.", { aliases: ["t"] }),
      flag("pgp-keys", "list", "Files with public PGP keys, one for each share."), flag("root-token-pgp-key", "string", "File with a public PGP key for the root token."), flag("status", "bool", "Only tell whether the server is set up."),
      flag("stored-shares", "int", "Has no effect.", { initial: "-1", hidden: true }), flag("consul-auto", "bool", "Not supported.", { hidden: true }), flag("consul-service", "string", "Not supported.", { initial: "vault", hidden: true }),
    )),
    titled("Auto Unseal Options", commandFlags(
      flag("recovery-pgp-keys", "list", "Files with public PGP keys, one for each recovery share."), flag("recovery-shares", "int", "Number of shares to split the recovery key into."), flag("recovery-threshold", "int", "Number of recovery shares that are needed."),
    )),
  ],
  async run(context) {
    context.expect(0, 0);
    const { flags } = context;
    if (flags.bool("consul-auto")) throw new Fail("Finding servers through Consul is not supported. Give the address with -address.", 1);
    const pgp = await readKeys("pgp-keys", flags.list("pgp-keys"));
    const recoveryPgp = await readKeys("recovery-pgp-keys", flags.list("recovery-pgp-keys"));
    const root = await readKeys("root-token-pgp-key", flags.string("root-token-pgp-key") === "" ? [] : [flags.string("root-token-pgp-key")]);
    if ((flags.number("stored-shares") ?? -1) !== -1) context.warn("-stored-shares has no effect and will be removed in Vault 1.3.\n");
    const client = await context.client();
    const seal = (await context.attempt("Error checking seal status", client.json("GET", "sys/seal-status"))) ?? {};
    if (flags.bool("status")) return initStatus(context, client);
    const auto = seal["recovery_seal"] === true;
    const [shares, threshold] = [flags.number("key-shares") || 0, flags.number("key-threshold") || 0];
    const [recoveryShares, recoveryThreshold] = [flags.number("recovery-shares") || 0, flags.number("recovery-threshold") || 0];
    const body = ordered({
      secret_shares: auto ? shares : shares || 5, secret_threshold: auto ? threshold : threshold || 3, stored_shares: 0, pgp_keys: pgp, recovery_shares: auto ? recoveryShares || 5 : recoveryShares,
      recovery_threshold: auto ? recoveryThreshold || 3 : recoveryThreshold, recovery_pgp_keys: recoveryPgp, root_token_pgp_key: root?.[0] ?? "",
    });
    const answer = (await context.attempt("Error initializing", client.json("PUT", "sys/init", { json: body }))) ?? {};
    await printNewKeys(context, answer, { shares: shares || 5, threshold: threshold || 3, recoveryShares: recoveryShares || 5, recoveryThreshold: recoveryThreshold || 3, auto });
    return 0;
  },
};

async function initStatus(context: Context, client: CliClient): Promise<number> {
  const state = (await context.attempt("Error checking init status", client.json("GET", "sys/init"), 1)) ?? {};
  const ready = state["initialized"] === true;
  if (context.format !== "table") await printStructured(context, { Initialized: ready });
  else context.print(ready ? "Vault is initialized" : "Vault is not initialized");
  return ready ? 0 : 2;
}

interface NewKeys {
  readonly shares: number;
  readonly threshold: number;
  readonly recoveryShares: number;
  readonly recoveryThreshold: number;
  readonly auto: boolean;
}

async function printNewKeys(context: Context, answer: Fields, about: NewKeys): Promise<void> {
  const list = (name: string): string[] => (answer[name] ?? []) as string[];
  const keys = list("keys_base64");
  const recovery = list("recovery_keys_base64");
  if (context.format !== "table") {
    return printStructured(context, ordered({
      unseal_keys_b64: keys, unseal_keys_hex: list("keys"), unseal_shares: about.auto ? 1 : about.shares, unseal_threshold: about.auto ? 1 : about.threshold, recovery_keys_b64: recovery, recovery_keys_hex: list("recovery_keys"),
      recovery_keys_shares: about.auto ? about.recoveryShares : 0, recovery_keys_threshold: about.auto ? about.recoveryThreshold : 0, root_token: answer["root_token"],
    }));
  }
  for (const [i, key] of keys.entries()) context.print(`Unseal Key ${i + 1}: ${key}`);
  for (const [i, key] of recovery.entries()) context.print(`Recovery Key ${i + 1}: ${key}`);
  context.print(`\nInitial Root Token: ${toText(answer["root_token"])}`);
  if (keys.length === 0) context.print("\nSuccess! Vault is initialized");
  else {
    context.print(`\n${wrap(`Vault initialized with ${about.shares} key shares and a key threshold of ${about.threshold}. Please securely distribute the key shares printed above. When the Vault is re-sealed, restarted, or stopped, you must supply at least ${about.threshold} of these keys to unseal it before it can start servicing requests.`, 78)}`);
    context.print(`\n${wrap(`Vault does not store the generated root key. Without at least ${about.threshold} keys to reconstruct the root key, Vault will remain permanently sealed!`, 78)}`);
    context.print(`\n${wrap(`It is possible to generate new unseal keys, provided you have a quorum of existing unseal keys shares. See "vault operator rekey" for more information.`, 78).replace('"vault ', `"${context.program} `)}`);
  }
  if (recovery.length > 0) context.print(`\n${wrap(`Recovery key initialized with ${about.recoveryShares} key shares and a key threshold of ${about.recoveryThreshold}. Please securely distribute the key shares printed above.`, 78)}`);
}

export const unseal: Command = {
  synopsis: "Give a key share to a sealed server", usage: "[options] [KEY]",
  about: "Gives one share of the root key to a sealed server. When enough shares are there, it starts to work. Without an argument\nthe share is asked for and not shown, which also keeps it out of the history of the shell.\n\n    $ {vault} operator unseal",
  flags: [outputFlags(FORMAT_FLAG), commandFlags(flag("migrate", "bool", "The share belongs to a move to another seal."), flag("reset", "bool", "Forget the shares that were given so far."))],
  async run(context) {
    context.expect(0, 1, "1");
    const client = await context.client();
    const show = async (state: Fields): Promise<void> => {
      const leader = await readLeader(context, client, 1);
      await printState(context, state, leader);
    };
    if (context.flags.bool("reset")) return show((await context.attempt("Error resetting unseal process", client.json("PUT", "sys/unseal", { json: { reset: true } }))) ?? {});
    let key = context.args[0]?.trim() ?? "";
    if (key === "") {
      try {
        key = (await context.io.readHidden("Unseal Key (will be hidden): ", "out")).trim();
      } catch (error) {
        throw new Fail(`An error occurred attempting to ask for an unseal key. The raw error message\nis shown below, but usually this is because you attempted to pipe a value\ninto the unseal command or you are executing outside of a terminal (tty). You\nshould run the unseal command from a terminal for maximum security. If this\nis not an option, the unseal key can be provided as the first argument to the\nunseal command. The raw error was:  ${reason(error)}`, 1);
      }
    }
    await show((await context.attempt("Error unsealing", client.json("PUT", "sys/unseal", { json: { key, reset: false, migrate: context.flags.bool("migrate") } }))) ?? {});
  },
};

/** Paths of the kinds of token that `generate-root` can make. */
function rootPath(context: Context): string {
  if (context.flags.bool("dr-token")) return "sys/replication/dr/secondary/generate-operation-token";
  return context.flags.bool("recovery-token") ? "sys/generate-recovery-token" : NEW_ROOT;
}

const ROOT_FIELDS = ["nonce", "started", "progress", "required", "complete", "encoded_token", "encoded_root_token", "pgp_fingerprint", "otp", "otp_length"];

async function printRootState(context: Context, state: Fields): Promise<void> {
  if (context.format !== "table") return printStructured(context, pick({ encoded_token: "", encoded_root_token: "", pgp_fingerprint: "", otp: "", otp_length: 0, ...state }, ROOT_FIELDS));
  const optional = (name: string, title: string): string[][] => (state[name] ? [[title, toText(state[name])]] : []);
  context.print(table([
    ["Nonce", toText(state["nonce"])], ["Started", toText(state["started"])], ["Progress", `${toText(state["progress"])}/${toText(state["required"])}`], ["Complete", toText(state["complete"])], ...optional("pgp_fingerprint", "PGP Fingerprint"),
    ...(state["encoded_token"] ? [["Encoded Token", toText(state["encoded_token"])]] : optional("encoded_root_token", "Root Token")), ...optional("otp", "OTP"), ...(optional("otp_length", "OTP Length")),
  ]));
}

/** The token was combined with the one-time password bit by bit. */
export function decodeToken(encoded: string, otp: string): string {
  const bytes = Buffer.from(encoded, "base64");
  const pad = Buffer.from(otp);
  if (bytes.length !== pad.length) throw new Error(`error xoring token: length of byte slices is not equivalent: ${bytes.length} != ${pad.length}`);
  return Buffer.from(bytes.map((byte, i) => byte ^ pad[i]!)).toString("utf8");
}

const LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

function randomText(length: number): string {
  let text = "";
  while (text.length < length) {
    for (const byte of randomBytes(length)) if (byte < 248 && text.length < length) text += LETTERS[byte % 62];
  }
  return text;
}

async function decode(context: Context, client: CliClient, path: string): Promise<void> {
  const otp = context.flags.string("otp");
  if (otp === "") throw new Fail("Missing otp: use -otp to supply it", 1);
  await context.attempt("Error getting root generation status", client.json("GET", `${path}/attempt`, { always: true }));
  let token: string;
  try {
    token = decodeToken(context.flags.string("decode"), otp);
  } catch (error) {
    throw new Fail(`Error decoding root token: ${reason(error)}`, 1);
  }
  if (context.format === "table") await printRaw(context, token);
  else await printStructured(context, { token });
}

async function giveShare(context: Context, client: CliClient, path: string): Promise<void> {
  const state = (await context.attempt("Error getting root generation status", client.json("GET", `${path}/attempt`))) ?? {};
  if (state["started"] !== true) throw new Fail(`No root generation is in progress. Start a root generation by running "${context.program}\noperator generate-root -init".\nIf starting root generation using the OTP method and generating your own OTP,\nthe length of the OTP string needs to be ${toText(state["otp_length"])} characters in length.`, 1);
  const nonce = context.flags.string("nonce");
  const given = context.args[0];
  if (nonce === "" && given !== undefined) throw new Fail("Missing nonce value: specify it via the -nonce flag", 1);
  const key = await readShare(context, given, { nonce: toText(state["nonce"]), what: "the unseal key" });
  const answer = await context.attempt("Error posting unseal key", client.json("PUT", `${path}/update`, { json: { key, nonce: nonce || state["nonce"] } }));
  await printRootState(context, answer ?? {});
}

export const generateRoot: Command = {
  synopsis: "Make a new root token from key shares", usage: "[options] -init [-otp=...] [-pgp-key=...]\n       {vault} operator generate-root [options] [-nonce=... KEY]\n       {vault} operator generate-root [options] -decode=... -otp=...",
  about: "Makes a root token when enough owners of key shares agree. The token comes back encoded with a one-time password or\nencrypted with a PGP key, so that nobody else can read it.\n\nBegin, which shows the password:\n\n    $ {vault} operator generate-root -init\n\nThen every owner gives a share:\n\n    $ {vault} operator generate-root\n\nThe last one gets the encoded token. Decode it:\n\n    $ {vault} operator generate-root -decode=ENCODED -otp=PASSWORD",
  flags: [outputFlags(FORMAT_FLAG), commandFlags(
    flag("cancel", "bool", "Stop a generation and forget its shares."), flag("decode", "string", "Decode this token. Needs -otp."), flag("dr-token", "bool", "Make a token for a secondary cluster instead."), flag("generate-otp", "bool", "Print a password that fits and do nothing else."),
    flag("init", "bool", "Begin a generation."), flag("nonce", "string", "Nonce that -init has shown. Needed when the share is an argument."), flag("otp", "string", "One-time password. The server makes one when it is missing."),
    flag("pgp-key", "string", "File with a public PGP key for the token."), flag("recovery-token", "bool", "Make a token for a server in recovery mode instead."), flag("status", "bool", "Show how far a generation is."),
  )],
  async run(context) {
    context.expect(0, 1, "0-1");
    const { flags } = context;
    if (flags.bool("dr-token") && flags.bool("recovery-token")) throw new Fail("Both -recovery-token and -dr-token flags are set", 1);
    const pgp = await readKeys("pgp-key", flags.string("pgp-key") === "" ? [] : [flags.string("pgp-key")]);
    const client = await context.client();
    const path = rootPath(context);
    if (flags.bool("generate-otp")) {
      const state = (await context.attempt("Error getting root generation status", client.json("GET", `${path}/attempt`))) ?? {};
      const length = Number(state["otp_length"] ?? 0) || 28;
      const otp = randomText(length);
      return context.format === "table" ? printRaw(context, otp) : printStructured(context, ordered({ otp, otp_length: length }));
    }
    if (flags.string("decode") !== "") return decode(context, client, path);
    if (flags.bool("cancel")) {
      await context.attempt("Error canceling root token generation", client.json("DELETE", `${path}/attempt`));
      return context.print("Success! Root token generation canceled (if it was started)");
    }
    if (flags.bool("init")) {
      const state = (await context.attempt("Error initializing root generation", client.json("PUT", `${path}/attempt`, { json: { otp: flags.string("otp"), pgp_key: pgp?.[0] ?? "" } }))) ?? {};
      if (!pgp && state["otp"] && context.format === "table") context.warn("A One-Time-Password has been generated for you and is shown in the OTP field.\nYou will need this value to decode the resulting root token, so keep it safe.");
      return printRootState(context, state);
    }
    if (flags.bool("status")) return printRootState(context, (await context.attempt("Error getting root generation status", client.json("GET", `${path}/attempt`))) ?? {});
    await giveShare(context, client, path);
  },
};

const REKEY_FIELDS = ["nonce", "started", "t", "n", "progress", "required", "pgp_fingerprints", "backup", "verification_required", "verification_nonce"];
const VERIFY_FIELDS = ["nonce", "started", "t", "n", "progress"];

async function printRekeyState(context: Context, state: Fields, verify: boolean): Promise<void> {
  if (context.format !== "table") return printStructured(context, pick({ nonce: "", pgp_fingerprints: null, backup: false, verification_nonce: "", ...state }, verify ? VERIFY_FIELDS : REKEY_FIELDS));
  const text = (name: string): string => toText(state[name] ?? "");
  const count = (required: string): string => `${text("progress")}/${text(required)}`;
  if (verify) return printTable(context, ["Key", "Value"], [["Started", text("started")], ["New Shares", text("n")], ["New Threshold", text("t")], ["Verification Nonce", text("nonce")], ["Verification Progress", count("t")]]);
  await printTable(context, ["Key", "Value"], [
    ["Nonce", text("nonce")], ["Started", text("started")], ...(state["started"] === true ? [["Rekey Progress", count("required")], ["New Shares", text("n")], ["New Threshold", text("t")], ["Verification Required", text("verification_required")]] : []),
    ...(state["verification_nonce"] ? [["Verification Nonce", text("verification_nonce")]] : []), ...(Array.isArray(state["pgp_fingerprints"]) && state["pgp_fingerprints"].length > 0 ? [["PGP Fingerprints", toText(state["pgp_fingerprints"])], ["Backup", text("backup")]] : []),
  ]);
}

const LOST_KEYS = "WARNING! If you lose the keys after they are returned, there is no recovery.\nConsider canceling this operation and re-initializing with the -pgp-keys flag\nto protect the returned unseal keys along with -backup to allow recovery of\nthe encrypted keys in case of emergency. You can delete the stored keys later\nusing the -delete flag.";

async function printRekeyed(context: Context, answer: Fields, recovery: boolean): Promise<void> {
  if (context.format !== "table") return printStructured(context, pick({ pgp_fingerprints: null, backup: false, verification_required: false, ...answer }, ["nonce", "complete", "keys", "keys_base64", "pgp_fingerprints", "backup", "verification_required", "verification_nonce?"]));
  const keys = (answer["keys_base64"] ?? []) as string[];
  const prints = (answer["pgp_fingerprints"] ?? []) as string[];
  context.print("");
  for (const [i, key] of keys.entries()) context.print(`Key ${i + 1}${prints[i] ? ` fingerprint: ${prints[i]}; value` : ""}: ${key}`);
  context.print(`\nOperation nonce: ${toText(answer["nonce"])}`);
  if (answer["backup"] === true) context.print(`\n${wrap("The encrypted unseal keys are backed up to \"core/unseal-keys-backup\" in the storage backend. Remove these keys at any time using \"" + context.program + " operator rekey -backup-delete\". Vault does not automatically remove these keys.", 78)}`);
  const { shares, threshold } = { shares: keys.length, threshold: Number(answer["t"] ?? 0) };
  const unsealing = recovery ? "" : ` When Vault is re-sealed, restarted, or stopped, you must supply at least ${threshold} of these keys to unseal it before it can start servicing requests.`;
  if (answer["verification_required"] === true) {
    context.print(`\n${wrap(`Vault has created a new ${recovery ? "recovery" : "unseal"} key, split into ${shares} key shares and a key threshold of ${threshold}. These will not be active until after verification is complete. Please securely distribute the key shares printed above.${unsealing}`, 78)}`);
    context.warn(`\n${wrap(`Again, these key shares are _not_ valid until verification is performed. Do not lose or discard your current key shares until after verification is complete or you will be unable to ${recovery ? "authenticate with Vault" : "unseal Vault"}. If you cancel the rekey process or seal Vault before verification is complete the new shares will be discarded and the current shares will remain valid.`, 78)}`);
    context.warn(`\nThe current verification status, including initial nonce, is shown below.\n`);
    return printRekeyState(context, (await (await context.client()).json("GET", `${recovery ? "sys/rekey-recovery-key" : "sys/rekey"}/verify`)) ?? {}, true);
  }
  context.print(`\n${wrap(`Vault ${recovery ? "recovery" : "unseal"} keys rekeyed with ${shares} key shares and a key threshold of ${threshold}. Please securely distribute the key shares printed above.${unsealing}`, 78)}`);
}

async function rekeyShare(context: Context, client: CliClient, base: string, recovery: boolean): Promise<void> {
  const verify = context.flags.bool("verify");
  const path = `${base}/${verify ? "verify" : "init"}`;
  const state = (await context.attempt("Error getting rekey status", client.json("GET", path))) ?? {};
  if (state["started"] !== true) throw new Fail(`No rekey is in progress. Start a rekey process by running "${context.program} operator\nrekey -init".`, 1);
  const nonce = context.flags.string("nonce");
  const given = context.args[0];
  if (nonce === "" && given !== undefined) throw new Fail("Missing nonce value: specify it via the -nonce flag", 1);
  const key = await readShare(context, given, { nonce: toText(state["nonce"]), what: "the unseal key" });
  const answer = (await context.attempt("Error posting unseal key", client.json("PUT", `${base}/${verify ? "verify" : "update"}`, { json: { key, nonce: nonce || state["nonce"] } }))) ?? {};
  if (answer["complete"] !== true) return printRekeyState(context, (await context.attempt("Error getting rekey status", client.json("GET", path))) ?? {}, verify);
  if (!verify) return printRekeyed(context, { t: state["t"], ...answer }, recovery);
  if (context.format !== "table") return printStructured(context, pick(answer, ["nonce", "complete"]));
  context.print("Rekey verification successful. The rekey operation is complete and the new\nkeys are now active.");
}

export const rekey: Command = {
  synopsis: "Make new key shares", usage: "[options] [KEY]",
  about: "Splits the root key anew, for example after an owner of a share has left. Enough owners of the old shares must agree.\n\nBegin:\n\n    $ {vault} operator rekey -init -key-shares=15 -key-threshold=9\n\nThen every owner gives an old share. The last one gets the new shares:\n\n    $ {vault} operator rekey",
  flags: [
    outputFlags(FORMAT_FLAG),
    titled("Common Options", commandFlags(
      flag("cancel", "bool", "Stop a rekey and forget its shares."), flag("init", "bool", "Begin a rekey."), flag("key-shares", "int", "Number of new shares.", { initial: "5", aliases: ["n"] }), flag("key-threshold", "int", "Number of new shares that are needed.", { initial: "3", aliases: ["t"] }),
      flag("nonce", "string", "Nonce that -init has shown. Needed when the share is an argument."), flag("pgp-keys", "list", "Files with public PGP keys, one for each new share."), flag("status", "bool", "Show how far a rekey is."),
      flag("target", "string", "What to split anew: \"barrier\" for the unseal key, \"recovery\" for the recovery key.", { initial: "barrier" }), flag("verify", "bool", "With -init: the new shares have to be given once before they count. Without: give a new share."),
    )),
    titled("Backup Options", commandFlags(
      flag("backup", "bool", "Keep a copy of the encrypted shares on the server. Needs -pgp-keys."), flag("backup-delete", "bool", "Delete that copy."), flag("backup-retrieve", "bool", "Show that copy."),
    )),
  ],
  async run(context) {
    context.expect(0, 1, "0-1");
    const { flags } = context;
    const pgp = await readKeys("pgp-keys", flags.list("pgp-keys"));
    const target = flags.string("target").toLowerCase().trim();
    if (!["barrier", "recovery", "hsm"].includes(target)) throw new Fail(`Unknown target: ${flags.string("target")}`, 1);
    const recovery = target !== "barrier";
    const base = recovery ? "sys/rekey-recovery-key" : "sys/rekey";
    const backup = recovery ? "sys/rekey/recovery-key-backup" : "sys/rekey/backup";
    const verify = flags.bool("verify");
    const client = await context.client();
    if (flags.bool("backup-delete")) {
      await context.attempt("Error deleting rekey stored keys", client.json("DELETE", backup));
      return context.print("Success! Delete stored keys (if they existed)");
    }
    if (flags.bool("backup-retrieve")) {
      const secret = await context.attempt("Error retrieving rekey stored keys", client.json("GET", backup));
      const { printSecret } = await import("../output.ts");
      const { keys = {}, keys_base64: base64 = {}, nonce = "" } = { ...secret, ...secret?.data } as Fields;
      return printSecret(context, { data: { Keys: keys, KeysB64: base64, Nonce: nonce } });
    }
    if (flags.bool("cancel")) {
      await context.attempt("Error canceling rekey", client.json("DELETE", `${base}/${verify ? "verify" : "init"}`));
      return context.print("Success! Canceled rekeying (if it was started)");
    }
    if (flags.bool("init")) {
      const body = ordered({ secret_shares: flags.number("key-shares"), secret_threshold: flags.number("key-threshold"), stored_shares: 0, pgp_keys: pgp, Backup: flags.bool("backup"), require_verification: verify });
      const state = (await context.attempt("Error initializing rekey", client.json("PUT", `${base}/init`, { json: body }))) ?? {};
      if (!pgp && context.format === "table") {
        context.warn(recovery ? LOST_KEYS.replace("unseal keys", "recovery keys") : LOST_KEYS);
        context.print("");
      }
      return printRekeyState(context, state, false);
    }
    if (flags.bool("status")) return printRekeyState(context, (await context.attempt("Error reading rekey status", client.json("GET", `${base}/${verify ? "verify" : "init"}`))) ?? {}, verify);
    await rekeyShare(context, client, base, recovery);
  },
};

