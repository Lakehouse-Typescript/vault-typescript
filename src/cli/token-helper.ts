import { Fail, reason } from "./fail.ts";

type Env = Readonly<Record<string, string | undefined>>;

interface Helper {
  get(): Promise<string>;
  store(token: string): Promise<void>;
  erase(): Promise<void>;
}

async function homeFile(env: Env, name: string): Promise<string> {
  const { join } = await import("node:path");
  const home = env["HOME"] || env["USERPROFILE"] || (await import("node:os")).homedir();
  return join(home, name);
}

async function fileHelper(env: Env): Promise<Helper> {
  const fs = await import("node:fs");
  const file = await homeFile(env, ".vault-token");
  const missing = (error: unknown): void => {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  };
  return {
    async get() {
      try {
        return fs.readFileSync(file, "utf8").trim();
      } catch (error) {
        missing(error);
        return "";
      }
    },
    async store(token) {
      // A rename leaves either the old or the new token, never half of one.
      const temporary = `${file}.tmp${process.pid}`;
      fs.writeFileSync(temporary, token, { mode: 0o600, flag: "wx" });
      fs.renameSync(temporary, file);
    },
    async erase() {
      try {
        fs.unlinkSync(file);
      } catch (error) {
        missing(error);
      }
    },
  };
}

/** A program of the user that keeps tokens. It is called with "get", "store" or "erase". */
async function externalHelper(command: string): Promise<Helper> {
  const { spawnSync } = await import("node:child_process");
  const run = (action: string, input = ""): string => {
    const done = spawnSync("/bin/sh", ["-c", `${command} ${action}`], { input, encoding: "utf8", env: process.env });
    if (done.error) throw done.error;
    if (done.status !== 0) throw new Error(`exit status ${done.status}: ${done.stderr.trim()}`);
    return done.stdout;
  };
  return { get: async () => run("get").trim(), store: async (token) => void run("store", token), erase: async () => void run("erase") };
}

/** The helper named in `~/.vault` or in the file VAULT_CONFIG_PATH points to, or else the file `~/.vault-token`. */
async function tokenHelper(env: Env): Promise<Helper> {
  const { readFileSync } = await import("node:fs");
  const file = env["VAULT_CONFIG_PATH"] || (await homeFile(env, ".vault"));
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT" || (error as NodeJS.ErrnoException).code === "EISDIR") return fileHelper(env);
    throw error;
  }
  const { parseHcl } = await import("../util/hcl.ts");
  try {
    const item = parseHcl(text).items.find((entry) => entry.keys.length === 1 && entry.keys[0]!.text === "token_helper");
    if (item?.value.kind !== "string" || item.value.value === "") return fileHelper(env);
    const { isAbsolute } = await import("node:path");
    const command = item.value.value;
    if (!isAbsolute(command.split(" ")[0]!)) throw new Error(`token_helper needs an absolute path, not ${JSON.stringify(command)}`);
    return externalHelper(command);
  } catch (error) {
    throw new Fail(`Error loading CLI configuration: ${reason(error)}`, 1);
  }
}

export async function readToken(env: Env): Promise<string> {
  try {
    return await (await tokenHelper(env)).get();
  } catch (error) {
    if (error instanceof Fail) throw error;
    throw new Fail(`failed to get token from token helper: ${reason(error)}`, 2);
  }
}

export async function storeToken(env: Env, token: string): Promise<void> {
  await (await tokenHelper(env)).store(token);
}

export async function eraseToken(env: Env): Promise<void> {
  await (await tokenHelper(env)).erase();
}
