import { spawn } from "node:child_process";
import { access, constants, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { homedir, tmpdir, userInfo } from "node:os";
import { delimiter, join } from "node:path";
import { FIELD_FLAG, FORMAT_FLAG, outputFlags, type Command, type Context } from "../command.ts";
import { Exit, Fail, reason } from "../fail.ts";
import { flag } from "../flags.ts";
import { cleanPath, fileProblem, type CliClient, type Secret } from "../http.ts";
import { printAnswer } from "../output.ts";
import { toText } from "../values.ts";

/** Flags of ssh that are followed by a value. */
const WITH_VALUE = "BbcDEeFIiJLlmOopQRSWw";

export interface SshTarget {
  readonly user: string | undefined;
  readonly host: string;
  /** The arguments name a port, so none from the server is needed. */
  readonly port: boolean;
}

/** Finds the destination among the arguments for ssh, where flags can stand on both sides of it. */
export function findTarget(args: readonly string[]): SshTarget | undefined {
  let destination: string | undefined;
  let port = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--" || (destination !== undefined && !/^-./.test(arg))) break;
    if (!/^-./.test(arg)) {
      destination = arg;
      continue;
    }
    const at = [...arg.slice(1)].findIndex((letter) => WITH_VALUE.includes(letter));
    if (at >= 0 && arg[at + 1] === "p") port = true;
    if (at === arg.length - 2) i++;
  }
  if (destination === undefined) return undefined;
  const at = destination.lastIndexOf("@");
  return { user: at < 0 ? undefined : destination.slice(0, at).replace(/^ssh:\/\//, ""), host: destination.slice(at + 1), port };
}

async function resolve(host: string): Promise<string> {
  const { lookup } = await import("node:dns/promises");
  try {
    return (await lookup(host, { order: "ipv4first" })).address;
  } catch (error) {
    const missing = /ENOTFOUND|EAI_NONAME|ENODATA/.test((error as NodeJS.ErrnoException).code ?? "");
    throw new Fail(`Error resolving the ssh hostname: "failed to resolve IP address: lookup ${host}: ${missing ? "no such host" : reason(error)}"`, 1);
  }
}

interface Job {
  readonly context: Context;
  readonly client: CliClient;
  readonly mount: string;
  readonly role: string;
  readonly user: string;
  readonly ip: string;
  readonly port: boolean;
}

async function chooseRole(context: Context, client: CliClient, mount: string, ip: string): Promise<string> {
  context.warn("WARNING: No -role specified. The server is asked for a role that fits the address. Name one with -role to be sure\nwhich one is used.\n");
  let found: string[];
  try {
    found = (((await client.json("PUT", `${mount}/lookup`, { json: { ip } }))?.data?.["roles"] ?? []) as unknown[]).map(toText);
  } catch (error) {
    throw new Fail(`Error choosing role: error finding roles for IP ${JSON.stringify(ip)}: ${reason(error)}`, 1);
  }
  if (found.length === 0) throw new Fail(`Error choosing role: no matching roles found for IP ${JSON.stringify(ip)}`, 1);
  if (found.length > 1) throw new Fail(`Error choosing role: Roles: "${found.join(", ")}". \nSeveral roles fit this address. Choose one with -role. Your token may not be allowed to use all of them.`, 1);
  context.print(`Vault SSH: Role: ${JSON.stringify(found[0])}`);
  return found[0]!;
}

/** Without -mode a password is asked for. Roles that sign keys refuse that. */
async function guessMode({ context, client, mount, role, ip, user }: Job): Promise<string> {
  context.warn("WARNING: No -mode specified. To find out, one password is made and revoked. Name the mode with -mode to save that.\n");
  let secret: Secret | undefined;
  try {
    secret = await client.json("PUT", `${mount}/creds/${role}`, { json: { ip, username: user } });
  } catch (error) {
    throw new Fail(`Error getting credential: failed to get credentials: ${reason(error)}`, 1);
  }
  await revoke(client, secret);
  return toText(secret?.data?.["key_type"] ?? "");
}

async function revoke(client: CliClient, secret: Secret | undefined): Promise<void> {
  if (secret?.lease_id) await client.json("PUT", "sys/leases/revoke", { json: { lease_id: secret.lease_id } });
}

/** Runs ssh on this terminal. Signals of the terminal reach it directly, so this program only waits. */
async function runSsh(context: Context, program: string, args: readonly string[], extra: Record<string, string> = {}): Promise<void> {
  const ignore = (): void => {};
  for (const signal of ["SIGINT", "SIGQUIT"] as const) process.on(signal, ignore);
  try {
    const { code, signal } = await new Promise<{ code: number | null; signal: string | null }>((done, failed) => {
      const child = spawn(program, args, { stdio: "inherit", env: { ...context.io.env, ...extra } });
      child.once("error", failed);
      child.once("close", (code, signal) => done({ code, signal }));
    }).catch((error: unknown) => {
      const missing = (error as NodeJS.ErrnoException).code === "ENOENT";
      throw new Fail(`failed to run ssh command: ${missing ? (program.includes("/") ? `fork/exec ${program}: no such file or directory` : `exec: ${JSON.stringify(program)}: executable file not found in $PATH`) : reason(error)}`, 2);
    });
    if (code === 0) return;
    context.error(`failed to run ssh command: ${signal ? `signal: ${signal}` : `exit status ${code}`}`);
    throw new Exit(code ?? 255);
  } finally {
    for (const signal of ["SIGINT", "SIGQUIT"] as const) process.off(signal, ignore);
  }
}

async function inPath(name: string, path = ""): Promise<boolean> {
  for (const directory of path.split(delimiter)) {
    if (directory !== "" && (await access(join(directory, name), constants.X_OK).then(() => true, () => false))) return true;
  }
  return false;
}

async function withPassword(job: Job): Promise<void> {
  const { context, client, mount, role, ip, user } = job;
  const { flags, io, args } = context;
  const secret = await context.attempt("failed to generate credential: failed to get credentials", client.json("PUT", `${mount}/creds/${role}`, { json: { ip, username: user } }));
  if (!secret?.data) throw new Fail("failed to generate credential: the server sent no password", 2);
  if (flags.bool("no-exec")) return printAnswer(context, { ...secret, data: { ...secret.data, port: toText(secret.data["port"] ?? "") } });
  if (secret.data["key_type"] !== "otp") throw new Fail("The role does not make one-time passwords", 1);
  const password = toText(secret.data["key"]);
  const hosts = flags.string("user-known-hosts-file");
  const port = toText(secret.data["port"] ?? "");
  const line = [...(hosts ? [`-o UserKnownHostsFile=${hosts}`] : []), ...(job.port || port === "" ? [] : ["-p", port]), `-o StrictHostKeyChecking=${flags.string("strict-host-key-checking")}`, ...args];
  const program = flags.string("ssh-executable");
  if (await inPath("sshpass", io.env["PATH"])) await runSsh(context, "sshpass", ["-e", program, ...line], { SSHPASS: password });
  else {
    context.warn(`There is no "sshpass" on this machine, which would enter the password for you. Copy it from the next line when ssh asks\nfor it.\n`);
    context.print(`OTP for the session is: ${password}`);
    await runSsh(context, program, line);
  }
  await context.attempt("failed to revoke key", revoke(client, secret));
}

const EXTENSIONS = { "permit-X11-forwarding": "", "permit-agent-forwarding": "", "permit-port-forwarding": "", "permit-pty": "", "permit-user-rc": "" };

const expand = (path: string, home = homedir()): string => (path === "~" || path.startsWith("~/") ? join(home, path.slice(1)) : path);

async function withCertificate({ context, client, mount, role, user }: Job): Promise<void> {
  const { flags, io, args } = context;
  const publicPath = expand(flags.string("public-key-path"), io.env["HOME"]);
  const publicKey = await readFile(publicPath, "utf8").catch((error: unknown) => {
    throw new Fail(`failed to read public key ${publicPath}: ${fileProblem("open", publicPath, error)}`, 1);
  });
  const secret = await context.attempt(`failed to sign public key ${publicPath}`, client.json("PUT", `${mount}/sign/${role}`, { json: { public_key: publicKey, valid_principals: flags.string("valid-principals") || user, cert_type: "user", extensions: EXTENSIONS } }));
  if (!secret?.data) throw new Fail("missing signed key", 2);
  if (flags.bool("no-exec")) return printAnswer(context, secret);
  const signed = toText(secret.data["signed_key"] ?? "");
  if (signed === "") throw new Fail("could not convert signed_key to string", 2);
  let hosts = flags.string("user-known-hosts-file");
  let strict = flags.string("strict-host-key-checking");
  let authorities = "";
  const hostMount = cleanPath(flags.string("host-key-mount-point"));
  if (hostMount !== "") {
    const key = toText((await context.attempt("failed to get host signing key", client.read(`${hostMount}/config/ca`)))?.data?.["public_key"] ?? "");
    if (key === "") throw new Fail("missing host signing key", 2);
    authorities = `@cert-authority ${flags.string("host-key-hostnames")} ${key}`;
  }
  // A directory that only this user can open.
  const directory = await mkdtemp(join(tmpdir(), "vault-ssh-"));
  try {
    const certificate = join(directory, "certificate");
    await writeFile(certificate, signed, { mode: 0o600 });
    if (authorities !== "") {
      hosts = join(directory, "known_hosts");
      strict = "yes";
      await writeFile(hosts, authorities, { mode: 0o600 });
    }
    await runSsh(context, flags.string("ssh-executable"), ["-i", expand(flags.string("private-key-path"), io.env["HOME"]), "-i", certificate, `-o StrictHostKeyChecking=${strict}`, ...(hosts ? [`-o UserKnownHostsFile=${hosts}`] : []), ...args]);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

export const ssh: Command = {
  synopsis: "Open an SSH session with a signed key or a one-time password", usage: "[options] USERNAME@HOST [SSH ARGUMENTS...]", passArguments: true,
  about: "Asks the server for a certificate or a one-time password and starts ssh with it. What follows the host goes to ssh as it is.\n\n    $ {vault} ssh -mode=ca -role=web user@1.2.3.4\n    $ {vault} ssh -mode=otp -role=login user@1.2.3.4 uptime\n\nWith -mode=ca the server signs your public key. With -mode=otp the host needs the helper that checks the password with the\nserver. If `sshpass` is installed, it enters the password.",
  flags: [outputFlags(FIELD_FLAG, FORMAT_FLAG), { title: "SSH Options", flags: [
    flag("mode", "string", "How to sign in: ca or otp."), flag("mount-point", "string", "Mount of the ssh engine.", { initial: "ssh/" }), flag("no-exec", "bool", "Print what the server gives and do not start ssh."), flag("role", "string", "Role of the ssh engine."),
    flag("strict-host-key-checking", "string", "Value of StrictHostKeyChecking for ssh.", { env: "VAULT_SSH_STRICT_HOST_KEY_CHECKING", initial: "ask" }), flag("user-known-hosts-file", "string", "Value of UserKnownHostsFile for ssh.", { env: "VAULT_SSH_USER_KNOWN_HOSTS_FILE" }),
    flag("ssh-executable", "string", "Program to start.", { env: "VAULT_SSH_EXECUTABLE", initial: "ssh" }),
  ] }, { title: "CA Mode Options", flags: [
    flag("host-key-hostnames", "string", "Hosts whose keys the authority of -host-key-mount-point may sign, separated by commas.", { env: "VAULT_SSH_HOST_KEY_HOSTNAMES", initial: "*" }),
    flag("host-key-mount-point", "string", "Mount of the ssh engine that signs the keys of hosts. Then only hosts with such a key are trusted.", { env: "VAULT_SSH_HOST_KEY_MOUNT_POINT" }),
    flag("private-key-path", "string", "Private key for ssh.", { initial: "~/.ssh/id_rsa" }), flag("public-key-path", "string", "Public key to sign.", { initial: "~/.ssh/id_rsa.pub" }),
    flag("valid-principals", "string", "User names for the certificate, separated by commas. Without it the name before the @ is used."),
  ] }],
  async run(context) {
    const { args, flags } = context;
    if (args.length < 1) throw new Fail("Not enough arguments, (expected 1-n, got 0)", 1);
    const target = findTarget(args);
    if (!target) throw new Fail("There is no host among the arguments", 1);
    const user = target.user ?? userInfo().username;
    const ip = await resolve(target.host);
    const client = await context.client();
    const mount = cleanPath(flags.string("mount-point"));
    const role = flags.string("role") || (await chooseRole(context, client, mount, ip));
    const job: Job = { context, client, mount, role, user, ip, port: target.port };
    const mode = (flags.string("mode") || (await guessMode(job))).toLowerCase();
    if (mode === "ca") return withCertificate(job);
    if (mode === "otp") return withPassword(job);
    throw new Fail(mode === "dynamic" ? "The SSH mode dynamic is gone, servers make no such keys any more. Use ca or otp." : `Unknown SSH mode: ${mode}`, 1);
  },
};
