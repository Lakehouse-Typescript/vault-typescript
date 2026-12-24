import { Fail } from "../fail.ts";
import { parseBool } from "../flags.ts";
import type { CliClient, Fields, Secret } from "../http.ts";
import type { Io } from "../io.ts";

/** What a sign-in works with. */
export interface LoginRequest {
  readonly client: CliClient;
  readonly io: Io;
  /** The pairs from the command line. */
  readonly config: Readonly<Record<string, string>>;
  /** Path of the auth method without "auth/" and without a slash at the end. */
  readonly mount: string;
  readonly interactive: boolean;
}

interface Setting {
  readonly name: string;
  readonly kind?: "bool";
  readonly text: string;
}

interface Method {
  readonly mount: string;
  readonly about: string;
  readonly settings: readonly Setting[];
  login(request: LoginRequest): Promise<Secret>;
}

const NO_TERMINAL = "An error occurred attempting to ask for a token. The raw error message is shown below, but usually this is because you attempted to pipe a value into the command or you are executing outside of a terminal (tty). If you want to pipe the value, pass \"-\" as the argument to read from stdin. The raw error was: ";
const MOUNT: Setting = { name: "mount", text: "Path of the auth method. -path says the same." };
const ROLE: Setting = { name: "role", text: "Role to sign in with." };

async function ask(request: LoginRequest, prompt: string, problem = ""): Promise<string> {
  if (!request.interactive) throw new Error("input is needed, but -non-interactive is set");
  try {
    return (await request.io.readHidden(prompt, "err")).trim();
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(message === "interrupted" ? "user interrupted" : problem + message);
  }
}

function send(request: LoginRequest, path: string, json: Fields): Promise<Secret | undefined> {
  return request.client.json("PUT", `auth/${request.mount}/${path}`, { json, token: "" });
}

async function answered(work: Promise<Secret | undefined>): Promise<Secret> {
  const secret = await work;
  if (!secret) throw new Error("empty response from credential provider");
  return secret;
}

/** Methods that take a name and a password. */
function passwordMethod(mount: string, title: string, extra: (io: Io) => { password?: string | undefined; json?: Fields } = () => ({})): Method {
  return {
    mount, about: `Signs in with a name and a password${title}. The password is asked for when it is missing.\n\n    $ {vault} login -method=${mount} username=sally`,
    settings: [MOUNT, { name: "password", text: "Password of the user." }, { name: "username", text: "Name of the user." }],
    async login(request) {
      const user = request.config["username"];
      if (!user) throw new Error("'username' must be specified");
      const more = extra(request.io);
      const password = request.config["password"] || more.password || (await ask(request, "Password (will be hidden): "));
      return answered(send(request, `login/${user}`, { password, ...more.json }));
    },
  };
}

const TOKEN: Method = {
  mount: "token", about: "Signs in with a token that comes from somewhere else, such as `{vault} token create`.\n\n    $ {vault} login 96ddf4bc-d217-f3ba-f9bd-017055595017",
  settings: [{ name: "lookup", kind: "bool", text: "Ask the server about the token. True unless set to false." }, { name: "token", text: "The token." }],
  async login(request) {
    let lookup = true;
    if (request.config["lookup"] !== undefined) {
      const parsed = parseBool(request.config["lookup"]);
      if (parsed === undefined) throw new Error(`Failed to parse "lookup" as boolean: strconv.ParseBool: parsing ${JSON.stringify(request.config["lookup"])}: invalid syntax`);
      lookup = parsed;
    }
    const token = (request.config["token"] || (await ask(request, "Token (will be hidden): ", NO_TERMINAL))).trim();
    if (!lookup) return { auth: { client_token: token } };
    let found: Secret | undefined;
    try {
      found = await request.client.json("GET", "auth/token/lookup-self", { token });
    } catch (error) {
      throw new Error(`error looking up token: ${error instanceof Error ? error.message : String(error)}`, { cause: error });
    }
    if (!found?.data) throw new Error("empty response from lookup-self");
    const { data } = found;
    return { auth: { client_token: token, accessor: data["accessor"], policies: data["policies"], token_policies: data["policies"], identity_policies: data["identity_policies"] ?? null, metadata: data["meta"], lease_duration: data["ttl"], renewable: data["renewable"] } };
  },
};

const GITHUB: Method = {
  mount: "github", about: "Signs in with a personal access token of GitHub.\n\n    $ {vault} login -method=github token=abcd1234",
  settings: [MOUNT, { name: "token", text: "Access token. The variable VAULT_AUTH_GITHUB_TOKEN is read as well, else it is asked for." }],
  async login(request) {
    const token = request.config["token"] || request.io.env["VAULT_AUTH_GITHUB_TOKEN"] || (await ask(request, "GitHub Personal Access Token (will be hidden): ", NO_TERMINAL));
    return answered(send(request, "login", { token }));
  },
};

const CERT: Method = {
  mount: "cert", about: "Signs in with a client certificate. The certificate and its key are given with the flags -client-cert and -client-key.\n\n    $ {vault} login -method=cert -client-cert=cert.pem -client-key=key.pem",
  settings: [MOUNT, { name: "name", text: "Certificate role to sign in with." }],
  login: (request) => answered(send(request, "login", { name: request.config["name"] ?? "" })),
};

const OIDC: Method = {
  mount: "oidc", about: "Signs in with an OIDC provider in the browser. The answer of the provider comes back to a port on this machine.\n\n    $ {vault} login -method=oidc role=engineering",
  settings: [
    { name: "callbackhost", text: "Host in the address the provider sends the browser to. Default: localhost." }, { name: "callbackmethod", text: "Scheme of that address: http or https. Default: http." }, { name: "callbackport", text: "Port in that address. Default: the value of port." },
    { name: "listenaddress", text: "Address to listen on. Default: localhost." }, MOUNT, { name: "port", text: "Port to listen on. Default: 8250." }, ROLE, { name: "skip_browser", kind: "bool", text: "Only print the link." },
  ],
  login: async (request) => (await import("./oidc.ts")).oidcLogin(request),
};

const AWS: Method = {
  mount: "aws", about: "Signs in with an AWS identity. The keys come from the settings below, from the usual AWS variables or from the file\n~/.aws/credentials.\n\n    $ {vault} login -method=aws role=dev",
  settings: [
    { name: "aws_access_key_id", text: "Access key." }, { name: "aws_secret_access_key", text: "Secret key." }, { name: "aws_security_token", text: "Session token of temporary keys." },
    { name: "header_value", text: "Value of the header X-Vault-AWS-IAM-Server-ID." }, MOUNT, { name: "region", text: "Region whose STS checks the identity. Default: us-east-1." }, ROLE,
  ],
  login: async (request) => (await import("./aws.ts")).awsLogin(request),
};

function outside(mount: string, title: string): Method {
  return {
    mount, about: `Signing in with ${title} needs calls to the service itself, which this command does not make. Get the identity document or\nsignature with the tools of the service and send it with \`{vault} write auth/${mount}/login\`.`, settings: [],
    login: () => Promise.reject(new Error(`signing in with ${title} is not supported here; use "write auth/${mount}/login" with the data the method asks for`)),
  };
}

const METHODS: Readonly<Record<string, Method>> = {
  alicloud: outside("alicloud", "AliCloud"), aws: AWS, cert: CERT, cf: outside("cf", "Cloud Foundry"), gcp: outside("gcp", "Google Cloud"), github: GITHUB, kerberos: outside("kerberos", "Kerberos"),
  ldap: passwordMethod("ldap", " of an LDAP directory", (io) => ({ password: io.env["VAULT_LDAP_PASSWORD"] })), oci: outside("oci", "Oracle Cloud"), oidc: OIDC,
  okta: passwordMethod("okta", " of Okta", () => ({ json: { nonce: nonce() } })), pcf: outside("pcf", "Cloud Foundry"), radius: passwordMethod("radius", " that a RADIUS server checks"), token: TOKEN, tpm: outside("tpm", "a TPM"),
  userpass: passwordMethod("userpass", ""),
};

/** Twenty letters and digits. */
export function nonce(): string {
  const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  return Array.from(bytes, (byte) => letters[byte % letters.length]).join("");
}

export function findMethod(name: string): Method {
  const method = Object.hasOwn(METHODS, name) ? METHODS[name] : undefined;
  if (!method) throw new Fail(`Unknown auth method: ${name}. Use "{vault} auth list" to see the complete list of auth methods. Additionally, some auth methods are only available via the HTTP API.`, 1);
  return method;
}

export function methodHelp(name: string, program: string): string | undefined {
  const method = Object.hasOwn(METHODS, name) ? METHODS[name] : undefined;
  if (!method) return undefined;
  const usage = name === "token" ? "{vault} login TOKEN [CONFIG K=V...]" : `{vault} login -method=${method.mount} [CONFIG K=V...]`;
  const settings = method.settings.map((setting) => `  ${setting.name}=<${setting.kind ?? "string"}>\n      ${setting.text}`).join("\n\n");
  return `Usage: ${usage}\n\n${method.about.split("\n").map((line) => (line === "" ? "" : `  ${line}`)).join("\n")}${settings === "" ? "" : `\n\nConfiguration:\n\n${settings}`}`.replaceAll("{vault}", program);
}
