import { BlockList, isIP } from "node:net";
import type { BackendConfig } from "../../core/types.ts";
import { parsePrivateKey, parsePublicKeyLine, publicBlob, publicKeyLine } from "../../crypto/openssh.ts";
import { decodeIp, encodeIp } from "../../crypto/x509.ts";
import { listResponse, namedWithAt, type Backend, type FieldData } from "../../logical/framework.ts";
import type { Request, Response } from "../../logical/types.ts";
import { badRequest, errorMessage, internalError, notFound } from "../../util/errors.ts";
import { hmacSha256Hex, randomHex, uuid } from "../../util/random.ts";
import { Mutex } from "../../util/sync.ts";
import { PAGE_FIELDS, pageOf } from "../token.ts";
import { ROLE_FIELDS, asCaRole, readRole, splitCidr, splitList, type CaRole, type SshRole } from "./ssh/roles.ts";
import { ISSUE_FIELDS, SIGN_FIELDS, issue, newKey, sign, type Authority } from "./ssh/sign.ts";
import { quote } from "../../util/quote.ts";

/** What is kept of the authority: the private key as PKCS #8 and the public key as the user knows it. */
interface StoredAuthority {
  private_key: string;
  public_key: string;
}

interface OneTimePassword {
  username: string;
  ip: string;
  role: string;
}

/** Test word of the helper on the hosts. */
const ECHO_REQUEST = "verify-echo-request";
const ECHO_RESPONSE = "verify-echo-response";

/** Signs SSH certificates and hands out one-time passwords for SSH hosts. */
export async function sshBackend(config: BackendConfig): Promise<Backend> {
  const { storage } = config;
  const authorityLock = new Mutex();
  const zeroLock = new Mutex();

  const readRoleOf = (name: string): Promise<SshRole | undefined> => storage.getJson<SshRole>(`roles/${name}`);
  const zeroRoles = async (): Promise<string[]> => (await storage.getJson<{ roles: string[] }>("config/zeroaddress"))?.roles ?? [];

  // ---- Authority ----

  const stored = (): Promise<StoredAuthority | undefined> => storage.getJson<StoredAuthority>("config/ca");

  const authority = async (): Promise<Authority | undefined> => {
    const saved = await stored();
    return saved && { privateKey: parsePrivateKey(saved.private_key), publicKey: saved.public_key };
  };

  const writeAuthority = async (data: FieldData): Promise<Response | undefined> => {
    const privateText = data.string("private_key");
    const publicText = data.string("public_key");
    const managed = data.string("managed_key_name") !== "" || data.string("managed_key_id") !== "";
    let generate = data.bool("generate_signing_key");
    const given = privateText !== "" && publicText !== "";
    if (!generate && !given && !managed) throw badRequest("if generate_signing_key is false, either both public_key and private_key or a managed key must be provided");
    if (given) generate = false;
    return authorityLock.run(async () => {
      if (await stored()) throw badRequest("keys are already configured; delete them before reconfiguring");
      if (managed) throw internalError("error retrieving public key: managed keys are supported within enterprise edition only");
      let next: StoredAuthority;
      if (generate) {
        const key = await newKey(data.string("key_type"), data.number("key_bits"));
        next = { private_key: key.export({ type: "pkcs8", format: "pem" }) as string, public_key: publicKeyLine(publicBlob(key)) };
      } else next = importAuthority(privateText, publicText);
      await storage.putJson("config/ca", next);
      return data.bool("generate_signing_key") ? { data: { public_key: next.public_key } } : undefined;
    });
  };

  // ---- One-time passwords ----

  /** Passwords are stored under a keyed hash, so that a storage listing gives none away. */
  const saltLock = new Mutex();
  let salt = await storage.get("salt");
  const readSalt = (): Promise<Uint8Array> => saltLock.run(async () => {
    if (salt) return salt;
    const fresh = Buffer.from(randomHex(32));
    await storage.put("salt", fresh);
    return salt = fresh;
  });
  const otpKey = async (otp: string): Promise<string> => `otp/${hmacSha256Hex(salt ?? await readSalt(), otp)}`;

  const credentials = async (_request: Request, data: FieldData): Promise<Response> => {
    const name = data.string("role");
    const wanted = data.string("ip");
    if (wanted === "") throw badRequest("Missing ip");
    const role = await readRoleOf(name);
    if (!role) throw badRequest(`Role ${quote(name)} not found`);
    let username = data.string("username");
    if (username === "") {
      if (role.default_user === "") throw badRequest("No default username registered. Use 'username' option");
      username = role.default_user;
    }
    if (role.allowed_users === "") {
      if (username !== role.default_user) throw badRequest("Username has to be either in allowed users list or has to be a default username");
    } else if (username !== role.default_user && role.allowed_users !== "*" && !splitList(role.allowed_users).includes(username)) throw badRequest("Username is not present is allowed users list");
    const ip = cleanIp(wanted);
    if (ip === undefined) throw badRequest(`Invalid IP ${quote(wanted)}`);
    if (!(await zeroRoles()).includes(name) && !roleCovers(role, ip)) throw badRequest("Error validating IP: IP does not belong to role");
    if (role.key_type !== "otp") throw internalError("key type unknown");
    const otp = uuid();
    const key = await otpKey(otp);
    await storage.putJson(key, { username, ip, role: name } satisfies OneTimePassword);
    return { data: { ip, key: otp, key_type: "otp", port: role.port, username }, secret: { type: "otp", internalData: { key }, renewable: false } };
  };

  /** Uses up a password. The lock per password makes sure that only one of two callers wins. */
  const otpLock = new Mutex();
  const verify = async (data: FieldData): Promise<Response> => {
    const otp = data.string("otp");
    if (otp === ECHO_REQUEST) return { data: { message: ECHO_RESPONSE }, plainMount: true };
    const key = await otpKey(otp);
    return otpLock.run(async () => {
      const saved = await storage.getJson<OneTimePassword>(key);
      if (!saved) throw badRequest("OTP not found");
      await storage.delete(key);
      return { data: { ip: saved.ip, role_name: saved.role, username: saved.username }, plainMount: true };
    });
  };

  const lookup = async (data: FieldData): Promise<Response> => {
    if (data.string("ip") === "") throw badRequest("Missing ip");
    const ip = cleanIp(data.string("ip"));
    if (ip === undefined) throw badRequest('Invalid IP "<nil>"');
    const roles: string[] = [];
    for (const name of await storage.list("roles/")) {
      const role = await readRoleOf(name);
      if (role && roleCovers(role, ip)) roles.push(name);
    }
    roles.push(...await zeroRoles());
    return { data: { roles: roles.length > 0 ? roles : null } };
  };

  const setZeroRoles = (roles: string[]): Promise<void> => roles.length === 0 ? storage.delete("config/zeroaddress") : storage.putJson("config/zeroaddress", { roles });

  const signRole = async (data: FieldData): Promise<CaRole> => {
    const role = await readRoleOf(data.string("role"));
    if (!role) throw badRequest(`Unknown role: ${data.string("role")}`);
    return asCaRole(role);
  };

  const issueRole = async (data: FieldData): Promise<CaRole> => {
    const role = await readRoleOf(data.string("role"));
    if (!role) throw badRequest(`unknown role: ${data.string("role")}`);
    if (role.key_type !== "ca") throw badRequest(`role key type '${role.key_type}' not allowed to issue key pairs`);
    return role;
  };

  return {
    help: "The SSH engine signs SSH keys as a certificate authority and hands out one-time passwords for hosts.",
    special: { unauthenticated: ["verify", "public_key"] },
    secrets: { otp: { revoke: async (_request, secret) => storage.delete(String(secret.internalData["key"])) } },
    paths: [
      {
        pattern: "config/zeroaddress", summary: "Roles that may be used for every address.", fields: { roles: { type: "comma-string-list", description: "Names of roles." } },
        operations: {
          read: async () => {
            const roles = await zeroRoles();
            if (roles.length === 0) throw notFound();
            return { data: { roles } };
          },
          update: async (_r, d) => {
            const roles = d.list("roles");
            if (roles.length === 0) throw badRequest("Missing roles");
            await zeroLock.run(async () => {
              for (const name of roles) if (!(await readRoleOf(name))) throw badRequest(`Role ${quote(name)} does not exist`);
              await setZeroRoles(roles);
            });
          },
          delete: () => zeroLock.run(() => storage.delete("config/zeroaddress")),
        },
      },
      {
        pattern: "roles/?", summary: "Lists the roles.", fields: PAGE_FIELDS,
        operations: {
          list: async (_r, d) => {
            const names = await storage.list("roles/", pageOf(d));
            const types = await Promise.all(names.map(async (name) => [name, { key_type: (await readRoleOf(name))?.key_type }] as const));
            return listResponse(names, Object.fromEntries(types));
          },
        },
      },
      {
        pattern: `roles/${namedWithAt("role")}`, summary: "Manages a role.", fields: ROLE_FIELDS,
        operations: {
          read: async (_r, d) => {
            const role = await readRoleOf(d.string("role"));
            if (!role) throw notFound();
            return { data: { ...role } };
          },
          update: async (_r, d) => storage.putJson(`roles/${d.string("role")}`, readRole(d)),
          delete: (_r, d) => zeroLock.run(async () => {
            const name = d.string("role");
            const zero = await zeroRoles();
            if (zero.includes(name)) await setZeroRoles(zero.filter((other) => other !== name));
            await storage.delete(`roles/${name}`);
          }),
        },
      },
      {
        pattern: `creds/${namedWithAt("role")}`, summary: "Makes a one-time password for a host.",
        fields: { role: { type: "string" }, username: { type: "string", description: "User on the host." }, ip: { type: "string", description: "Address of the host." } },
        operations: { update: credentials },
      },
      { pattern: "lookup", summary: "Lists the roles that cover an address.", fields: { ip: { type: "string", description: "Address of the host." } }, operations: { update: (_r, d) => lookup(d) } },
      { pattern: "verify", summary: "Checks a one-time password and uses it up.", fields: { otp: { type: "string", description: "The password." } }, operations: { update: (_r, d) => verify(d) } },
      {
        pattern: "config/ca", summary: "Manages the key that signs certificates.",
        fields: {
          private_key: { type: "string", description: "Private key to import." },
          public_key: { type: "string", description: "Public key that belongs to it." },
          generate_signing_key: { type: "bool", default: true, description: "Make a new key pair here." },
          key_type: { type: "string", default: "ssh-rsa", description: "ssh-rsa, ssh-ed25519, ecdsa-sha2-nistp256, -nistp384, -nistp521, or rsa, ec, ed25519." },
          key_bits: { type: "int", default: 0, description: "Size of a new key. 0 picks a good one." },
          managed_key_name: { type: "string", description: "Not available here." },
          managed_key_id: { type: "string", description: "Not available here." },
        },
        operations: {
          read: async () => {
            const saved = await stored();
            if (!saved) throw badRequest("keys haven't been configured yet");
            return { data: { public_key: saved.public_key } };
          },
          update: (_r, d) => writeAuthority(d),
          delete: () => authorityLock.run(() => storage.delete("config/ca")),
        },
      },
      {
        pattern: "public_key", summary: "The public key that signs certificates, as plain text.",
        operations: {
          read: async () => {
            const saved = await stored();
            if (!saved) throw notFound();
            return { raw: { status: 200, contentType: "text/plain", body: saved.public_key } };
          },
        },
      },
      { pattern: `sign/${namedWithAt("role")}`, summary: "Signs a public key.", fields: SIGN_FIELDS, operations: { update: async (r, d) => sign(await signRole(d), r, d, config, authority) } },
      { pattern: `issue/${namedWithAt("role")}`, summary: "Makes a key pair and signs it.", fields: ISSUE_FIELDS, operations: { update: async (r, d) => issue(await issueRole(d), r, d, config, authority) } },
      { pattern: "tidy/dynamic-keys", summary: "Removes keys of a kind of role that no longer exists.", operations: { delete: () => ({ data: { message: "Removed 0 of 0 host keys." } }) } },
    ],
  };
}

function importAuthority(privateText: string, publicText: string): StoredAuthority {
  let pem: string;
  try {
    pem = parsePrivateKey(privateText).export({ type: "pkcs8", format: "pem" }) as string;
  } catch (error) {
    throw badRequest(`Unable to parse private_key as an SSH private key: ${errorMessage(error)}`);
  }
  try {
    parsePublicKeyLine(publicText);
  } catch (error) {
    throw badRequest(`Unable to parse public_key as an SSH public key: ${errorMessage(error)}`);
  }
  return { private_key: pem, public_key: publicText };
}

/** An address in its shortest form, IPv4 in IPv6 as plain IPv4. */
function cleanIp(text: string): string | undefined {
  if (isIP(text) === 0 || text.includes("%")) return undefined;
  const clean = decodeIp(encodeIp(text));
  return /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(clean)?.[1] ?? clean;
}

/** Whether an OTP role may be used for an address. */
function roleCovers(role: SshRole, ip: string): boolean {
  if (role.key_type !== "otp") return false;
  const inside = (text: string): boolean => {
    const list = new BlockList();
    for (const item of splitList(text)) {
      const cidr = splitCidr(item);
      if (cidr) list.addSubnet(cidr.address, cidr.bits, isIP(cidr.address) === 6 ? "ipv6" : "ipv4");
    }
    return list.check(ip, isIP(ip) === 6 ? "ipv6" : "ipv4");
  };
  return inside(role.cidr_list) && !inside(role.exclude_cidr_list);
}
