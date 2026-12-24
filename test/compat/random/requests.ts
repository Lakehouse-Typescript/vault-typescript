// Prints random requests in the format of compare.ts, made from the API description of a running server.
// Usage: node test/compat/random/requests.ts <url> <area> <count> [seed] > file.txt
// With `sweep` as the count, every field of every endpoint gets every odd value once, one mistake at a time.
import { random } from "./random.ts";

const [url = "", area = "kv2", count = "300", seedText] = process.argv.slice(2);
const { seed, pick, chance, int, some } = random(seedText);

/** What to mount for an area, and which endpoints belong to it. */
const AREAS: Record<string, { setup: string[]; include: RegExp; exclude?: RegExp }> = {
  kv1: { setup: ['POST sys/mounts/kv1 {"type":"kv"}'], include: /^\/kv1\// },
  kv2: { setup: ['POST sys/mounts/kv2 {"type":"kv","options":{"version":"2"}}', "WAIT 1200"], include: /^\/kv2\//, exclude: /detailed/ },
  cubbyhole: { setup: [], include: /^\/cubbyhole\// },
  token: { setup: ['POST sys/policies/acl/p {"policy":"path \\"*\\" { capabilities=[\\"read\\"] }"}'], include: /^\/auth\/token\//, exclude: /revoke-self|tidy|accessors/ },
  userpass: { setup: ['POST sys/auth/userpass {"type":"userpass"}'], include: /^\/auth\/userpass\// },
  approle: { setup: ['POST sys/auth/approle {"type":"approle"}'], include: /^\/auth\/approle\//, exclude: /tidy/ },
  jwt: { setup: ['POST sys/auth/jwt {"type":"jwt"}', 'POST auth/jwt/config {"jwt_validation_pubkeys":["-----BEGIN PUBLIC KEY-----\\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEEVs/o5+uQbTjL3chynL4wXgUg2R9\\nq9UU8I5mEovUf86QZ7kOBIjJwqnzD1omageEHWwHdBO6B+dFabmdT9POxg==\\n-----END PUBLIC KEY-----"]}'], include: /^\/auth\/jwt\//, exclude: /config|oidc/ },
  kubernetes: { setup: ['POST sys/auth/kubernetes {"type":"kubernetes"}', 'POST auth/kubernetes/config {"kubernetes_host":"https://127.0.0.1:1","kubernetes_ca_cert":"","disable_local_ca_jwt":true}'], include: /^\/auth\/kubernetes\//, exclude: /login/ },
  ldap: { setup: ['POST sys/auth/ldap {"type":"ldap"}'], include: /^\/auth\/ldap\//, exclude: /login|rotate/ },
  cert: { setup: ['POST sys/auth/cert {"type":"cert"}'], include: /^\/auth\/cert\// },
  identity: { setup: ['POST sys/auth/userpass {"type":"userpass"}'], include: /^\/identity\//, exclude: /mfa|well-known/ },
  mfa: { setup: ['POST sys/auth/userpass {"type":"userpass"}'], include: /^\/identity\/mfa/ },
  transit: { setup: ['POST sys/mounts/transit {"type":"transit"}'], include: /^\/transit\//, exclude: /byok|import|backup|restore|random|cache/ },
  totp: { setup: ['POST sys/mounts/totp {"type":"totp"}'], include: /^\/totp\// },
  ssh: { setup: ['POST sys/mounts/ssh {"type":"ssh"}', 'POST ssh/config/ca {"generate_signing_key":true,"key_type":"ed25519"}'], include: /^\/ssh\//, exclude: /config\/ca/ },
  pki: { setup: ["X509", 'POST sys/mounts/pki {"type":"pki"}', 'POST pki/root/generate/internal {"common_name":"a.test","key_type":"ec","ttl":"100h"}'], include: /^\/pki\/(?:roles|config|issue|sign|cert|certs|issuer|issuers|key|keys)(?:\/|$)/, exclude: /acme|cluster|auto-tidy|revoke|unified/ },
  mounts: { setup: [], include: /^\/sys\/(?:mounts|auth|remount|internal\/ui\/mounts)(?:\/|$)/ },
  policies: { setup: [], include: /^\/sys\/(?:polic|capabilities)/ },
  quotas: { setup: ['POST sys/mounts/kv1 {"type":"kv"}'], include: /^\/sys\/quotas\// },
  database: { setup: ['POST sys/mounts/database {"type":"database"}', 'POST database/config/d {"plugin_name":"postgresql-database-plugin","verify_connection":false,"allowed_roles":"*","connection_url":"postgresql://u:p@127.0.0.1:1/x"}'], include: /^\/database\/(?:config|roles)\// },
  kv: { setup: ['POST sys/mounts/kv {"type":"kv","options":{"version":"2"}}', "WAIT 1200", 'POST kv/data/a {"data":{"a":"b"}}'], include: /^\/kv\//, exclude: /detailed/ },
  system: { setup: [], include: /^\/sys\//, exclude: /^\/sys\/(?:mounts|auth|remount|polic|capabilities|quotas|tools|audit|seal|unseal|init|step-down|rekey|generate-root|raw|monitor|pprof|metrics|host-info|replication|plugins|config\/reload|namespaces|storage|rotate$|rotate\/(?:keyring|root|recovery)|internal\/(?:specs|inspect|ui\/namespaces)|managed-keys|in-flight)/ },
  "pki-more": { setup: ["X509", 'POST sys/mounts/pki {"type":"pki"}', 'POST pki/root/generate/internal {"common_name":"a.test","key_type":"ec","ttl":"100h"}'], include: /^\/pki\/(?:config\/(?:auto-tidy|cluster|acme|issuers|keys|urls|crl)|tidy|revoke|tidy-cancel|crl|unified|root|intermediate)/, exclude: /acme\/new|exported|existing|kms/ },
  "pki-ca": {
    setup: ["X509", 'POST sys/mounts/pki {"type":"pki"}', 'POST pki/root/generate/internal {"common_name":"a.test","key_type":"ec","ttl":"100h","issuer_name":"a"}'],
    include: /^\/pki\/(?:root\/(?:generate|rotate|sign)|intermediate\/|issuers\/generate|keys\/|issuer\/\{issuer_ref\}\/sign)/, exclude: /kms/,
  },
  "jwt-config": { setup: ['POST sys/auth/jwt {"type":"jwt"}'], include: /^\/auth\/jwt\/(?:config|login|oidc)/ },
  "ssh-more": { setup: ['POST sys/mounts/ssh {"type":"ssh"}'], include: /^\/ssh\/(?:config|lookup|verify|creds)/ },
  "transit-more": { setup: ['POST sys/mounts/transit {"type":"transit"}', 'POST transit/keys/a {"type":"aes256-gcm96"}'], include: /^\/transit\/.*(?:import|restore|cache|byok|config)/ },
  "database-more": { setup: ['POST sys/mounts/database {"type":"database"}', 'POST database/config/d {"plugin_name":"postgresql-database-plugin","verify_connection":false,"allowed_roles":"*","connection_url":"postgresql://u:p@127.0.0.1:1/x"}'], include: /^\/database\/(?:static-|reset|rotate|creds|reload)/ },
  admin: { setup: [], include: /^\/sys\/(?:audit|plugins|rekey|generate-root|replication|namespaces|managed-keys|config\/reload|audit-hash|host-info|storage)/, exclude: /snapshot|rekey\/backup/ },
  tools: { setup: [], include: /^\/sys\/(?:tools|wrapping|leases|config\/(?:cors|ui|group)|internal\/counters\/(?:config|entities|tokens))(?:\/|$)/, exclude: /tools\/random|tidy|count$/ },
};
const NAMES = ["a", "b", "c", "a", "b", "p", "default", "root", "A", "a-b", "a.b", "é", "a b", "x/y"];
const STRINGS = ["", "a", "b", "foo", "1", "0", "-1", "true", "a,b", "é", " x ", "{}", "YWJj"];
const ODD: unknown[] = [null, 5, -1, 1.5, true, false, "", [], {}, ["a"], ["a", 1], { a: "b" }, { a: 1 }, "x", "0x10", 1e21];
const DURATIONS: unknown[] = ["1h", "30s", "0", "", 60, "60", "24h", "1d", "-1s", "1x", "1.5h", 0, "8760h", null, "100000h", "1h30m"];
const POLICIES: unknown[] = ["p", "p,q", ["p"], ["p", "default"], "root", [], "", ["P", "p"], null, "response-wrapping"];

interface Schema { type?: string; enum?: unknown[]; format?: string; default?: unknown }
function valueOf(name: string, schema: Schema): unknown {
  if (chance(0.12)) return pick(ODD);
  if (schema.enum && chance(0.8)) return pick(schema.enum);
  if (/ttl|period|duration|interval|_after|_before/.test(name) && chance(0.85)) return pick(DURATIONS);
  if (/policies/.test(name)) return pick(POLICIES);
  if (/cidr/.test(name) && chance(0.85)) return pick<unknown>(["127.0.0.1/32", ["127.0.0.0/8"], "10.0.0.0/8,127.0.0.1", "::1", "x", [], "", ["127.0.0.1", "300.1.1.1"]]);
  if (name === "group_by") return pick(["ip", "", "foo", "0"]);
  if (/token_type/.test(name) && chance(0.8)) return pick(["service", "batch", "default", "default-service", "default-batch", ""]);
  if (name === "type" && chance(0.7)) return pick(["kv", "aes256-gcm96", "userpass", "internal", "external", "ed25519", "rate-limit", "transit", "service"]);
  if (/plaintext|input|ciphertext|context|nonce/.test(name) && chance(0.8)) return pick(["YWJj", "", "AAAA", "x", "YWJjZGVmZ2hpamts"]);
  switch (schema.type) {
    case "integer": return pick<unknown>([0, 1, 2, 5, 100, -1, "3", "", "x", 1.5]);
    case "number": return pick<unknown>([0, 1, 2.5, 100, -1, "3", "x"]);
    case "boolean": return pick<unknown>([true, false, true, false, "true", "0", "x", 1]);
    case "array": return pick<unknown>([["a"], ["a", "b"], "a,b", [], "", ["b", "b"], [1, 2], [""]]);
    case "object": return pick<unknown>([{ a: "b" }, { a: "1", b: "2" }, {}, { a: 1 }, "a=b", ["a=b", "c=d"], { "": "x" }]);
    default: return pick(STRINGS);
  }
}

const { setup, include, exclude } = AREAS[area] ?? (() => { throw new Error(`areas: ${Object.keys(AREAS).join(", ")}`); })();
for (const line of setup) {
  const [method = "", path = "", ...json] = line.split(" ");
  if (method === "WAIT") await new Promise((done) => setTimeout(done, Number(path)));
  else await fetch(`${url}/v1/${path}`, { method, headers: { "X-Vault-Token": "root" }, body: json.join(" ") });
}
const description = (await (await fetch(`${url}/v1/sys/internal/specs/openapi`, { headers: { "X-Vault-Token": "root" } })).json()) as {
  paths: Record<string, Record<string, any>>; components: { schemas: Record<string, { properties?: Record<string, Schema> }> };
};
const operations = Object.entries(description.paths).filter(([path]) => include.test(path) && !exclude?.test(path)).flatMap(([path, methods]) => ["get", "post", "delete", "patch"].filter((m) => methods[m]).flatMap((method) => {
  const list = method === "get" && (methods[method].parameters ?? []).some((p: any) => p.name === "list" && p.schema?.enum);
  let body = methods[method].requestBody?.content?.["application/json"]?.schema ?? methods[method].requestBody?.content?.["application/merge-patch+json"]?.schema;
  if (body?.$ref) body = description.components.schemas[body.$ref.split("/").pop()];
  // Writes come more often, because they change what later requests find.
  return Array.from({ length: method === "post" ? 4 : 1 }, () => ({ path, method: list ? "LIST" : method.toUpperCase(), fields: Object.entries((body?.properties ?? {}) as Record<string, Schema>) }));
}));
if (operations.length === 0) throw new Error(`nothing found for ${area}`);
console.log(`# ${area}, seed ${seed}`);
for (const line of setup) console.log(line);
if (count !== "sweep") for (let i = 0; i < Number(count); i++) {
  const { path, method, fields } = pick(operations);
  // Vault keeps the capital letters of a name on these paths and so changes another entry than the caller means.
  const plain = /^\/auth\/(?:userpass\/users|approle\/role)\/\{\w+\}\/./.test(path);
  const target = path.slice(1).replace(/\{(\w+)\}/g, () => encodeURIComponent(plain ? pick(NAMES).toLowerCase() : pick(NAMES)).replace(/%2F/g, "/"));
  const body = fields.length > 0 ? Object.fromEntries(some(fields, 0).slice(0, int(0, chance(0.3) ? 9 : 4)).map(([name, schema]) => [name, valueOf(name, schema)])) : undefined;
  console.log(`${method} ${target}${body ? ` ${JSON.stringify(body)}` : ""}`);
}

/** Only a few issuers may share a name and a key, so the last one goes before the next one comes. */
const NEW_ROOT = /^pki\/(?:root|issuers)\/(?:.*\/)?(?:root\/)?existing$(?<!intermediate\/existing)/;

/** What an endpoint needs next to the field in question. */
function baseOf(path: string): Record<string, unknown> {
  const BASES: [RegExp, Record<string, unknown>][] = [
    [/^sys\/mounts\/a$/, { type: "kv" }], [/^sys\/auth\/a$/, { type: "userpass" }], [/^sys\/policies\/acl\/a$/, { policy: 'path "a" { capabilities = ["read"] }' }], [/^sys\/policies\/password\/a$/, { policy: 'length = 20\nrule "charset" { charset = "abc" }' }],
    [/^sys\/quotas\/rate-limit\/a$/, { rate: 10 }], [/^auth\/userpass\/users\/a$/, { password: "p" }], [/^auth\/jwt\/role\/a$/, { role_type: "jwt", user_claim: "sub", bound_audiences: "x" }],
    [/^auth\/kubernetes\/role\/a$/, { bound_service_account_names: "a", bound_service_account_namespaces: "b" }], [/^totp\/keys\/a$/, { generate: true, issuer: "i", account_name: "a" }],
    [/^ssh\/roles\/a$/, { key_type: "ca", allow_user_certificates: true }], [/^pki\/issue(?:r\/a\/issue)?\/a$/, { common_name: "x.test", ttl: "1h" }], [/^database\/roles\/a$/, { db_name: "d", creation_statements: "x" }],
    [/^database\/config\/a$/, { plugin_name: "postgresql-database-plugin", verify_connection: false, connection_url: "postgresql://u:p@127.0.0.1:1/x" }], [/^transit\/(?:encrypt|datakey|sign|hmac)\//, { plaintext: "YWJj", input: "YWJj" }], [/^kv\/data\/a$/, { data: { a: "b" } }],
    [NEW_ROOT, { common_name: "x.test", issuer_name: "x" }], [/^pki\/(?:intermediate|issuers)\/(?:.*\/)?existing$/, { common_name: "x.test" }],
    [/^ssh\/sign\/a$/, { public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEcMHWpDIRqDZWfJcRyJQVkOoXBMtgBBcVLyMTZTJYXM" }],
  ];
  return BASES.find(([pattern]) => pattern.test(path))?.[1] ?? {};
}

function sweep(): void {
  const values: unknown[] = [...ODD, "5", "true", "1h", "1x", "9999999h", " a ", "a,b", "é", [""], [null], [[]], { a: null }, { a: ["b"] }, 9223372036854776000, "\u0000", "a\nb"];
  const seen = new Set<string>();
  for (const { path, method, fields } of operations) {
    const target = path.slice(1).replace("{exported}", "existing").replace(/\{\w+\}/g, "a");
    if ((method !== "POST" && method !== "PATCH") || seen.has(`${method} ${target}`)) continue;
    seen.add(`${method} ${target}`);
    const has = (other: string): boolean => operations.some((one) => one.path === path && one.method === other);
    const base = baseOf(target);
    const inPath = new Set([...path.matchAll(/\{(\w+)\}/g)].map((match) => match[1]));
    for (const [name] of fields) for (const value of inPath.has(name) ? [] : values) {
      if (has("DELETE") && method === "POST") console.log(`DELETE ${target}`);
      if (NEW_ROOT.test(target)) console.log("DELETE pki/issuer/x");
      console.log(`${method} ${target} ${JSON.stringify({ ...base, [name]: value })}`);
      if (has("GET")) console.log(`GET ${target}`);
    }
  }
}

if (count === "sweep") sweep();
