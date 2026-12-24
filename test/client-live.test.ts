// Runs every area of the client against a server. Give it a fresh dev server:
//   VAULT_TEST_ADDR=http://127.0.0.1:8200 VAULT_TEST_TOKEN=root node --test test/client-live.test.ts
import assert from "node:assert/strict";
import { createHash, createPrivateKey, generateKeyPairSync, randomBytes } from "node:crypto";
import { after, describe, it } from "node:test";
import { VaultClient, isVaultError, type VaultErrorCode } from "../src/client/index.ts";
import { shape } from "./client-support.ts";

const address = process.env["VAULT_TEST_ADDR"];
const run = randomBytes(4).toString("hex");
const only = process.env["VAULT_TEST_ONLY"]?.split(",");
const skip = (area: string): boolean | string => address === undefined ? "VAULT_TEST_ADDR is not set" : only !== undefined && !only.includes(area);
const vault = address === undefined ? undefined! : new VaultClient({ address, token: process.env["VAULT_TEST_TOKEN"] ?? "root", retries: 0 });
const mounted: [("mounts" | "auth"), string][] = [];

async function mount(kind: "mounts" | "auth", type: string, options?: Record<string, string>): Promise<string> {
  const path = `${type}-${run}`;
  await vault.sys[kind].enable(path, { type, ...(options ? { options } : {}) });
  mounted.push([kind, path]);
  return path;
}

const code = (wanted: VaultErrorCode) => (error: unknown): boolean => {
  assert.ok(isVaultError(error), String(error));
  assert.equal(error.code, wanted, error.message);
  return true;
};

// The timers of the client let the process end, so the tests hold it.
const hold = setInterval(() => undefined, 60_000);

after(async () => {
  clearInterval(hold);
  for (const [kind, path] of mounted) await vault.sys[kind].disable(path);
  await vault?.close();
});

describe("kv", { skip: skip("kv") }, () => {
  it("version 2", async () => {
    const kv = vault.kv(await mount("mounts", "kv", { version: "2" }));
    // A new versioned mount upgrades for a moment.
    for (let i = 0; ; i++) {
      try {
        await kv.write("app/one", { user: "a", snake_case: 1, nested: { some_key: true } });
        break;
      } catch (error) {
        if (i > 20) throw error;
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
    }
    const first = await kv.readOrThrow<{ user: string; snake_case: number }>("app/one");
    assert.deepEqual(first.data, { user: "a", snake_case: 1, nested: { some_key: true } });
    shape("KvSecret", first);
    assert.equal(typeof first.raw["request_id"], "string");
    assert.equal(JSON.stringify(first).includes("request_id"), false);
    const second = shape("KvVersion", await kv.write("app/one", { user: "b" }, { cas: 1 }));
    assert.equal(second.version, 2);
    await assert.rejects(kv.write("app/one", {}, { cas: 1 }), code("CAS_MISMATCH"));
    assert.equal((await kv.patch("app/one", { extra: true, user: null })).version, 3);
    assert.deepEqual((await kv.read("app/one"))?.data, { extra: true });
    await assert.rejects(kv.patch("app/none", { a: 1 }), code("NOT_FOUND"));
    assert.deepEqual((await kv.read("app/one", { version: 1 }))?.data["user"], "a");
    assert.equal(await kv.read("app/none"), undefined);
    await assert.rejects(kv.readOrThrow("app/none"), code("NOT_FOUND"));
    await assert.rejects(vault.kv("nowhere").read("x"), code("UNKNOWN_ROUTE"));
    const subkeys = shape("KvSubkeys", await kv.readSubkeys("app/one", { version: 1 }));
    assert.deepEqual(subkeys.subkeys, { user: null, snake_case: null, nested: { some_key: null } });
    await kv.writeMetadata("app/one", { maxVersions: 5, customMetadata: { team_name: "x", other: "y" }, deleteVersionAfter: "1h" });
    await kv.patchMetadata("app/one", { customMetadata: { other: null } });
    const metadata = shape("KvMetadata", await kv.readMetadata("app/one"));
    assert.deepEqual(metadata.customMetadata, { team_name: "x" });
    assert.equal(metadata.currentVersion, 3);
    shape("KvVersionInfo", metadata.versions["1"]);
    // Vault from 1.21 on says who wrote a version.
    const { createdBy } = metadata.versions["1"]!;
    if (createdBy) shape("KvActor", createdBy);
    await kv.delete("app/one");
    assert.equal(await kv.read("app/one"), undefined);
    await kv.undelete("app/one", [3]);
    assert.ok(await kv.read("app/one"));
    await kv.delete("app/one", { versions: [1, 2] });
    await kv.destroy("app/one", [1]);
    assert.equal((await kv.readMetadata("app/one"))?.versions["1"]?.destroyed, true);
    await kv.delete("app/one");
    // A deleted secret still counts its versions.
    assert.equal((await kv.update<{ n: number }>("app/one", (now) => ({ n: (now?.n ?? 0) + 1 }))).version, 4);
    await Promise.all(Array.from({ length: 8 }, () => kv.update<{ n: number }>("app/count", (now) => ({ n: (now?.n ?? 0) + 1 }))));
    assert.equal((await kv.read<{ n: number }>("app/count"))?.data.n, 8);
    await kv.write("app/deep/x y/z?&#ü%", { ok: true });
    assert.equal((await kv.read("app/deep/x y/z?&#ü%"))?.data["ok"], true);
    assert.deepEqual(await kv.list("app"), ["count", "deep/", "one"]);
    assert.deepEqual(await kv.list("none"), []);
    const all: string[] = [];
    for await (const path of kv.walk("", { pageSize: 1 })) all.push(path);
    assert.deepEqual(all, ["app/count", "app/deep/x y/z?&#ü%", "app/one"]);
    await kv.config.write({ maxVersions: 3, deleteVersionAfter: "2h" });
    const { maxVersions, casRequired, deleteVersionAfter } = shape("KvConfig", await kv.config.read());
    assert.deepEqual([maxVersions, casRequired, deleteVersionAfter], [3, false, "2h0m0s"]);
    await kv.deleteAll("app/one");
    assert.equal(await kv.readMetadata("app/one"), undefined);
  });

  it("version 1 and cubbyhole", async () => {
    const path = `kv1-${run}`;
    await vault.sys.mounts.enable(path, { type: "kv" });
    mounted.push(["mounts", path]);
    const kv = vault.kvV1(path);
    await kv.write("a/b", { some_key: 1 });
    const secret = await kv.readOrThrow("a/b");
    assert.deepEqual(secret.data, { some_key: 1 });
    assert.ok(secret.leaseDuration > 0);
    assert.deepEqual(await kv.list("a"), ["b"]);
    await kv.delete("a/b");
    assert.equal(await kv.read("a/b"), undefined);
    await vault.cubbyhole.write("mine", { some_key: 1 });
    assert.deepEqual((await vault.cubbyhole.read("mine"))?.data, { some_key: 1 });
    assert.deepEqual(await vault.cubbyhole.list(), ["mine"]);
    await vault.cubbyhole.delete("mine");
    assert.equal(await vault.cubbyhole.read("mine"), undefined);
  });
});

describe("transit", { skip: skip("transit") }, () => {
  it("encrypts, signs and hashes", async () => {
    const transit = vault.transit(await mount("mounts", "transit"));
    await transit.keys.write("aes", { type: "aes256-gcm96", exportable: true, allowPlaintextBackup: true });
    shape("TransitKey", await transit.keys.read("aes"));
    assert.equal(await transit.keys.read("none"), undefined);
    const one = shape("Ciphertext", await transit.encrypt("aes", "grüße", { associatedData: "row 1" }));
    assert.equal(await transit.decryptText("aes", one.ciphertext, { associatedData: "row 1" }), "grüße");
    await assert.rejects(transit.decrypt("aes", one.ciphertext, { associatedData: "row 2" }), code("BAD_REQUEST"));
    const bytes = new Uint8Array(100_000).map((_, i) => i);
    assert.deepEqual(await transit.decrypt("aes", (await transit.encrypt("aes", bytes)).ciphertext), bytes);
    const batch = await transit.encryptBatch("aes", [{ plaintext: "a" }, { plaintext: "b" }]);
    const texts = batch.map((item) => item.error ?? item.ciphertext);
    const back = await transit.decryptBatch("aes", [{ ciphertext: texts[0]! }, { ciphertext: "vault:v1:bad" }, { ciphertext: texts[1]! }]);
    assert.deepEqual(back.map((item) => item.error === undefined ? new TextDecoder().decode(item.plaintext) : "failed"), ["a", "failed", "b"]);
    assert.equal((await transit.keys.rotate("aes")).latestVersion, 2);
    assert.match((await transit.rewrap("aes", texts[0]!)).ciphertext, /^vault:v2:/);
    assert.deepEqual((await transit.rewrapBatch("aes", [{ ciphertext: texts[0]! }])).map((item) => item.error ?? item.keyVersion), [2]);
    const dataKey = await transit.createDataKey("aes", { bits: 512 });
    assert.equal(dataKey.plaintext.length, 64);
    assert.deepEqual(await transit.decrypt("aes", dataKey.ciphertext), dataKey.plaintext);
    shape("Ciphertext", await transit.createWrappedDataKey("aes"));
    const hmac = await transit.hmac("aes", "x", { algorithm: "sha2-512" });
    assert.equal(await transit.verifyHmac("aes", "x", hmac, { algorithm: "sha2-512" }), true);
    assert.equal(await transit.verifyHmac("aes", "y", hmac, { algorithm: "sha2-512" }), false);
    assert.equal(await transit.hash("hi"), createHash("sha256").update("hi").digest("hex"));
    assert.equal((await transit.random(48)).length, 48);
    assert.equal((await transit.random(8, { source: "all" })).length, 8);
    await transit.keys.configure("aes", { minDecryptionVersion: 2, minEncryptionVersion: 2, deletionAllowed: true });
    await transit.keys.trim("aes", 2);
    assert.deepEqual(Object.keys(await transit.keys.export("aes", "encryption-key")), ["2"]);
    const backup = await transit.keys.backup("aes");
    await transit.keys.restore(backup, { name: "copy" });
    assert.deepEqual(await transit.keys.list(), ["aes", "copy"]);
    await transit.keys.delete("aes");

    await transit.keys.write("ec", { type: "ecdsa-p256" });
    const info = shape("TransitKey", await transit.keys.read("ec"));
    shape("TransitPublicKey", info.keys["1"] as object);
    const signature = shape("Signature", await transit.sign("ec", "text", { marshalingAlgorithm: "jws" }));
    assert.equal(await transit.verify("ec", "text", signature.signature, { marshalingAlgorithm: "jws" }), true);
    assert.equal(await transit.verify("ec", "else", signature.signature, { marshalingAlgorithm: "jws" }), false);
    const signatures = await transit.signBatch("ec", [{ input: "a" }, { input: "b" }]);
    const checks = await transit.verifyBatch("ec", signatures.map((item, i) => ({ input: i === 0 ? "a" : "wrong", signature: item.error ?? item.signature })));
    assert.deepEqual(checks.map((check) => check.valid), [true, false]);
    assert.match(await transit.keys.createCsr("ec"), /BEGIN CERTIFICATE REQUEST/);

    const own = randomBytes(32);
    await transit.keys.import("own", own, { type: "aes256-gcm96", exportable: true, allowRotation: true });
    assert.deepEqual(Buffer.from((await transit.keys.export("own", "encryption-key"))["1"]!, "base64"), own);
    await transit.keys.importVersion("own", randomBytes(32));
    assert.equal((await transit.keys.read("own"))?.latestVersion, 2);
    const pair = generateKeyPairSync("rsa", { modulusLength: 2048 });
    await transit.keys.import("rsa", pair.privateKey.export({ type: "pkcs8", format: "der" }), { type: "rsa-2048", exportable: true });
    const exported = createPrivateKey((await transit.keys.export("rsa", "signing-key", { version: 1 }))["1"]!);
    assert.equal(exported.equals(pair.privateKey), true);
    await transit.keyDefaults.write({ disableUpsert: true });
    assert.equal((await transit.keyDefaults.read())?.disableUpsert, true);
    await assert.rejects(transit.encrypt("unknown", "x"), code("BAD_REQUEST"));
    await transit.cache.write({ size: 20 });
    assert.equal((await transit.cache.read())?.size, 20);
    await transit.keys.write("derived", { derived: true, convergentEncryption: true });
    const context = "tenant 1";
    assert.equal((await transit.encrypt("derived", "same", { context })).ciphertext, (await transit.encrypt("derived", "same", { context })).ciphertext);
  });
});

describe("pki", { skip: skip("pki") }, () => {
  it("runs a certificate authority", async () => {
    const pki = vault.pki(await mount("mounts", "pki"));
    await vault.sys.mounts.tune(pki.mount, { maxLeaseTtl: "87600h" });
    assert.equal(await pki.readCa(), undefined);
    await pki.config.urls.write({ issuingCertificates: ["http://a/ca"], crlDistributionPoints: ["http://a/crl"] });
    shape("PkiUrls", await pki.config.urls.read());
    const root = shape("PkiRoot", await pki.generateRoot("internal", { commonName: "Root", ttl: "8760h", keyType: "ec", issuerName: "root-a", altNames: ["root.example.com"] }));
    assert.match((await pki.readCa())!, /BEGIN CERTIFICATE/);
    assert.match((await pki.readCaChain())!, /BEGIN CERTIFICATE/);
    await pki.roles.write("web", { allowedDomains: ["example.com"], allowSubdomains: true, keyType: "ec", maxTtl: "72h" });
    shape("PkiRole", await pki.roles.read("web"));
    const role = await pki.roles.readOrThrow("web");
    assert.equal(role.maxTtl, 259_200);
    const leaf = shape("PkiCertificate", await pki.issue("web", { commonName: "www.example.com", altNames: ["a.example.com", "b.example.com"], ipSans: ["127.0.0.1"], ttl: "1h" }));
    assert.ok(leaf.expiration > Date.now() / 1000);
    shape("PkiStoredCertificate", await pki.readCertificate(leaf.serialNumber));
    assert.equal(await pki.readCertificate("00:11"), undefined);
    assert.ok((await pki.listCertificates()).includes(leaf.serialNumber));
    assert.ok((await pki.revoke(leaf.serialNumber)).revocationTime > 0);
    assert.deepEqual(await pki.listCertificates({ revoked: true }), [leaf.serialNumber]);
    assert.match((await pki.readCrl())!, /BEGIN X509 CRL/);
    assert.match(await pki.issuers.readCrl("default"), /BEGIN X509 CRL/);
    await pki.rotateCrl();
    const child = shape("PkiCsr", await pki.generateIntermediate("internal", { commonName: "Child", keyType: "ec" }));
    const signed = shape("PkiSigned", await pki.signIntermediate(child.csr, { commonName: "Child", ttl: "4380h" }));
    const imported = shape("PkiImport", await pki.setSignedIntermediate([signed.certificate, ...(signed.caChain ?? [])].join("\n")));
    const issuer = imported.importedIssuers![0]!;
    await pki.issuers.patch(issuer, { issuerName: "child" });
    shape("PkiIssuer", await pki.issuers.read("child"));
    const issuers = await pki.issuers.listDetails();
    shape("PkiIssuerSummary", issuers[root.issuerId]!);
    assert.equal((await pki.issue("web", { commonName: "x.example.com" }, { issuer: "child" })).issuingCa.trim(), signed.certificate.trim());
    await pki.issuers.writeDefault("child");
    assert.equal(await pki.issuers.readDefault(), issuer);
    const keys = await pki.keys.listDetails();
    shape("PkiKeySummary", Object.values(keys)[0]!);
    shape("PkiKey", await pki.keys.read(root.keyId));
    shape("PkiNewKey", await pki.keys.generate("exported", { keyType: "ed25519", keyName: "spare" }));
    await pki.keys.delete("spare");
    shape("PkiCrl", await pki.config.crl.read());
    await pki.config.crl.write({ expiry: "24h", autoRebuild: true, autoRebuildGracePeriod: "1h" });
    await pki.config.cluster.write({ path: `${address}/v1/${pki.mount}` });
    shape("PkiCluster", await pki.config.cluster.read());
    await pki.config.acme.write({ enabled: true });
    shape("PkiAcme", await pki.config.acme.read());
    const eab = shape("PkiEab", await pki.createEab());
    shape("PkiEabSummary", (await pki.listEabs())[eab.id]!);
    await pki.deleteEab(eab.id);
    await pki.config.autoTidy.write({ enabled: true, tidyCertStore: true, intervalDuration: "12h" });
    shape("PkiAutoTidy", await pki.config.autoTidy.read());
    await pki.tidy({ tidyCertStore: true, tidyRevokedCerts: true });
    shape("PkiTidyStatus", await pki.readTidyStatus());
    const pem = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    shape("PkiNewKey", await pki.keys.import(pem, { keyName: "mine" }));
    const next = shape("PkiRoot", await pki.rotateRoot("exported", { commonName: "Root 2", keyType: "ec", issuerName: "next" }));
    assert.match(next.privateKey!, /PRIVATE KEY/);
    await pki.replaceRoot();
    assert.equal(await pki.issuers.readDefault(), next.issuerId);
    shape("PkiIssuer", await pki.issuers.revoke("child"), []);
    await pki.deleteRoot();
  });
});

describe("ssh and totp", { skip: skip("ssh") }, () => {
  it("signs keys and makes passwords", async () => {
    const ssh = vault.ssh(await mount("mounts", "ssh"));
    assert.equal(await ssh.ca.readPublicKey(), undefined);
    assert.match((await ssh.ca.write({ keyType: "ed25519" }))!, /^ssh-ed25519 /);
    assert.match((await ssh.ca.readPublicKey())!, /^ssh-ed25519 /);
    await ssh.roles.write("admin", { keyType: "ca", allowUserCertificates: true, allowedUsers: ["ubuntu", "root"], defaultExtensions: { "permit-pty": "" }, ttl: "30m" });
    const role = shape("SshRole", await ssh.roles.read("admin"));
    assert.deepEqual([role.allowedUsers, role.defaultExtensions, role.ttl], ["ubuntu,root", { "permit-pty": "" }, 1800]);
    const pair = shape("SshKeyPair", await ssh.issue("admin", { keyType: "ed25519", validPrincipals: ["ubuntu"] }));
    const signed = shape("SshCertificate", await ssh.sign("admin", pair.signedKey.replace(/.*/, () => "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ8cN6sTgO4hBpcIZEVFgXIwxZ1L7bGXCXCaCVhtMmCr"), { validPrincipals: ["ubuntu", "root"] }));
    assert.match(signed.signedKey, /^ssh-ed25519-cert/);
    await ssh.roles.write("otp", { keyType: "otp", defaultUser: "ubuntu", cidrList: ["10.0.0.0/8"] });
    shape("SshRole", await ssh.roles.read("otp"));
    const kinds = await ssh.roles.listDetails();
    assert.deepEqual([kinds["admin"]?.keyType, kinds["otp"]?.keyType], ["ca", "otp"]);
    const otp = shape("SshOtp", await ssh.createOtp("otp", { ip: "10.1.2.3" }));
    assert.ok(otp.lease.id.includes("creds/otp"));
    assert.deepEqual({ ...await ssh.verifyOtp(otp.key) }, { ip: "10.1.2.3", username: "ubuntu", roleName: "otp" });
    assert.deepEqual(await ssh.lookup("10.1.2.3"), ["otp"]);
    await ssh.writeZeroAddressRoles(["otp"]);
    assert.deepEqual(await ssh.readZeroAddressRoles(), ["otp"]);
    await ssh.ca.delete();
  });

  it("makes codes", async () => {
    const totp = vault.totp(await mount("mounts", "totp"));
    const made = shape("TotpEnrolment", await totp.createKey("a", { generate: true, issuer: "Shop", accountName: "ada", period: 60 }));
    assert.match(made.url!, /^otpauth:/);
    assert.equal(shape("TotpKey", await totp.keys.read("a")).period, 60);
    const current = await totp.createCode("a");
    assert.equal(await totp.validate("a", current), true);
    assert.equal(await totp.validate("a", current === "000000" ? "000001" : "000000"), false);
    assert.deepEqual(Object.keys(await totp.createKey("b", { url: made.url!, issuer: "Shop", accountName: "ada" })), []);
    assert.deepEqual(await totp.keys.list(), ["a", "b"]);
  });
});

describe("database", { skip: skip("database") || (process.env["VAULT_TEST_POSTGRES"] === undefined ? "VAULT_TEST_POSTGRES is not set" : false) }, () => {
  it("makes users and keeps them fresh", async () => {
    const database = vault.database(await mount("mounts", "database"));
    const server = new URL(process.env["VAULT_TEST_POSTGRES"]!);
    await database.connections.write("main", {
      pluginName: "postgresql-database-plugin", allowedRoles: ["*"], connectionUrl: `postgresql://{{username}}:{{password}}@${server.host}${server.pathname}?sslmode=disable`,
      username: server.username, password: server.password,
    });
    shape("DatabaseConnection", await database.connections.read("main"), ["disableAutomatedRotation", "rotationPeriod", "rotationPolicy", "rotationSchedule", "rotationWindow", "verifyConnection"]);
    await database.roles.write("app", { dbName: "main", creationStatements: ["CREATE ROLE \"{{name}}\" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'"], defaultTtl: "3s", maxTtl: "6s" });
    shape("DatabaseRole", await database.roles.read("app"));
    const user = shape("DatabaseCredentials", await database.createCredentials("app"));
    assert.equal(user.lease.duration, 3);
    shape("LeaseInfo", await vault.sys.leases.lookup(user.lease.id));
    await vault.sys.leases.revoke(user.lease.id);
    assert.equal(await vault.sys.leases.lookup(user.lease.id), undefined);

    const seen: string[] = [];
    let renewed = 0;
    const watched = await vault.watchSecret(() => database.createCredentials("app"));
    seen.push(watched.value.username);
    watched.on("renewed", () => { renewed++; });
    await new Promise<void>((resolve, reject) => {
      watched.on("failed", reject);
      watched.on("change", (next) => { seen.push(next.username); resolve(); });
    });
    await watched.close();
    assert.equal(new Set(seen).size, 2);
    assert.ok(renewed >= 1);
    // The server ends them in the background.
    for (let i = 0; i < 50 && (await vault.sys.leases.list(`${database.mount}/creds/app`)).length > 0; i++) await new Promise((resolve) => setTimeout(resolve, 100));
    assert.deepEqual(await vault.sys.leases.list(`${database.mount}/creds/app`), []);

    await database.staticRoles.write("fixed", { dbName: "main", username: process.env["VAULT_TEST_POSTGRES_STATIC"] ?? "fixed", rotationPeriod: "5s" });
    shape("DatabaseStaticRole", await database.staticRoles.read("fixed"));
    const fixed = shape("DatabaseStaticCredentials", await database.readStaticCredentials("fixed"));
    await database.rotateStaticRole("fixed");
    assert.notEqual((await database.readStaticCredentials("fixed"))?.password, fixed.password);
    await database.resetConnection("main");
  });
});

describe("auth", { skip: skip("auth") }, () => {
  it("tokens", async () => {
    const { token } = vault.auth;
    const made = shape("AuthInfo", await token.create({ policies: ["default"], ttl: "1h", meta: { some_key: "x" }, displayName: "me" }));
    assert.deepEqual(made.metadata, { some_key: "x" });
    const info = shape("TokenInfo", await token.lookup(made.clientToken));
    assert.equal(info.meta?.["some_key"], "x");
    shape("TokenInfo", await token.lookupAccessor(made.accessor));
    shape("TokenInfo", await token.lookupSelf());
    assert.equal(await token.lookup("hvs.nothing"), undefined);
    assert.equal(await token.lookupAccessor("nothing"), undefined);
    assert.equal((await token.renew(made.clientToken, "2h")).leaseDuration, 7200);
    shape("AuthInfo", await token.renewAccessor(made.accessor));
    await token.roles.write(`r-${run}`, { allowedPolicies: ["default"], tokenPeriod: "1h", orphan: true });
    shape("TokenRole", await token.roles.read(`r-${run}`), ["explicitMaxTtl", "period"]);
    assert.equal((await token.create({}, { role: `r-${run}` })).orphan, true);
    await token.roles.delete(`r-${run}`);
    await token.revoke(made.clientToken);
    assert.equal(await token.lookup(made.clientToken), undefined);
    assert.ok((await token.listAccessors()).length > 0);
    // OpenBao does not say more about an unknown token.
    await assert.rejects(vault.with({ token: "hvs.nothing" }).auth.token.lookupSelf(), (error) => isVaultError(error, "INVALID_TOKEN", "PERMISSION_DENIED"));
    await assert.rejects(vault.with({ token: null }).kv().read("x"), code("PERMISSION_DENIED"));
  });

  it("approle, with a wrapped secret id", async () => {
    const mountPath = await mount("auth", "approle");
    const approle = vault.auth.approle(mountPath);
    await approle.roles.write("app", { tokenPolicies: ["default"], tokenTtl: "1h", secretIdNumUses: 5 });
    shape("AppRole", await approle.roles.read("app"));
    const roleId = await approle.readRoleId("app");
    await assert.rejects(approle.readRoleId("none"), code("NOT_FOUND"));
    const wrapped = shape("WrappedToken", await vault.wrap("5m", (v) => v.auth.approle(mountPath).generateSecretId("app", { metadata: { some_key: "v" } })));
    assert.equal((await vault.sys.wrapping.lookup(wrapped.token))?.creationPath, `auth/${mountPath}/role/app/secret-id`);
    const reader = vault.with({ token: null });
    await assert.rejects(reader.sys.wrapping.unwrap(wrapped.token, { creationPath: "else" }), code("INVALID_DATA"));
    const again = shape("WrappedToken", await vault.sys.wrapping.rewrap(wrapped.token));
    const { data } = await reader.sys.wrapping.unwrap<{ secret_id: string }>(again.token, { creationPath: `auth/${mountPath}/role/app/secret-id` });
    await assert.rejects(reader.sys.wrapping.unwrap(again.token), (error) => isVaultError(error));
    const info = shape("AuthInfo", await approle.login({ roleId, secretId: data.secret_id }));
    assert.equal(info.metadata?.["some_key"], "v");
    const secretId = shape("SecretId", await approle.generateSecretId("app"));
    shape("SecretIdInfo", await approle.lookupSecretId("app", { secretId: secretId.secretId }));
    assert.equal((await approle.listSecretIdAccessors("app")).length, 2);
    await approle.destroySecretId("app", { accessor: secretId.secretIdAccessor });
    assert.equal(await approle.lookupSecretId("app", { secretId: secretId.secretId }), undefined);
    await approle.writeSecretId("app", "my-own-secret-id");
    const service = vault.with({ token: null });
    const session = await service.login.approle({ roleId, secretId: "my-own-secret-id" }, { mount: mountPath });
    assert.equal((await service.auth.token.lookupSelf()).accessor, session.info.accessor);
    await session.renew();
    const { token } = session;
    // The session logs in again when its token is gone, whatever the server says about it.
    await vault.auth.token.revoke(token);
    assert.ok((await service.auth.token.lookupSelf()).accessor);
    assert.notEqual(session.token, token);
    const last = session.token;
    await session.close();
    assert.equal(await vault.auth.token.lookup(last), undefined);
  });

  it("the other methods", async () => {
    const userpass = vault.auth.userpass(await mount("auth", "userpass"));
    await userpass.users.write("ada", { password: "one", tokenPolicies: ["default"] });
    shape("TokenFields", await userpass.users.read("ada"));
    await userpass.changePassword("ada", "two");
    await userpass.changePolicies("ada", ["default", "other"]);
    await assert.rejects(userpass.login({ username: "ada", password: "one" }), code("BAD_REQUEST"));
    assert.deepEqual((await userpass.login({ username: "ada", password: "two" })).policies, ["default", "other"]);
    if ((await vault.sys.plugins.list("auth")).includes("ldap")) {
      const ldap = vault.auth.ldap(await mount("auth", "ldap"));
      await ldap.config.write({ url: "ldap://127.0.0.1:1", userdn: "dc=x", requestTimeout: "5s", tokenPolicies: ["a"] });
      shape("LdapConfig", await ldap.config.read(), ["disableAutomatedRotation", "enableSamaccountnameLogin", "passwordPolicy", "rotationPeriod", "rotationPolicy", "rotationSchedule", "rotationUrl", "rotationWindow", "schema", "usePre111GroupCnBehavior"]);
      await ldap.groups.write("g", { policies: ["a", "b"] });
      assert.deepEqual((await ldap.groups.read("g"))?.policies, ["a", "b"]);
      await ldap.users.write("u", { policies: ["a"], groups: ["g", "h"] });
      assert.equal((await ldap.users.read("u"))?.groups, "g,h");
    }
    const jwt = vault.auth.jwt(await mount("auth", "jwt"));
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    assert.equal(await jwt.config.read(), undefined);
    await jwt.config.write({ jwtValidationPubkeys: [publicKey.export({ type: "spki", format: "pem" }).toString()], boundIssuer: "me" });
    shape("JwtConfig", await jwt.config.read(), ["unsupportedCriticalCertExtensions"]);
    await jwt.roles.write("r", { roleType: "jwt", userClaim: "sub", boundAudiences: ["vault"], boundClaims: { some_claim: "x" }, claimMappings: { some_claim: "some_note" }, tokenPolicies: ["default"] });
    const role = shape("JwtRole", await jwt.roles.read("r"));
    assert.deepEqual([role.boundClaims, role.claimMappings], [{ some_claim: "x" }, { some_claim: "some_note" }]);
    const part = (value: object): string => Buffer.from(JSON.stringify(value)).toString("base64url");
    const now = Math.floor(Date.now() / 1000);
    const head = `${part({ alg: "ES256" })}.${part({ iss: "me", sub: "ada", aud: "vault", iat: now, exp: now + 60, some_claim: "x" })}`;
    const { sign } = await import("node:crypto");
    const login = await jwt.login({ role: "r", jwt: `${head}.${sign("sha256", Buffer.from(head), { key: privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url")}` });
    assert.equal(login.metadata?.["some_note"], "x");
    const cert = vault.auth.cert(await mount("auth", "cert"));
    shape("CertConfig", await cert.config.read());
    await assert.rejects(cert.login(), code("BAD_REQUEST"));
    const kubernetes = vault.auth.kubernetes(await mount("auth", "kubernetes"));
    await kubernetes.config.write({ kubernetesHost: "https://127.0.0.1:1", kubernetesCaCert: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----", disableLocalCaJwt: true });
    shape("KubernetesConfig", await kubernetes.config.read());
    await kubernetes.roles.write("r", { boundServiceAccountNames: ["a"], boundServiceAccountNamespaces: ["b"], audience: "vault" });
    shape("KubernetesRole", await kubernetes.roles.read("r"));
  });
});

describe("identity", { skip: skip("identity") }, () => {
  it("entities, groups, factors and tokens", async () => {
    const { entities, entityAliases, groups, groupAliases, mfa, oidc } = vault.identity;
    const mountPath = await mount("auth", "userpass", {}).catch(async () => `userpass-${run}`);
    const { accessor } = (await vault.sys.auth.read(mountPath))!;
    const id = await entities.create({ name: `ada-${run}`, policies: ["default"], metadata: { some_key: "x" } });
    const aliasId = await entityAliases.create({ name: "ada", mountAccessor: accessor, canonicalId: id, customMetadata: { note_a: "x" } });
    shape("EntityAlias", await entityAliases.read(aliasId), ["mergedFromCanonicalIds", "externalId", "issuer", "namespaceId", "scimClientId"]);
    const entity = shape("Entity", await entities.read(`ada-${run}`), ["bucketKeyHash", "bucketKey", "mfaSecrets", "externalId", "issuer", "scimClientId"]);
    shape("EntityAlias", entity.aliases[0]!, ["mergedFromCanonicalIds", "externalId", "issuer", "namespaceId", "scimClientId"]);
    assert.equal(entity.metadata?.["some_key"], "x");
    assert.equal((await entities.lookup({ aliasName: "ada", aliasMountAccessor: accessor }))?.id, id);
    assert.equal(await entities.lookup({ name: "nobody" }), undefined);
    shape("EntitySummary", (await entities.listDetails())[id]!);
    await groups.write(`team-${run}`, { policies: ["a"], memberEntityIds: [id] });
    const group = shape("Group", await groups.read(`team-${run}`), ["scimClientId"]);
    shape("GroupSummary", (await groups.listDetails())[group.id]!);
    assert.equal((await groups.lookup({ id: group.id }))?.name, `team-${run}`);
    const external = await groups.create({ name: `ext-${run}`, type: "external" });
    const groupAlias = await groupAliases.create({ name: "g", mountAccessor: accessor, canonicalId: external });
    shape("GroupAlias", await groupAliases.read(groupAlias), ["mergedFromCanonicalIds", "externalId", "issuer", "namespaceId", "scimClientId", "customMetadata", "local", "lastUpdateTime"]);
    const other = await entities.create({ name: `other-${run}` });
    await entities.merge(id, [other]);
    assert.equal(await entities.readById(other), undefined);
    const method = await mfa.createMethod("totp", { issuer: "Vault", period: 30 });
    assert.equal((await mfa.readMethod(method))?.["issuer"], "Vault");
    assert.equal((await mfa.listMethods())[method]?.type, "totp");
    await vault.auth.userpass(mountPath).users.write("ada", { password: "p" });
    await vault.auth.userpass(mountPath).users.write("ada", { password: "p" });
    const { url } = await mfa.adminGenerateTotp(method, id);
    const totp = vault.totp(await mount("mounts", "totp").catch(() => `totp-${run}`));
    await totp.createKey("factor", { url });
    await mfa.enforcements.write(`e-${run}`, { mfaMethodIds: [method], authMethodAccessors: [accessor] });
    shape("MfaEnforcement", await mfa.enforcements.read(`e-${run}`), ["id", "namespaceId", "namespacePath"]);
    const user = vault.with({ token: null });
    await assert.rejects(user.login.userpass({ username: "ada", password: "p" }, { mount: mountPath }), code("MFA_REQUIRED"));
    const session = await user.login.userpass({ username: "ada", password: "p" }, { mount: mountPath, mfa: async (need) => {
      const { any } = need.mfaConstraints[`e-${run}`]!;
      shape("MfaMethodInfo", any[0]!);
      return { [any[0]!.id]: [await totp.createCode("factor")] };
    } });
    assert.equal(session.info.entityId, id);
    await session.close();
    await mfa.enforcements.delete(`e-${run}`);
    await mfa.adminDestroyTotp(method, id);
    await mfa.deleteMethod("totp", method);
    await oidc.keys.write(`k-${run}`, { allowedClientIds: ["*"], rotationPeriod: "1h", verificationTtl: "1h" });
    shape("OidcKey", await oidc.keys.read(`k-${run}`));
    await oidc.roles.write(`r-${run}`, { key: `k-${run}`, ttl: "5m" });
    shape("OidcRole", await oidc.roles.read(`r-${run}`));
    await vault.sys.policies.write(`oidc-${run}`, 'path "identity/oidc/token/*" { capabilities = ["read"] }');
    await entities.write(`ada-${run}`, { policies: [`oidc-${run}`] });
    const me = await vault.with({ token: null }).login.userpass({ username: "ada", password: "p" }, { mount: mountPath });
    const signed = await vault.with({ token: me.token }).identity.oidc.createToken(`r-${run}`);
    assert.equal(await oidc.introspect(signed.token), true);
    await oidc.clients.write(`c-${run}`, { key: `k-${run}`, redirectUris: ["http://x/y"], assignments: ["allow_all"], idTokenTtl: "30m", accessTokenTtl: "1h" });
    shape("OidcClient", await oidc.clients.read(`c-${run}`));
    await oidc.clients.delete(`c-${run}`);
    await oidc.roles.delete(`r-${run}`);
    await oidc.keys.delete(`k-${run}`);
    await entities.deleteById(id);
    await groups.delete(`team-${run}`);
    await groups.deleteById(external);
  });
});

describe("sys", { skip: skip("sys") }, () => {
  it("state and mounts", async () => {
    const { sys } = vault;
    shape("Health", await sys.health(), ["replicationPrimaryCanaryAgeMs"]);
    shape("SealStatus", await sys.readSealStatus(), ["removedFromCluster"]);
    shape("Leader", await sys.readLeader(), ["performanceStandbyLastRemoteWal"]);
    assert.equal(await sys.isInitialized(), true);
    shape("KeyStatus", await sys.readKeyStatus());
    shape("KeyRotation", await sys.keyRotation.read());
    const mounts = await sys.mounts.list();
    for (const info of Object.values(mounts)) shape("MountInfo", info);
    shape("MountTuning", mounts["cubbyhole/"]!.config);
    const path = await mount("mounts", "kv", { version: "1" }).catch(() => `kv-${run}`);
    shape("MountInfo", await sys.mounts.read(path));
    assert.equal(await sys.mounts.read("nowhere"), undefined);
    assert.equal(await sys.auth.read("nowhere"), undefined);
    for (const info of Object.values(await sys.auth.list())) shape("MountInfo", info);
    await sys.mounts.tune(path, { maxLeaseTtl: "2h", description: "hello", auditNonHmacRequestKeys: ["a"], listingVisibility: "unauth", passthroughRequestHeaders: ["x-a"] });
    const tuning = shape("MountTuning", await sys.mounts.readTuning(path));
    assert.deepEqual([tuning.maxLeaseTtl, tuning.description, tuning.auditNonHmacRequestKeys], [7200, "hello", ["a"]]);
    await sys.mounts.enable(`move-${run}`, { type: "kv", config: { defaultLeaseTtl: "1h" } });
    await sys.mounts.move(`move-${run}`, `moved-${run}`);
    assert.equal((await sys.mounts.read(`moved-${run}`))?.config.defaultLeaseTtl, 3600);
    await sys.mounts.disable(`moved-${run}`);
    await assert.rejects(sys.mounts.enable(path, { type: "kv" }), code("BAD_REQUEST"));
    const visible = await sys.listVisibleMounts();
    assert.ok(visible.secret[`${path}/`]);
  });

  it("policies, limits, audit and plugins", async () => {
    const { sys } = vault;
    await sys.policies.write(`p-${run}`, 'path "secret/*" { capabilities = ["read"] }');
    assert.match((await sys.policies.read(`p-${run}`))!, /capabilities/);
    await sys.policies.write(`j-${run}`, { path: { "secret/x": { capabilities: ["read", "list"] } } });
    const limited = await vault.auth.token.create({ policies: [`j-${run}`], ttl: "5m" });
    const rights = await sys.capabilities(["secret/x", "secret/y"], { of: { token: limited.clientToken } });
    assert.deepEqual(rights, { "secret/x": ["list", "read"], "secret/y": ["deny"] });
    assert.deepEqual(await sys.capabilities(["secret/x"], { of: { accessor: limited.accessor } }), { "secret/x": ["list", "read"] });
    assert.deepEqual(await sys.capabilities(["a"]), { a: ["root"] });
    await assert.rejects(vault.with({ token: limited.clientToken }).sys.policies.list(), code("PERMISSION_DENIED"));
    assert.ok((await sys.policies.list()).includes(`p-${run}`));
    await sys.policies.delete(`p-${run}`);
    assert.equal(await sys.policies.read(`p-${run}`), undefined);
    await sys.passwordPolicies.write(`w-${run}`, 'length = 30\nrule "charset" { charset = "ab" }');
    assert.match(await sys.passwordPolicies.generate(`w-${run}`), /^[ab]{30}$/);
    await sys.passwordPolicies.delete(`w-${run}`);
    await sys.quotas.rateLimits.write(`q-${run}`, { rate: 5000, interval: "2s" });
    shape("RateLimit", await sys.quotas.rateLimits.read(`q-${run}`));
    await sys.quotas.rateLimits.delete(`q-${run}`);
    shape("QuotaConfig", await sys.quotas.config.read());
    // OpenBao takes audit devices from its configuration only.
    const refused = await sys.audit.enable(`file-${run}`, { type: "file", options: { file_path: "/dev/null" } }).catch((error: unknown) => error);
    if (refused === undefined) {
      shape("AuditDevice", (await sys.audit.list())[`file-${run}/`]!);
      assert.match(await sys.audit.hash(`file-${run}`, "x"), /^hmac-sha256:/);
      await sys.audit.disable(`file-${run}`);
    } else assert.match(String(refused), /declarative/);
    assert.ok((await sys.plugins.list("auth")).includes("approle"));
    shape("PluginInfo", await sys.plugins.read("auth", "approle"));
    assert.deepEqual(await sys.plugins.listPins().catch((error: unknown) => { code("NOT_FOUND")(error); return []; }), []);
    assert.match(await sys.plugins.reload("secret", "kv").catch((error: unknown) => { code("NOT_FOUND")(error); return "-"; }), /-/);
    // Not every edition has namespaces.
    const team = await sys.namespaces.create(`ns-${run}`, { customMetadata: { some_key: "x" } }).catch((error: unknown) => { code("UNSUPPORTED_OPERATION")(error); });
    if (team) {
      shape("NamespaceInfo", team);
      assert.deepEqual((await sys.namespaces.read(`ns-${run}`))?.customMetadata, { some_key: "x" });
      assert.ok((await sys.namespaces.list()).includes(`ns-${run}/`));
      const inner = vault.with({ namespace: `ns-${run}` });
      await inner.sys.mounts.enable("kv", { type: "kv" });
      await inner.kvV1().write("a", { n: 1 });
      assert.deepEqual((await inner.kvV1().read("a"))?.data, { n: 1 });
      await sys.namespaces.delete(`ns-${run}`);
    }
  });

  it("leases, tools and settings", async () => {
    const { sys } = vault;
    await sys.leases.tidy();
    assert.ok(Array.isArray(await sys.leases.list()));
    assert.equal((await sys.random(20)).length, 20);
    assert.equal(await sys.hash("hi", { algorithm: "sha2-512" }), createHash("sha512").update("hi").digest("hex"));
    const wrapped = await sys.wrapping.wrap({ some_key: 1 }, "1m");
    assert.deepEqual((await sys.wrapping.unwrap(wrapped.token)).data, { some_key: 1 });
    const before = await sys.config.cors.read();
    await sys.config.cors.write({ allowedOrigins: ["https://a.example.com"] });
    assert.deepEqual(shape("Cors", await sys.config.cors.read()).allowedOrigins, ["https://a.example.com"]);
    if (before?.enabled) await sys.config.cors.write({ allowedOrigins: before.allowedOrigins! });
    else await sys.config.cors.delete();
    await sys.config.writeAuditedHeader("x-test", { hmac: true });
    assert.equal((await sys.config.listAuditedHeaders())["x-test"]?.hmac, true);
    await sys.config.deleteAuditedHeader("x-test");
    await sys.config.writeUiHeader("X-Own", ["a"]);
    assert.deepEqual(await sys.config.readUiHeader("X-Own"), ["a"]);
    assert.deepEqual(await sys.config.listUiHeaders(), ["X-Own"]);
    await sys.config.deleteUiHeader("X-Own");
    assert.ok(await sys.config.readState());
    const [logger] = Object.keys(await sys.readLogLevels());
    await sys.writeLogLevel("debug", { logger: logger! });
    await sys.resetLogLevels();
    assert.ok(Object.values(await sys.listVersions())[0]!.timestampInstalled);
    assert.ok((await sys.readHostInfo())["cpu"]);
    assert.ok((await sys.readOpenApi())["paths"]);
    await sys.readActivity();
    assert.equal((await sys.listLockedUsers()).total, 0);
    await sys.rotateKey();
    const work = setInterval(() => void sys.mounts.enable(`log-${run}`, { type: "kv" }).then(() => sys.mounts.disable(`log-${run}`)).catch(() => undefined), 200);
    const lines: string[] = [];
    for await (const line of sys.monitor({ logLevel: "trace", signal: AbortSignal.timeout(10_000) })) {
      lines.push(line);
      if (lines.length > 2) break;
    }
    clearInterval(work);
    assert.ok(lines.every((line) => line.length > 0));
  });
});
