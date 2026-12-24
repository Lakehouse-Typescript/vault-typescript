import assert from "node:assert/strict";
import { generateKeyPairSync, X509Certificate } from "node:crypto";
import { describe, mock, test } from "node:test";
import { pkiBackend } from "../src/builtin/logical/pki.ts";
import { parseDer, parsePem, readInteger, sequence, toPem } from "../src/crypto/asn1.ts";
import { createCrl, crlEntry, parseCrl, type ParsedCrl } from "../src/crypto/crl.ts";
import { OID, encodeName } from "../src/crypto/x509.ts";
import { LogicalError } from "../src/util/errors.ts";
import { testCsr } from "./csr.ts";
import { MountKit } from "./mount-kit.ts";

interface Issued { certificate: string; private_key: string; serial_number: string; ca_chain: string[]; issuing_ca: string }

const EC = { key_type: "ec", key_bits: 256 };

/** A mount with a root CA and the role "any". */
async function authority(role: Record<string, unknown> = {}): Promise<MountKit> {
  const kit = await MountKit.start(pkiBackend);
  await kit.write("root/generate/internal", { common_name: "Test Root", issuer_name: "root", ttl: "20h", ...EC });
  await kit.write("roles/any", { allow_any_name: true, ...EC, ttl: "1h", max_ttl: "2h", ...role });
  return kit;
}

async function issue(kit: MountKit, name = "a.example.com", more: Record<string, unknown> = {}): Promise<Issued> {
  return (await kit.write("issue/any", { common_name: name, ...more })).data as unknown as Issued;
}

const plain = (serial: string): string => serial.replaceAll(":", "");

async function listOf(kit: MountKit, path = "crl"): Promise<ParsedCrl & { number: number; serials: string[] }> {
  const { raw } = await kit.call("read", path);
  const list = parseCrl(Buffer.from(raw!.body as Uint8Array));
  const number = Number(readInteger(parseDer(list.extensions.find((one) => one.oid === OID.crlNumber)!.value)));
  return { ...list, number, serials: list.entries.map((one) => one.serial.toString("hex")) };
}

/** What a request that has to fail in a way meant for the caller says. */
async function refused(work: Promise<unknown>): Promise<LogicalError> {
  try {
    await work;
  } catch (error) {
    if (error instanceof LogicalError) return error;
    throw error;
  }
  throw new Error("the request was not refused");
}

describe("many requests at once", () => {
  test("every certificate gets its own number and every revocation stands on the list once", async () => {
    const kit = await authority();
    const issued = await Promise.all(Array.from({ length: 40 }, (_, i) => issue(kit, `n${i}.example.com`)));
    assert.equal(new Set(issued.map((one) => one.serial_number)).size, 40);

    const seen: { number: number; serials: string[] }[] = [];
    const reader = (async () => { for (let i = 0; i < 15; i++) seen.push(await listOf(kit)); })();
    // Each one is revoked three times at the same moment.
    const answers = await Promise.all([...issued, ...issued, ...issued].map((one) => kit.write("revoke", { serial_number: one.serial_number })));
    await reader;

    for (let i = 0; i < 40; i++) assert.equal(new Set([0, 40, 80].map((from) => answers[i + from]!.data!["revocation_time_rfc3339"])).size, 1);
    const last = await listOf(kit);
    assert.deepEqual(last.serials, issued.map((one) => plain(one.serial_number)).sort());
    for (const [i, one] of seen.entries()) if (i > 0) {
      const before = seen[i - 1]!;
      assert.ok(one.number >= before.number);
      assert.ok(before.serials.every((serial) => one.serials.includes(serial)), "a revoked certificate left the list");
      if (one.number === before.number) assert.deepEqual(one.serials, before.serials);
    }
    assert.ok(last.number >= seen.at(-1)!.number);
  });

  test("a name for an issuer is given once", async () => {
    const kit = await MountKit.start(pkiBackend);
    const results = await Promise.allSettled(Array.from({ length: 5 }, () => kit.write("issuers/generate/root/internal", { common_name: "R", issuer_name: "same", ...EC })));
    assert.equal(results.filter((one) => one.status === "fulfilled").length, 1);
    assert.equal(((await kit.call("list", "issuers")).data!["keys"] as string[]).length, 1);
    assert.equal(((await kit.call("list", "keys")).data!["keys"] as string[]).length, 1);
  });

  test("issuers made side by side are all kept", async () => {
    const kit = await MountKit.start(pkiBackend);
    await Promise.all(Array.from({ length: 6 }, (_, i) => kit.write("issuers/generate/root/internal", { common_name: `R${i}`, issuer_name: `r${i}`, key_name: `k${i}`, ...EC })));
    await kit.restart();
    assert.equal(((await kit.call("list", "issuers")).data!["keys"] as string[]).length, 6);
    assert.equal(((await kit.call("list", "keys")).data!["keys"] as string[]).length, 6);
  });
});

test("a list may have very many entries", () => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const now = new Date();
  const entries = Array.from({ length: 150_000 }, (_, i) => crlEntry(Buffer.from([1, i >> 16, i >> 8, i]), now));
  const list = parseCrl(createCrl({ issuer: encodeName([[OID.commonName, "x"]]), thisUpdate: now, nextUpdate: now, entries, extensions: [] }, privateKey));
  assert.equal(list.entries.length, 150_000);
  assert.ok(list.isSignedBy(publicKey));
});

describe("cost of a request", () => {
  async function writesDuring(kit: MountKit, work: () => Promise<unknown>): Promise<string[]> {
    const written: string[] = [];
    kit.disk.onWrite = (keys) => { written.push(...keys); };
    await work();
    kit.disk.onWrite = undefined;
    return written.map((key) => key.replace(/^.*engine\//, ""));
  }

  test("a certificate is one new record and nothing with no_store", async () => {
    const kit = await authority();
    const written = await writesDuring(kit, async () => { for (let i = 0; i < 10; i++) await issue(kit); });
    assert.equal(written.length, 10);
    assert.equal(new Set(written).size, 10);
    await kit.write("roles/any", { allow_any_name: true, ...EC, no_store: true });
    assert.deepEqual(await writesDuring(kit, () => issue(kit)), []);
  });

  test("a revocation is one new record however long the list is", async () => {
    const kit = await authority();
    const issued = await Promise.all(Array.from({ length: 12 }, () => issue(kit)));
    await kit.write("revoke", { serial_number: issued[0]!.serial_number });
    await listOf(kit);
    const written = await writesDuring(kit, async () => { for (const one of issued.slice(1)) await kit.write("revoke", { serial_number: one.serial_number }); });
    assert.equal(written.length, 11);
    assert.ok(written.every((key) => key.startsWith("revoked/")));
  });
});

describe("a disk that fails", () => {
  test("no write of a new CA is lost or left half done", async () => {
    for (let failing = 1; ; failing++) {
      const kit = await MountKit.start(pkiBackend);
      let writes = 0;
      kit.disk.onWrite = () => { if (++writes === failing) throw new Error("killed"); };
      const result = await kit.write("root/generate/internal", { common_name: "R", issuer_name: "root", ...EC }).then(() => "done", () => "failed");
      kit.disk.onWrite = undefined;
      if (writes < failing) break;
      await kit.restart();
      const issuers = ((await kit.call("list", "issuers").catch(() => undefined))?.data?.["keys"] ?? []) as string[];
      const keys = ((await kit.call("list", "keys").catch(() => undefined))?.data?.["keys"] ?? []) as string[];
      assert.equal(issuers.length, keys.length, `write ${failing}`);
      if (issuers.length === 0) {
        assert.equal(result, "failed");
        await kit.write("root/generate/internal", { common_name: "R", issuer_name: "root", ...EC });
      }
      assert.equal((await kit.read("issuer/default"))["issuer_name"], "root");
      assert.equal((await listOf(kit)).serials.length, 0);
    }
  });

  test("a certificate that could not be stored is not handed out", async () => {
    const kit = await authority();
    kit.disk.onWrite = () => { throw new Error("disk full"); };
    await assert.rejects(issue(kit));
    kit.disk.onWrite = undefined;
    await issue(kit);
  });

  test("a revocation that could not be stored can be done again", async () => {
    const kit = await authority();
    const { serial_number: serial } = await issue(kit);
    await listOf(kit);
    kit.disk.onWrite = () => { throw new Error("disk full"); };
    await assert.rejects(kit.write("revoke", { serial_number: serial }));
    kit.disk.onWrite = undefined;
    assert.deepEqual((await listOf(kit)).serials, []);
    assert.equal((await kit.read(`cert/${serial}`))["revocation_time"], 0);
    await kit.write("revoke", { serial_number: serial });
    assert.deepEqual((await listOf(kit)).serials, [plain(serial)]);
  });

  test("lists stay complete and their numbers rise over restarts", async () => {
    const kit = await authority();
    const issued = await Promise.all(Array.from({ length: 5 }, () => issue(kit)));
    let before = 0;
    for (const one of issued) {
      await kit.write("revoke", { serial_number: one.serial_number });
      const { number } = await listOf(kit);
      assert.ok(number > before);
      before = number;
      await kit.restart();
    }
    const last = await listOf(kit);
    assert.ok(last.number > before);
    assert.deepEqual(last.serials, issued.map((one) => plain(one.serial_number)).sort());
  });
});

describe("the clock", () => {
  test("a list is made again before it runs out, and lists wait for their time with auto_rebuild", async (t) => {
    t.after(() => mock.timers.reset());
    mock.timers.enable({ apis: ["Date"], now: Date.now() });
    const kit = await authority();
    await kit.write("config/crl", { expiry: "1h" });
    const first = await listOf(kit);
    mock.timers.tick(3_601_000);
    const second = await listOf(kit);
    assert.ok(second.thisUpdate.getTime() >= first.nextUpdate!.getTime());
    assert.ok(second.number > first.number);

    await kit.write("config/crl", { auto_rebuild: true, auto_rebuild_grace_period: "10m", enable_delta: true, delta_rebuild_interval: "5m" });
    const { serial_number: serial } = await issue(kit);
    await kit.write("revoke", { serial_number: serial });
    assert.deepEqual((await listOf(kit)).serials, []);
    mock.timers.tick(6 * 60_000);
    await kit.periodic();
    assert.deepEqual((await listOf(kit)).serials, []);
    assert.deepEqual((await listOf(kit, "crl/delta")).serials, [plain(serial)]);
    mock.timers.tick(50 * 60_000);
    await kit.periodic();
    assert.deepEqual((await listOf(kit)).serials, [plain(serial)]);
    assert.deepEqual((await listOf(kit, "crl/delta")).serials, []);
  });

  test("a clean-up removes what ended and nothing else", async (t) => {
    t.after(() => mock.timers.reset());
    mock.timers.enable({ apis: ["Date"], now: Date.now() });
    const kit = await authority();
    const [short, long, revoked] = [await issue(kit, "short.example.com", { ttl: "10m" }), await issue(kit, "long.example.com", { ttl: "2h" }), await issue(kit, "revoked.example.com", { ttl: "10m" })];
    await kit.write("revoke", { serial_number: revoked.serial_number });
    mock.timers.tick(3_600_000);
    await kit.write("tidy", { tidy_cert_store: true, tidy_revoked_certs: true, safety_buffer: "1m" });
    for (let i = 0; (await kit.read("tidy-status"))["state"] === "Running" && i < 1000; i++) await new Promise((resolve) => { setImmediate(resolve); });
    const status = await kit.read("tidy-status");
    assert.deepEqual([status["state"], status["revoked_cert_deleted_count"], status["error"]], ["Finished", 1, null]);
    assert.equal((await refused(kit.read(`cert/${short.serial_number}`))).status, 404);
    assert.ok((await kit.read(`cert/${long.serial_number}`))["certificate"]);
    assert.deepEqual((await listOf(kit)).serials, []);
  });
});

test("a certificate can be revoked after its issuer is gone, and the issuer now in its place says so", async () => {
  const kit = await authority();
  const [before, after] = [await issue(kit), await issue(kit)];
  await kit.write("revoke", { serial_number: before.serial_number });
  await kit.write("issuers/generate/root/internal", { common_name: "Next", issuer_name: "next", ...EC });
  await kit.call("delete", "issuer/root");
  await kit.write("config/issuers", { default: "next" });
  await kit.write("revoke", { certificate: after.certificate });
  assert.deepEqual((await listOf(kit)).serials, [before, after].map((one) => plain(one.serial_number)).sort());
  // A stranger's certificate with a number that is known here changes nothing.
  const other = await authority();
  const foreign = await issue(other);
  assert.match((await refused(kit.write("revoke", { certificate: foreign.certificate }))).message, /unable to verify signature/);
});

test("only an issuer with a key becomes the default by itself", async () => {
  const [kit, source] = [await MountKit.start(pkiBackend), await MountKit.start(pkiBackend)];
  const made = (await source.write("root/generate/exported", { common_name: "Imported", ...EC })).data as unknown as { certificate: string; private_key: string };
  await kit.write("issuers/import/cert", { pem_bundle: made.certificate });
  assert.equal((await kit.read("config/issuers"))["default"], "");
  await kit.write("keys/import", { pem_bundle: made.private_key });
  const first = (await kit.read("config/issuers"))["default"];
  assert.notEqual(first, "");
  await kit.write("issuers/generate/root/internal", { common_name: "Second", ...EC });
  assert.equal((await kit.read("config/issuers"))["default"], first);
  await kit.call("delete", "issuer/default");
  const third = await kit.write("issuers/generate/root/internal", { common_name: "Third", ...EC });
  assert.equal((await kit.read("config/issuers"))["default"], third.data!["issuer_id"]);
});

test("a revoked root does not stand on its own list, and stays revoked", async () => {
  const kit = await authority();
  await kit.write("issuer/root/revoke");
  assert.deepEqual((await listOf(kit)).serials, []);
  assert.equal((await refused(kit.write("issuer/root", { issuer_name: "root", usage: ["issuing-certificates"] }))).status, 400);
  await refused(kit.write("issue/any", { common_name: "a.example.com" }));
  assert.equal((await kit.read("issuer/root"))["revoked"], true);
});

describe("secrets", () => {
  test("a lease that ends revokes its certificate", async () => {
    const kit = await authority({ generate_lease: true });
    const response = await kit.write("issue/any", { common_name: "a.example.com" });
    assert.ok(response.secret);
    await kit.revoke(response);
    await kit.revoke(response);
    assert.deepEqual((await listOf(kit)).serials, [plain(String(response.data!["serial_number"]))]);
  });

  test("keys stay out of the log and of answers about them", async () => {
    const kit = await authority();
    const { private_key: key, serial_number: serial } = await issue(kit);
    await kit.write("revoke-with-key", { serial_number: serial, private_key: key });
    await refused(kit.write("config/ca", { pem_bundle: key.replace("M", "N") }));
    const id = String((await kit.read("config/keys"))["default"]);
    assert.doesNotMatch(JSON.stringify([await kit.read(`key/${id}`), await kit.read("issuer/default"), await kit.read(`cert/${serial}`), kit.log]), /PRIVATE KEY/);
  });

  test("only the owner of a key revokes with it", async () => {
    const kit = await authority();
    const [mine, other] = [await issue(kit), await issue(kit)];
    await refused(kit.write("revoke-with-key", { serial_number: other.serial_number, private_key: mine.private_key }));
    assert.deepEqual((await listOf(kit)).serials, []);
  });
});

describe("hostile input", () => {
  /** Broken variants of a good file. */
  function* broken(der: Buffer): Generator<Buffer> {
    for (const length of [0, 1, 2, 5, der.length >> 1, der.length - 1]) yield der.subarray(0, length);
    yield Buffer.concat([der, Buffer.from([0])]);
    yield Buffer.from([0x30, 0x84, 0xff, 0xff, 0xff, 0xff]);
    yield Buffer.from([0x30, 0x80, 0, 0]);
    let deep: Buffer = Buffer.alloc(0);
    for (let i = 0; i < 5000; i++) deep = sequence(deep);
    yield deep;
    for (let at = 0; at < der.length; at++) {
      const changed = Buffer.from(der);
      changed[at]! ^= 0xff;
      yield changed;
    }
  }

  test("broken requests, certificates and keys are refused and nothing is stored", async () => {
    const kit = await authority();
    const csr = testCsr({ subject: [["CN", "a.example.com"]], names: [{ type: "dns", value: "a.example.com" }] });
    const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const key = privateKey.export({ type: "pkcs8", format: "der" });
    const certificate = parsePem((await issue(kit)).certificate)[0]!.der;
    const before = (await kit.stored()).length;
    let signed = 0;
    for (const bad of broken(csr)) await kit.write("sign-verbatim", { csr: toPem("CERTIFICATE REQUEST", bad) }).then(() => { signed++; }, (error: unknown) => assert.ok(error instanceof LogicalError, String(error)));
    // A request is signed itself, so no change to it goes through.
    assert.equal(signed, 0);
    for (const bad of broken(certificate)) for (const path of ["root/sign-self-issued", "revoke"]) await refused(kit.write(path, { certificate: toPem("CERTIFICATE", bad) }));
    assert.equal((await kit.stored()).length, before);
    for (const bad of broken(key)) await kit.write("keys/import", { pem_bundle: toPem("PRIVATE KEY", bad) }).catch((error: unknown) => assert.ok(error instanceof LogicalError, String(error)));
    await issue(kit);
  });

  test("long names and patterns take no time", async () => {
    const kit = await authority();
    await kit.write("roles/any", { ...EC, allow_glob_domains: true, allow_subdomains: true, allowed_domains: [`${"*a".repeat(60)}.b`, "{{identity.entity.name}}.c"], allowed_uri_sans: `${"*a".repeat(60)}x`, allowed_other_sans: `1.2.3;UTF8:${"*a".repeat(60)}x` });
    const start = performance.now();
    const long = "a".repeat(100_000);
    await refused(kit.write("issue/any", { common_name: long }));
    await refused(kit.write("issue/any", { common_name: `${"a.".repeat(50_000)}com` }));
    await refused(kit.write("issue/any", { common_name: `${"a".repeat(60)}.c`, alt_names: `${"a-".repeat(50_000)}!` }));
    await refused(kit.write("issue/any", { common_name: `${"a".repeat(60)}.b`, uri_sans: long, other_sans: `1.2.3;UTF8:${long}` }));
    await refused(kit.write("issue/any", { common_name: "a.b", ip_sans: `${":".repeat(100_000)}` }));
    await refused(kit.write("revoke", { serial_number: "a:".repeat(100_000) }));
    await refused(kit.write("config/ca", { pem_bundle: `-----BEGIN ${"-".repeat(200_000)}` }));
    await refused(kit.write("config/ca", { pem_bundle: "-----BEGIN A-----".repeat(20_000) }));
    assert.ok(performance.now() - start < 2000);
  });

  test("names of objects in JavaScript are only names", async () => {
    const kit = await authority();
    for (const name of ["__proto__", "constructor", "toString"]) {
      assert.equal((await refused(kit.read(`issuer/${name}`))).status, 500);
      await refused(kit.write(`issue/${name}`, { common_name: "a.example.com" }));
      await refused(kit.write("issue/any", { common_name: "a.example.com", format: name }));
      await refused(kit.write("roles/x", { key_type: name }));
    }
  });
});

test("a chain over two authorities and its key belong together", async () => {
  const root = await authority();
  const kit = await MountKit.start(pkiBackend);
  const { csr } = (await kit.write("intermediate/generate/internal", { common_name: "Middle", ...EC })).data as { csr: string };
  const signed = (await root.write("root/sign-intermediate", { csr, common_name: "Middle", ttl: "10h" })).data as unknown as Issued;
  await kit.write("intermediate/set-signed", { certificate: [signed.certificate, ...signed.ca_chain].join("\n") });
  await kit.write("roles/any", { allow_any_name: true, key_type: "any", ttl: "1h" });
  const { privateKey } = generateKeyPairSync("ed25519");
  const leaf = (await kit.write("sign/any", { csr: toPem("CERTIFICATE REQUEST", testCsr({ subject: [["CN", "leaf.example.com"]], key: privateKey })), common_name: "leaf.example.com" })).data as unknown as Issued;
  const [certificate, middle, top] = [leaf.certificate, ...leaf.ca_chain].map((pem) => new X509Certificate(pem)) as [X509Certificate, X509Certificate, X509Certificate];
  assert.ok(certificate.checkPrivateKey(privateKey));
  assert.ok(certificate.checkIssued(middle) && certificate.verify(middle.publicKey));
  assert.ok(middle.checkIssued(top) && middle.verify(top.publicKey) && top.ca);
  assert.equal(certificate.ca, false);
});

describe("keys of others", () => {
  test("requests with keys of an unknown kind are refused, whatever the role says", async () => {
    const kit = await authority();
    await kit.write("roles/open", { allow_any_name: true, key_type: "any", ttl: "1h" });
    await kit.write("roles/rsa", { allow_any_name: true, key_type: "rsa", key_bits: 3072, ttl: "1h" });
    const ec = (namedCurve: string): string => toPem("CERTIFICATE REQUEST", testCsr({ subject: [["CN", "a.b"]], key: generateKeyPairSync("ec", { namedCurve }).privateKey }));
    for (const curve of ["secp256k1", "prime192v1", "brainpoolP256r1"]) {
      for (const path of ["sign/open", "sign/any", "sign-verbatim", "root/sign-intermediate"]) assert.match((await refused(kit.write(path, { csr: ec(curve), common_name: "a.b" }))).message, /unsupported elliptic curve/, `${curve} ${path}`);
    }
    assert.ok((await kit.write("sign/open", { csr: ec("P-384"), common_name: "a.b" })).data!["certificate"]);
    const small = toPem("CERTIFICATE REQUEST", testCsr({ subject: [["CN", "a.b"]], key: generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey }));
    assert.match((await refused(kit.write("sign/rsa", { csr: small, common_name: "a.b" }))).message, /minimum of a 3072-bit key/);
  });

  test("only certificates that signed themselves are signed again", async () => {
    const [kit, other] = [await authority(), await authority()];
    const own = (await other.call("read", "cert/ca")).data!["certificate"];
    const below = (await other.write("root/sign-intermediate", { csr: (await kit.write("intermediate/generate/internal", { common_name: "Sub", ...EC })).data!["csr"], common_name: "Sub", ttl: "2h" })).data!["certificate"];
    assert.match((await refused(kit.write("root/sign-self-issued", { certificate: below }))).message, /not self-issued/);
    const crossed = new X509Certificate(String((await kit.write("root/sign-self-issued", { certificate: own })).data!["certificate"]));
    assert.equal(crossed.subject, "CN=Test Root");
  });

  test("a role with ML-DSA issues and revokes", async () => {
    const kit = await MountKit.start(pkiBackend);
    const root = (await kit.write("root/generate/exported", { common_name: "PQ", key_type: "ml-dsa", parameter_set: "ml-dsa-65", ttl: "20h" })).data!;
    assert.equal(root["private_key_parameter_set"], "ml-dsa-65");
    await kit.write("roles/any", { allow_any_name: true, key_type: "ml-dsa", ttl: "1h" });
    const leaf = (await kit.write("issue/any", { common_name: "a.b" })).data!;
    assert.deepEqual([leaf["private_key_type"], leaf["private_key_parameter_set"]], ["ml-dsa", "ml-dsa-44"]);
    await kit.write("revoke-with-key", { certificate: leaf["certificate"], private_key: leaf["private_key"] });
    assert.deepEqual((await listOf(kit)).serials, [plain(String(leaf["serial_number"]))]);
    assert.match((await refused(kit.write("roles/bad", { key_type: "ml-dsa", parameter_set: "ml-dsa-43" }))).message, /invalid parameter set/);
  });
});

describe("What a CA may be", () => {
  const refused = async (kit: MountKit, body: Record<string, unknown>, message: string | RegExp): Promise<void> => {
    await assert.rejects(kit.write("root/generate/existing", { common_name: "Test Root", ...body }), (error: Error) => (typeof message === "string" ? error.message.includes(message) : message.test(error.message)) || assert.fail(error.message));
  };

  test("only six share a name and a key", async () => {
    const kit = await authority();
    for (let i = 0; i < 5; i++) await kit.write("root/generate/existing", { common_name: "Test Root" });
    await refused(kit, {}, "excessively reissued certificate: 7 entries");
    await kit.write("root/generate/existing", { common_name: "Another Root" });
  });

  test("limits for names have to be readable for everyone", async () => {
    const kit = await authority();
    await refused(kit, { permitted_dns_domains: "é" }, 'x509: "é" cannot be encoded as an IA5String');
    await refused(kit, { excluded_dns_domains: "a b" }, 'failed to parse dnsName constraint "a b"');
    await refused(kit, { permitted_email_addresses: "@b" }, 'failed to parse rfc822Name constraint "@b"');
    await refused(kit, { permitted_uri_domains: "1.2.3.4" }, 'failed to parse URI constraint "1.2.3.4": cannot be IP address');
    await refused(kit, { permitted_ip_ranges: [""] }, 'error parsing IP range ""');
    await refused(kit, { max_path_length: -2 }, "requested max_path_length -2 is invalid");
    const made = (await kit.write("root/generate/existing", { common_name: "Below", permitted_dns_domains: [".a.test", "b.test"], permitted_email_addresses: ["me@c.test"] })).data as unknown as Issued;
    assert.ok(parseDer(parsePem(made.certificate)[0]!.der).raw.includes(Buffer.from(".a.test")));
  });

  test("the last day has to exist", async () => {
    const kit = await authority();
    await refused(kit, { not_after: "2030-02-30T00:00:00Z" }, 'parsing time "2030-02-30T00:00:00Z": day out of range');
  });
});
