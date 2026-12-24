import assert from "node:assert/strict";
import { constants, createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, generateKeyPairSync, privateDecrypt, randomBytes, sign, verify, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, it, mock } from "node:test";
import { transitBackend } from "../src/builtin/logical/transit.ts";
import { EngineKit, b64 } from "./engine-kit.ts";

const start = (): Promise<EngineKit> => EngineKit.start(transitBackend);
const HELLO = b64("hello");

async function encrypt(kit: EngineKit, name: string, plaintext = HELLO, more: Record<string, unknown> = {}): Promise<string> {
  return (await kit.write(`encrypt/${name}`, { plaintext, ...more })).data!["ciphertext"] as string;
}

async function decrypt(kit: EngineKit, name: string, ciphertext: string, more: Record<string, unknown> = {}): Promise<string> {
  return (await kit.write(`decrypt/${name}`, { ciphertext, ...more })).data!["plaintext"] as string;
}

const latest = async (kit: EngineKit, name: string): Promise<unknown> => (await kit.read(`keys/${name}`)).data!["latest_version"];
const bytesOf = (versioned: unknown): Buffer => Buffer.from(String(versioned).split(":")[2]!, "base64");
const exported = async (kit: EngineKit, kind: string, name: string): Promise<string> => ((await kit.read(`export/${kind}/${name}`)).data!["keys"] as Record<string, string>)["1"]!;

describe("transit keys in memory", () => {
  it("reads a key once, however many requests use it", async () => {
    const kit = await start();
    await kit.write("keys/a");
    await kit.restart();
    kit.disk.reads = 0;
    const made = await Promise.all(Array.from({ length: 200 }, () => encrypt(kit, "a")));
    assert.ok(kit.disk.reads <= 6, `${kit.disk.reads} reads`);
    const before = kit.disk.reads;
    for (let i = 0; i < 100; i++) await encrypt(kit, "a");
    await Promise.all(made.map((ciphertext) => decrypt(kit, "a", ciphertext)));
    assert.equal(kit.disk.reads, before);
    assert.equal(new Set(made.map((c) => bytesOf(c).subarray(0, 12).toString("hex"))).size, 200, "a nonce came twice");
  });

  it("encrypts while the key rotates", async () => {
    const kit = await start();
    await kit.write("keys/a");
    const made: Promise<string>[] = [];
    const rotations: Promise<unknown>[] = [];
    for (let i = 0; i < 20; i++) {
      rotations.push(kit.write("keys/a/rotate"));
      for (let k = 0; k < 15; k++) made.push(encrypt(kit, "a", b64(`${i}-${k}`)));
      await new Promise((resolve) => { setImmediate(resolve); });
    }
    await Promise.all(rotations);
    assert.equal(await latest(kit, "a"), 21);
    const texts = await Promise.all(made);
    for (const again of [false, true]) {
      if (again) await kit.restart();
      for (const [n, ciphertext] of texts.entries()) assert.equal(await decrypt(kit, "a", ciphertext), b64(`${Math.floor(n / 15)}-${n % 15}`));
    }
  });

  it("makes one key when many requests want a new one", async () => {
    const kit = await start();
    const made = await Promise.all(Array.from({ length: 40 }, () => encrypt(kit, "fresh")));
    assert.equal(await latest(kit, "fresh"), 1);
    await kit.restart();
    for (const ciphertext of made) assert.equal(await decrypt(kit, "fresh", ciphertext), HELLO);
  });

  it("forgets a deleted key at once and leaves nothing behind", async () => {
    const kit = await start();
    await kit.write("keys/a");
    for (let i = 0; i < 3; i++) await kit.write("keys/a/rotate");
    const old = await encrypt(kit, "a");
    await kit.write("keys/a/config", { deletion_allowed: true });
    await kit.call("delete", "keys/a");
    assert.equal((await kit.refused("decrypt/a", { ciphertext: old })).status, 400);
    assert.deepEqual(await kit.stored(), []);
    for (let i = 0; i < 4; i++) await kit.write("keys/a/rotate").catch(() => kit.write("keys/a"));
    await kit.refused("decrypt/a", { ciphertext: old });
  });

  it("drops trimmed versions from storage", async () => {
    const kit = await start();
    await kit.write("keys/a");
    for (let i = 0; i < 4; i++) await kit.write("keys/a/rotate");
    await kit.write("keys/a/config", { min_decryption_version: 4, min_encryption_version: 4 });
    await kit.write("keys/a/trim", { min_available_version: 4 });
    assert.deepEqual((await kit.stored("version/")).map((path) => path.split("/").at(-1)), ["4", "5"]);
  });
});

describe("transit and failing storage", () => {
  it("keeps the old state when a write is lost, and takes the new one when it was stored after all", async () => {
    const kit = await start();
    await kit.write("keys/a");
    const old = await encrypt(kit, "a");
    kit.disk.fail = "before";
    await assert.rejects(kit.write("keys/a/rotate"), /disk full/);
    await assert.rejects(encrypt(kit, "b"), /disk full/);
    kit.disk.fail = undefined;
    assert.equal(await latest(kit, "a"), 1);
    assert.match(await encrypt(kit, "a"), /^vault:v1:/);
    kit.disk.fail = "after";
    await assert.rejects(kit.write("keys/a/rotate"), /disk gone/);
    kit.disk.fail = undefined;
    assert.equal(await latest(kit, "a"), 2);
    assert.match(await encrypt(kit, "a"), /^vault:v2:/);
    assert.equal(await decrypt(kit, "a", old), HELLO);
    assert.equal((await kit.stored("version/")).length, 2);
  });

  it("keeps the key when a forced restore fails", async () => {
    const kit = await start();
    await kit.write("keys/a", { exportable: true, allow_plaintext_backup: true });
    const { backup } = (await kit.read("backup/a")).data!;
    await kit.write("keys/a/rotate");
    const text = await encrypt(kit, "a");
    kit.disk.fail = "before";
    await assert.rejects(kit.write("restore/a", { backup, force: true }), /disk full/);
    kit.disk.fail = undefined;
    assert.equal(await decrypt(kit, "a", text), HELLO);
    await kit.write("restore/a", { backup, force: true });
    assert.equal(await latest(kit, "a"), 1);
    await kit.refused("decrypt/a", { ciphertext: text });
    assert.equal((await kit.stored("version/")).length, 1);
  });
});

describe("transit rotation by time", () => {
  it("rotates once when it is due, also after a restart", async () => {
    mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
    try {
      const kit = await start();
      await kit.write("keys/hourly", { auto_rotate_period: "1h" });
      await kit.write("keys/never");
      await kit.periodic();
      assert.equal(await latest(kit, "hourly"), 1);
      mock.timers.tick(3_601_000);
      await Promise.all([kit.periodic(), kit.periodic()]);
      assert.equal(await latest(kit, "hourly"), 2);
      await kit.restart();
      await kit.periodic();
      assert.equal(await latest(kit, "hourly"), 2);
      mock.timers.tick(3_601_000);
      await kit.periodic();
      assert.equal(await latest(kit, "hourly"), 3);
      await kit.write("keys/hourly/config", { auto_rotate_period: 0 });
      await kit.write("keys/never/config", { auto_rotate_period: "2h" });
      mock.timers.tick(7_300_000);
      await kit.periodic();
      assert.deepEqual([await latest(kit, "hourly"), await latest(kit, "never")], [3, 2]);
    } finally {
      mock.timers.reset();
    }
  });
});

describe("transit formats", () => {
  it("reads backups, ciphertexts, signatures and HMACs of another server", async () => {
    const kit = await start();
    const samples = JSON.parse(readFileSync(new URL("transit-backups.json", import.meta.url), "utf8")) as Record<"name" | "backup" | "hmac" | "context" | "ciphertext" | "signature", string>[];
    const input = b64("attack at dawn");
    for (const { name, backup, hmac, context, ciphertext, signature } of samples) {
      await kit.write(`restore/${name}`, { backup });
      assert.deepEqual((await kit.write(`verify/${name}`, { input, hmac })).data, { valid: true }, name);
      if (signature) assert.deepEqual((await kit.write(`verify/${name}`, { input, context, signature })).data, { valid: true }, name);
      if (ciphertext) assert.equal(await decrypt(kit, name, ciphertext, { context }), input, name);
      if (name === "aes-convergent") assert.equal(await encrypt(kit, name, input, { context }), ciphertext);
    }
  });

  it("exports keys that work elsewhere", async () => {
    const kit = await start();
    for (const type of ["aes256-gcm96", "rsa-2048", "ecdsa-p384", "ed25519", "hmac"]) await kit.write(`keys/${type}`, { type, exportable: true, ...(type === "hmac" ? { key_size: 32 } : {}) });
    const sealed = bytesOf(await encrypt(kit, "aes256-gcm96"));
    const opener = createDecipheriv("aes-256-gcm", Buffer.from(await exported(kit, "encryption-key", "aes256-gcm96"), "base64"), sealed.subarray(0, 12)).setAuthTag(sealed.subarray(-16));
    assert.equal(Buffer.concat([opener.update(sealed.subarray(12, -16)), opener.final()]).toString(), "hello");
    const rsa = createPrivateKey(await exported(kit, "encryption-key", "rsa-2048"));
    assert.equal(privateDecrypt({ key: rsa, oaepHash: "sha256" }, bytesOf(await encrypt(kit, "rsa-2048"))).toString(), "hello");
    const signature = async (name: string, more = {}): Promise<Buffer> => bytesOf((await kit.write(`sign/${name}`, { input: HELLO, ...more })).data!["signature"]);
    assert.ok(verify("sha256", Buffer.from("hello"), createPublicKey(await exported(kit, "signing-key", "ecdsa-p384")), await signature("ecdsa-p384")));
    const edwards = createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(await exported(kit, "public-key", "ed25519"), "base64")]), format: "der", type: "spki" });
    assert.ok(verify(null, Buffer.from("hello"), edwards, await signature("ed25519")));
    const mac = bytesOf((await kit.write("hmac/hmac", { input: HELLO })).data!["hmac"]);
    assert.deepEqual(mac, createHmac("sha256", Buffer.from(await exported(kit, "hmac-key", "hmac"), "base64")).update("hello").digest());
  });

  it("signs and checks digests that the caller computed", async () => {
    const kit = await start();
    const message = randomBytes(100);
    const check = async (name: string, hash: string, node: { ours: object; key: (key: string) => KeyObject; more?: object }): Promise<void> => {
      const input = createHash(hash).update(message).digest("base64");
      const body = { input, prehashed: true, hash_algorithm: `sha2-${hash.slice(3)}`, ...node.ours };
      const label = `${name} ${hash} ${JSON.stringify(node.ours)}`;
      const key = node.key(await exported(kit, "signing-key", name));
      const { signature } = (await kit.write(`sign/${name}`, body)).data!;
      assert.ok(verify(hash, message, { key: createPublicKey(key), ...node.more }, bytesOf(signature)), label);
      const theirs = sign(hash, message, { key, ...node.more });
      const valid = async (bytes: Buffer, change: object = {}): Promise<unknown> => (await kit.write(`verify/${name}`, { ...body, signature: `vault:v1:${bytes.toString("base64")}`, ...change })).data!["valid"];
      assert.equal(await valid(theirs), true, label);
      assert.equal(await valid(theirs, { input: createHash(hash).update("other").digest("base64") }), false, label);
      const broken = Buffer.from(theirs);
      broken[broken.length - 1]! ^= 1;
      assert.equal(await valid(broken), false, label);
    };
    for (const type of ["ecdsa-p256", "ecdsa-p384", "ecdsa-p521", "rsa-2048"]) await kit.write(`keys/${type}`, { type, exportable: true });
    for (const hash of ["sha256", "sha384", "sha512"]) {
      for (const type of ["ecdsa-p256", "ecdsa-p384", "ecdsa-p521"]) for (let i = 0; i < 5; i++) await check(type, hash, { ours: {}, key: createPrivateKey });
      await check("rsa-2048", hash, { ours: { signature_algorithm: "pkcs1v15" }, key: createPrivateKey });
      for (const salt of [1, 20, 32]) await check("rsa-2048", hash, { ours: { signature_algorithm: "pss", salt_length: String(salt) }, key: createPrivateKey, more: { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: salt } });
    }
  });

  it("gives the same ciphertext for the same plaintext and context only", async () => {
    const kit = await start();
    await kit.write("keys/c", { derived: true, convergent_encryption: true });
    const [one, same, other, text] = [await encrypt(kit, "c", HELLO, { context: b64("1") }), await encrypt(kit, "c", HELLO, { context: b64("1") }), await encrypt(kit, "c", HELLO, { context: b64("2") }), await encrypt(kit, "c", b64("hellp"), { context: b64("1") })];
    assert.equal(one, same);
    assert.equal(new Set([one, other, text]).size, 3);
    assert.equal((await kit.refused("decrypt/c", { ciphertext: one, context: b64("2") })).status, 400);
  });
});

describe("transit and hostile input", () => {
  it("refuses broken ciphertexts and signatures", async () => {
    const kit = await start();
    await kit.write("keys/a");
    await kit.write("keys/e", { type: "ed25519" });
    await kit.write("keys/r", { type: "rsa-2048" });
    const good = await encrypt(kit, "a");
    const texts = ["", "x", "vault:", "vault:v1", "vault:v1:", "vault:v1:!", "vault:v0:aGVsbG8=", "vault:v-1:aGVsbG8=", "vault:v2:aGVsbG8=", `vault:v${"9".repeat(400)}:aGVsbG8=`, "vault:v1e3:aGVsbG8=", "vault:v1:aGVsbG8=", `${good}AAAA`, good.replace("v1", "v1:v1"), `vault:v1:${b64(randomBytes(28))}`, "a".repeat(1_000_000)];
    for (const ciphertext of texts) for (const name of ["a", "r"]) assert.ok([400, 500].includes((await kit.refused(`decrypt/${name}`, { ciphertext })).status));
    for (const signature of texts) {
      const answer = await kit.write("verify/e", { input: HELLO, signature }).then((r) => r.data!["valid"], (e: { status?: number }) => e.status);
      assert.ok(answer === false || answer === 400 || answer === 500, `${signature.slice(0, 50)}: ${String(answer)}`);
    }
  });

  it("refuses backups that make no sense and stores nothing of them", async () => {
    const kit = await start();
    await kit.write("keys/a", { exportable: true, allow_plaintext_backup: true });
    await kit.write("keys/r", { type: "rsa-2048", exportable: true, allow_plaintext_backup: true });
    const plain = async (name: string): Promise<string> => Buffer.from((await kit.read(`backup/${name}`)).data!["backup"] as string, "base64").toString();
    const [aes, rsa] = [await plain("a"), await plain("r")];
    const before = await kit.stored();
    const change = (text: string, pattern: RegExp, by: string): string => {
      assert.match(text, pattern);
      return text.replace(pattern, by);
    };
    const texts = [
      "", "null", "[]", "1", "{}", '{"policy":null}', '{"policy":[]}', '{"policy":{}}', "[".repeat(200_000), `{"policy":${'{"policy":'.repeat(20_000)}`,
      change(aes, /"latest_version":1/, '"latest_version":2000000000'), change(aes, /"latest_version":1/, '"latest_version":1e300'), change(aes, /"latest_version":1/, '"latest_version":-1'),
      change(aes, /"min_decryption_version":1/, '"min_decryption_version":0'), change(aes, /"min_decryption_version":1/, '"min_decryption_version":7'), change(aes, /"type":0/, '"type":99'), change(aes, /"type":0/, '"type":3'), change(aes, /"type":0/, '"type":"0"'),
      change(aes, /"key":"[^"]+"/g, '"key":"aGVsbG8="'), change(aes, /"key":"[^"]+"/g, '"key":{}'), change(aes, /"keys":\{.*?\}\}/, '"keys":{}').replace(/"archived_keys":.*/, '"archived_keys":{"keys":[]}}'),
      change(rsa, /"N":\d+/g, `"N":${"9".repeat(3_000_000)}`), change(rsa, /"N":\d+/g, '"N":0'), change(rsa, /"Primes":\[\d+,/g, '"Primes":['), change(rsa, /"D":\d+/g, '"D":-5'), change(rsa, /"D":\d+/g, '"D":1.5'),
    ];
    for (const text of texts) {
      const { status, text: problem } = await kit.refused("restore/new", { backup: b64(text) });
      assert.ok(status === 400 || status === 500);
      assert.ok(problem.length < 1000, "the answer repeats the backup");
    }
    assert.deepEqual(await kit.stored(), before);
  });

  it("refuses strange entries of a batch", async () => {
    const kit = await start();
    await kit.write("keys/a");
    for (const batch_input of [null, {}, "x", 1, [1], [null], [[]], [{ plaintext: 1 }], [{ plaintext: {} }], [{ __proto__: null, constructor: 1 }], [{ plaintext: HELLO, key_version: "1" }], [{ plaintext: HELLO, key_version: 1.5 }]]) {
      for (const path of ["encrypt/a", "decrypt/a"]) assert.ok([400, 500].includes((await kit.refused(path, { batch_input })).status));
    }
  });

  it("blames the entry for its own text when it checks signatures, and the batch when it signs", async () => {
    const kit = await start();
    await kit.write("keys/e", { type: "ecdsa-p256" });
    const { signature } = (await kit.write("sign/e", { input: HELLO })).data!;
    const { batch_results } = (await kit.write("verify/e", { batch_input: [{ input: HELLO, signature, extra: true }, { input: [], signature }, { signature: {} }] })).data! as { batch_results: { valid: boolean; error?: string }[] };
    assert.deepEqual(batch_results.map((one) => [one.valid, Boolean(one.error)]), [[true, false], [false, true], [false, true]]);
    assert.equal((await kit.refused("sign/e", { batch_input: [{ input: HELLO }, { input: true }] })).status, 500);
  });

  it("does not sign an empty digest", async () => {
    const kit = await start();
    await kit.write("keys/e", { type: "ecdsa-p256" });
    assert.equal((await kit.refused("sign/e", { input: "", prehashed: true })).status, 400);
    await kit.write("sign/e", { input: "" });
  });

  it("lets others work during a long batch", async () => {
    const kit = await start();
    await kit.write("keys/a");
    let turns = 0;
    let running = true;
    const spin = (): void => { turns++; if (running) setImmediate(spin); };
    spin();
    const answer = await kit.write("encrypt/a", { batch_input: Array.from({ length: 60_000 }, (_, i) => ({ plaintext: HELLO, reference: String(i) })) });
    running = false;
    const results = answer.data!["batch_results"] as { reference: string; ciphertext: string }[];
    assert.equal(results.length, 60_000);
    assert.ok(results.every((r, i) => r.reference === String(i)));
    assert.ok(turns > 3, `only ${turns} turns`);
  });

  it("refuses an import that does not fit and takes one that does", async () => {
    const kit = await start();
    const wrapping = createPublicKey((await kit.read("wrapping_key")).data!["public_key"] as string);
    assert.equal(wrapping.asymmetricKeyDetails!.modulusLength, 4096);
    const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    await kit.refused("keys/i/import", { type: "aes256-gcm96", ciphertext: b64(randomBytes(552)) });
    await kit.refused("keys/i/import", { type: "aes256-gcm96", ciphertext: b64(randomBytes(3)) });
    await kit.refused("keys/i/import", { type: "rsa-4096", public_key: publicKey.export({ format: "pem", type: "spki" }) });
    await kit.write("keys/i/import", { type: "rsa-2048", public_key: publicKey.export({ format: "pem", type: "spki" }) });
    assert.match(await encrypt(kit, "i"), /^vault:v1:/);
    await kit.refused("decrypt/i", { ciphertext: await encrypt(kit, "i") });
    await kit.refused("sign/i", { input: HELLO });
  });
});
