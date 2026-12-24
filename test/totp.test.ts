import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it, mock } from "node:test";
import { inflateSync } from "node:zlib";
import { totpBackend } from "../src/builtin/logical/totp.ts";
import { decodeBase32, encodeBase32, generateTotpSecret, otpauthUrl, totpBarcode, totpCode, validateTotp, type TotpAlgorithm, type TotpKey } from "../src/crypto/totp.ts";
import { encodeQr } from "../src/util/qr.ts";
import { EngineKit } from "./engine-kit.ts";

const secretOf = (text: string): string => encodeBase32(Buffer.from(text));
const DIGITS = "12345678901234567890";
const KEY: TotpKey = { secret: secretOf(DIGITS), algorithm: "SHA1", digits: 6, period: 30, skew: 1 };
const URL_KEY = "otpauth://totp/Example:me@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";

describe("totp codes", () => {
  it("match the table of RFC 6238", () => {
    const seeds: Record<TotpAlgorithm, string> = { SHA1: DIGITS, SHA256: `${DIGITS}123456789012`, SHA512: `${DIGITS.repeat(3)}1234` };
    const table: [number, string, string, string][] = [
      [59, "94287082", "46119246", "90693936"], [1111111109, "07081804", "68084774", "25091201"], [1111111111, "14050471", "67062674", "99943326"],
      [1234567890, "89005924", "91819424", "93441116"], [2000000000, "69279037", "90698825", "38618901"], [20000000000, "65353130", "77737706", "47863826"],
    ];
    for (const [seconds, ...codes] of table) {
      for (const [i, algorithm] of (["SHA1", "SHA256", "SHA512"] as const).entries()) assert.equal(totpCode({ secret: secretOf(seeds[algorithm]), algorithm, digits: 8, period: 30, skew: 0 }, seconds * 1000), codes[i]);
    }
  });

  it("are accepted one period early or late, not two", () => {
    const now = 1_800_000_015_000;
    const accepted = (shift: number, skew: number): boolean => validateTotp({ ...KEY, skew }, totpCode(KEY, now + shift * 30_000), now) !== undefined;
    assert.deepEqual([-2, -1, 0, 1, 2].map((shift) => accepted(shift, 1)), [false, true, true, true, false]);
    assert.deepEqual([-1, 0, 1].map((shift) => accepted(shift, 0)), [false, true, false]);
  });

  it("base32 goes both ways", () => {
    for (let length = 0; length < 40; length++) {
      const bytes = createHash("sha512").update(String(length)).digest().subarray(0, length);
      assert.deepEqual(decodeBase32(encodeBase32(bytes)), Buffer.from(bytes));
      assert.deepEqual(decodeBase32(encodeBase32(bytes).toLowerCase()), Buffer.from(bytes));
    }
    for (const text of ["1", "A", "AB=A", "ABC!", "ÄÄ", "A=======", "\0\0"]) assert.throws(() => decodeBase32(text), /illegal base32/);
    assert.equal(decodeBase32(generateTotpSecret(20)).length, 20);
  });
});

describe("totp barcode", () => {
  /** Reads the grey values of a PNG without line filters. */
  function pixels(png: Buffer): { width: number; dark: (x: number, y: number) => boolean } {
    assert.equal(png.subarray(0, 8).toString("latin1"), "\x89PNG\r\n\x1a\n");
    const [width, depth, color] = [png.readUInt32BE(16), png[24]!, png[25]!];
    const data: Buffer[] = [];
    for (let at = 8; at < png.length; at += 12 + png.readUInt32BE(at)) if (png.toString("latin1", at + 4, at + 8) === "IDAT") data.push(png.subarray(at + 8, at + 8 + png.readUInt32BE(at)));
    const raw = inflateSync(Buffer.concat(data));
    assert.ok(color === 0 || color === 3);
    const line = Math.ceil((width * depth) / 8) + 1;
    assert.equal(raw.length, line * width);
    const at = (x: number, y: number): number => (raw[y * line + 1 + ((x * depth) >> 3)]! >> (8 - depth - ((x * depth) % 8))) & (2 ** depth - 1);
    const light = at(0, 0);
    return { width, dark: (x, y) => at(x, y) !== light };
  }

  it("shows the modules of the code at any size", () => {
    const url = otpauthUrl({ ...KEY, secret: "JBSWY3DPEHPK3PXP" }, "Example", "me@example.com");
    assert.equal(url, "otpauth://totp/Example:me@example.com?algorithm=SHA1&digits=6&issuer=Example&period=30&secret=JBSWY3DPEHPK3PXP");
    const code = encodeQr(url);
    // A scanner read exactly this code.
    assert.equal(createHash("sha256").update(code.modules).digest("hex"), "d71477c342915f7b09e9a4d1b526a252907e6f9d964d6655c2228d784ea80056");
    for (const size of [200, 333, 1000]) {
      const image = pixels(Buffer.from(totpBarcode(url, size), "base64"));
      assert.equal(image.width, size);
      const scale = Math.floor(size / (code.size + 8)) || Math.floor(size / code.size);
      // Finds the edge of the first finder pattern, then compares the middle of every module.
      let start = 0;
      while (!image.dark(start, start)) start++;
      let run = 0;
      while (image.dark(start + run, start)) run++;
      assert.equal(run % 7, 0);
      const step = run / 7;
      assert.ok(step >= scale);
      for (let y = 0; y < code.size; y++) for (let x = 0; x < code.size; x++) assert.equal(image.dark(start + x * step + (step >> 1), start + y * step + (step >> 1)), code.modules[y * code.size + x] === 1);
    }
  });
});

describe("totp engine", () => {
  const start = (): Promise<EngineKit> => EngineKit.start(totpBackend);
  const code = async (kit: EngineKit, name: string): Promise<string> => (await kit.read(`code/${name}`)).data!["code"] as string;
  const valid = async (kit: EngineKit, name: string, text: string): Promise<unknown> => (await kit.write(`code/${name}`, { code: text })).data!["valid"];

  it("accepts a code once, also when many try at the same time and after a restart", async () => {
    const kit = await start();
    await kit.write("keys/a", { url: URL_KEY });
    const text = await code(kit, "a");
    const results = await Promise.allSettled(Array.from({ length: 50 }, () => valid(kit, "a", text)));
    assert.equal(results.filter((r) => r.status === "fulfilled" && r.value === true).length, 1);
    assert.equal(results.filter((r) => r.status === "rejected" && /already used/.test(String(r.reason))).length, 49);
    await kit.restart();
    assert.match((await kit.refused("code/a", { code: text })).text, /already used/);
    assert.match((await kit.refused("code/a", { code: ` ${text}\n` })).text, /already used/);
  });

  it("does not accept a code again when its use could not be stored", async () => {
    const kit = await start();
    await kit.write("keys/a", { url: URL_KEY });
    const text = await code(kit, "a");
    kit.disk.fail = "before";
    await assert.rejects(valid(kit, "a", text), /disk full/);
    kit.disk.fail = undefined;
    assert.match((await kit.refused("code/a", { code: text })).text, /already used/);
  });

  it("forgets used codes after their time", async () => {
    mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
    try {
      const kit = await start();
      await kit.write("keys/a", { url: URL_KEY });
      assert.equal(await valid(kit, "a", await code(kit, "a")), true);
      await kit.periodic();
      assert.equal((await kit.stored("used/")).length, 1);
      mock.timers.tick(91_000);
      await kit.periodic();
      assert.deepEqual(await kit.stored("used/"), []);
      assert.equal(await valid(kit, "a", await code(kit, "a")), true);
    } finally {
      mock.timers.reset();
    }
  });

  it("survives hostile input", async () => {
    const kit = await start();
    await kit.write("keys/a", { url: URL_KEY });
    for (const text of ["000", "x".repeat(1_000_000), "１２３４５６", "-12345", "__proto__", "constructor", "1e5"]) assert.equal(await valid(kit, "a", text), false);
    const long = "A".repeat(100_000);
    for (const data of [
      { url: "x" }, { url: `otpauth://${"%".repeat(1000)}` }, { url: `${URL_KEY}&digits=1e9` }, { url: `${URL_KEY}&period=-5` }, { url: `${URL_KEY}&algorithm=MD5` }, { key: "!" }, {},
      { generate: true, issuer: long, account_name: "a" }, { generate: true, issuer: "i", account_name: "a", key_size: 2 ** 40 }, { generate: true, issuer: "i", account_name: "a", qr_size: 2 ** 30 },
    ]) assert.ok([400, 500].includes((await kit.refused("keys/b", data)).status));
    await kit.refused("keys/b", {}, "read").then(({ status }) => assert.equal(status, 404));
    assert.ok(!kit.log.some((line) => line.includes("JBSWY3DP")));
  });
});
