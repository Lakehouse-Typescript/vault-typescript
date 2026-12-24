import assert from "node:assert/strict";
import { createDecipheriv } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { it } from "node:test";
import { isVaultError } from "../src/client/errors.ts";
import { wrapPadded } from "../src/client/key-wrap.ts";
import { camelName, encodePath, fromWire, mapFromWire, parse, snakeName, stringify, toWire } from "../src/client/wire.ts";

it("renames fields, and leaves names of the user alone", () => {
  const wire = { lease_duration: 1, metadata: { some_key: { inner_key: 1 } }, list_of: [{ key_id: "a" }], custom_metadata: null };
  assert.deepEqual(fromWire(wire), { leaseDuration: 1, metadata: { some_key: { inner_key: 1 } }, listOf: [{ keyId: "a" }], customMetadata: null });
  assert.deepEqual(toWire(fromWire<object>(wire)), wire);
  assert.deepEqual(toWire({ a: undefined, bC: false }), { b_c: false });
  assert.deepEqual(mapFromWire({ "my_mount/": { max_ttl: 1 } }), { "my_mount/": { maxTtl: 1 } });
  const odd = fromWire<object>(JSON.parse('{"__proto__":{"is_admin":true}}'));
  assert.equal((odd as { isAdmin?: boolean }).isAdmin, undefined);
});

it("reaches every field of the server by its name in the types", () => {
  const source = join(import.meta.dirname, "../src/client");
  const names = new Set<string>();
  for (const file of readdirSync(source, { recursive: true, encoding: "utf8" }).filter((name) => name.endsWith(".ts"))) {
    for (const [, name] of readFileSync(join(source, file), "utf8").matchAll(/^ +readonly (\w+)\??:/gm)) names.add(name!);
  }
  assert.ok(names.size > 500);
  for (const name of names) assert.equal(camelName(snakeName(name)), name);
});

it("keeps numbers and text exact", () => {
  assert.deepEqual(parse('{"a":9007199254740993,"b":1.5e3,"c":-9007199254740993,"d":"9007199254740993","e":1e30}', true), { a: 9007199254740993n, b: 1500, c: -9007199254740993n, d: "9007199254740993", e: 1e30 });
  assert.equal(stringify({ a: 9007199254740993n, b: "ü" }), '{"a":9007199254740993,"b":"ü"}');
});

it("encodes paths, and refuses steps up", () => {
  assert.equal(encodePath("a b/ü/100%?#"), "a%20b/%C3%BC/100%25%3F%23");
  for (const path of ["../x", "a/../b", "a/./b", ".."]) assert.throws(() => encodePath(path), (error) => isVaultError(error, "INVALID_ARGUMENT"), path);
  assert.equal(encodePath("a/..b/c.."), "a/..b/c..");
});

it("wraps keys as RFC 5649 says", async () => {
  // The two examples of section 6.
  const key = Buffer.from("5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8", "hex");
  const wrap = async (hex: string): Promise<string> => Buffer.from(await wrapPadded(Buffer.from(hex, "hex"), key)).toString("hex");
  assert.equal(await wrap("c37b7e6492584340bed12207808941155068f738"), "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a");
  assert.equal(await wrap("466f7250617369"), "afbeb0f07dfbf5419200f2ccb50bb24f");
  const long = Buffer.alloc(1217, 5);
  const wrapping = Buffer.alloc(32, 9);
  const decipher = createDecipheriv("id-aes256-wrap-pad" as "aes-256-cbc", wrapping, Buffer.from("a65959a6", "hex"));
  assert.deepEqual(Buffer.concat([decipher.update(await wrapPadded(long, wrapping)), decipher.final()]), long);
});
