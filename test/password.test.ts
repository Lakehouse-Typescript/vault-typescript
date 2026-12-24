import assert from "node:assert/strict";
import { test } from "node:test";
import { bcryptCost, bcryptHash, bcryptVerify } from "../src/crypto/bcrypt.ts";
import { hashPassword, verifyPassword } from "../src/crypto/password.ts";

const VECTORS: [string, string][] = [
  ["U*U", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"],
  ["U*U*", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.VGOzA784oUp/Z0DY336zx7pLYAy0lwK"],
  ["U*U*U", "$2a$05$XXXXXXXXXXXXXXXXXXXXXOAcXxm9kjPGEMsLznoKqmqw7tc8WCx4a"],
  ["", "$2a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s."],
];

test("bcrypt agrees with known hashes", async () => {
  for (const [password, hash] of VECTORS) {
    assert.equal(await bcryptVerify(password, hash), true, hash);
    assert.equal(await bcryptVerify(`${password}x`, hash), false, hash);
  }
});

test("bcrypt makes hashes it accepts, and refuses broken ones", async () => {
  const hash = await bcryptHash("påsswörd", 4);
  assert.match(hash, /^\$2a\$04\$[./A-Za-z0-9]{53}$/);
  assert.equal(bcryptCost(hash), 4);
  assert.equal(await bcryptVerify("påsswörd", hash), true);
  assert.notEqual(await bcryptHash("påsswörd", 4), hash);
  for (const broken of ["", "$2a$", "$2a$99$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW", hash.slice(0, -1), hash.replace("$2a$", "$3a$")]) assert.equal(await bcryptVerify("påsswörd", broken), false, broken);
});

test("a slow hash leaves the server free for other work", async () => {
  let longest = 0;
  let last = performance.now();
  const timer = setInterval(() => {
    const now = performance.now();
    longest = Math.max(longest, now - last);
    last = now;
  }, 1);
  const stored = await hashPassword("secret");
  const old = await bcryptHash("secret", 10);
  assert.equal(await verifyPassword("secret", stored), true);
  assert.equal(await verifyPassword("Secret", stored), false);
  assert.equal(await verifyPassword("secret", old), true);
  clearInterval(timer);
  assert.ok(longest < 60, `the server stood still for ${longest} ms`);
});
