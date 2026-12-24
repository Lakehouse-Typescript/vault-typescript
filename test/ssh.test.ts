import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { beforeEach, describe, test } from "node:test";
import { sshBackend } from "../src/builtin/logical/ssh.ts";
import { decodeCertificate, encodeCertificate, generateKey, parsePrivateKey, parsePublicKey, parsePublicKeyLine, privateKeyText, publicBlob, publicKeyLine, signSsh, sshString, uint32, verifySsh, type SshCertificate } from "../src/crypto/openssh.ts";
import type { Response } from "../src/logical/types.ts";
import { MountKit } from "./mount-kit.ts";

let kit: MountKit;

const newLine = async (): Promise<string> => publicKeyLine(publicBlob(await generateKey("ed25519", 0)));
const certificateIn = (response: Response): SshCertificate => decodeCertificate(Buffer.from(String(response.data!["signed_key"]).split(" ")[1]!, "base64"));
const userRole = (more: Record<string, unknown> = {}): Record<string, unknown> => ({ key_type: "ca", allow_user_certificates: true, allowed_users: "ann,bob", default_user: "ann", ...more });

beforeEach(async () => {
  kit = await MountKit.start(sshBackend);
});

describe("keys and certificates", () => {
  const kinds = [["rsa", 2048], ["ec", 256], ["ec", 384], ["ec", 521], ["ed25519", 0]] as const;

  test("every kind of key survives being written and read, signs and is signed", async () => {
    const data = randomBytes(100);
    for (const [type, bits] of kinds) {
      const key = await generateKey(type, bits);
      const line = publicKeyLine(publicBlob(key));
      assert.equal(publicKeyLine(publicBlob(parsePrivateKey(privateKeyText(key)))), line);
      const known = parsePublicKeyLine(line);
      const signature = signSsh(key, data);
      assert.ok(verifySsh(known, data, signature), type);
      assert.ok(!verifySsh(known, randomBytes(100), signature), type);
      const spec = { key: known, serial: 0xffff_ffff_ffff_fffen, type: "host", keyId: "é", principals: ["a", "b"], validAfter: 5, validBefore: 9, criticalOptions: { "force-command": "ls" }, extensions: { z: "", a: "1" } } as const;
      const read = decodeCertificate(encodeCertificate(spec, key));
      assert.ok(read.verified, type);
      assert.deepEqual({ serial: read.serial, type: read.type, keyId: read.keyId, principals: read.principals, options: read.criticalOptions, extensions: read.extensions, times: [read.validAfter, read.validBefore] },
        { serial: spec.serial, type: "host", keyId: "é", principals: ["a", "b"], options: { "force-command": "ls" }, extensions: { a: "1", z: "" }, times: [5, 9] });
    }
  });

  test("a changed certificate is not good any more", async () => {
    const key = await generateKey("ed25519", 0);
    const good = encodeCertificate({ key: parsePublicKey(publicBlob(key)), serial: 1n, type: "user", keyId: "id", principals: ["ann"], validAfter: 0, validBefore: 1, criticalOptions: {}, extensions: {} }, key);
    const bad = Buffer.from(good);
    bad[bad.indexOf("ann")] = 0x62;
    assert.ok(!decodeCertificate(bad).verified);
  });

  test("hostile keys are refused quickly", async () => {
    const start = Date.now();
    const good = publicBlob(await generateKey("rsa", 2048));
    const blobs = [Buffer.alloc(0), uint32(0xffff_ffff), sshString("ssh-rsa"), Buffer.concat([sshString("ssh-ed25519"), sshString("short")]), Buffer.concat([sshString("ecdsa-sha2-nistp256"), sshString("nistp384"), sshString(Buffer.alloc(97, 4))]),
      Buffer.concat([sshString("ecdsa-sha2-nistp256"), sshString("nistp256"), sshString(Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 1)]))]), good.subarray(0, -1), Buffer.concat([sshString("nonsense"), randomBytes(50)])];
    for (const blob of blobs) assert.throws(() => parsePublicKey(blob), Error, blob.toString("hex").slice(0, 40));
    for (let i = 0; i < 300; i++) {
      const bent = Buffer.from(good);
      bent[randomBytes(1)[0]! % 30] = randomBytes(1)[0]!;
      try {
        parsePublicKey(bent);
      } catch (error) {
        assert.ok(error instanceof Error);
      }
    }
    for (const line of ["", "ssh-rsa", "ssh-rsa !!!!", " ".repeat(100_000), `ssh-rsa ${"A".repeat(200_000)}`]) assert.throws(() => parsePublicKeyLine(line), Error);
    assert.ok(Date.now() - start < 2000);
  });
});

describe("signing key", () => {
  test("two requests at once can't both make one", async () => {
    const answers = await Promise.allSettled(Array.from({ length: 4 }, () => kit.write("config/ca", { generate_signing_key: true, key_type: "ed25519" })));
    const made = answers.filter((answer) => answer.status === "fulfilled");
    assert.equal(made.length, 1);
    assert.equal((await kit.read("config/ca"))["public_key"], made[0]!.value.data!["public_key"]);
  });

  test("a failed write leaves no half key, and the key never shows", async () => {
    kit.disk.onWrite = () => { throw new Error("disk full"); };
    await assert.rejects(kit.write("config/ca", { generate_signing_key: true, key_type: "ed25519" }));
    kit.disk.onWrite = undefined;
    await assert.rejects(kit.read("config/ca"), /keys haven't been configured yet/);
    await kit.write("config/ca", { generate_signing_key: true, key_type: "ed25519" });
    assert.ok(!JSON.stringify(await kit.read("config/ca")).includes("PRIVATE"));
    await kit.restart();
    assert.match(String((await kit.read("config/ca"))["public_key"]), /^ssh-ed25519 /);
  });
});

describe("signing", () => {
  beforeEach(async () => {
    await kit.write("config/ca", { generate_signing_key: true, key_type: "ed25519" });
  });

  test("the certificate says what the role and the request say", async () => {
    await kit.write("roles/r", userRole({ ttl: "10m", max_ttl: "1h", default_extensions: { "permit-pty": "" }, allowed_critical_options: "force-command", key_id_format: "{{role_name}}/{{token_display_name}}" }));
    const certificate = certificateIn(await kit.write("sign/r", { public_key: await newLine(), valid_principals: "bob,ann", critical_options: { "force-command": "id" } }));
    assert.ok(certificate.verified);
    assert.deepEqual([certificate.type, certificate.keyId, certificate.principals], ["user", "r/token", ["ann", "bob"]]);
    assert.deepEqual([certificate.criticalOptions, certificate.extensions], [{ "force-command": "id" }, { "permit-pty": "" }]);
    assert.equal(certificate.validBefore - certificate.validAfter, 630);
    assert.ok(Math.abs(certificate.validAfter + 30 - Date.now() / 1000) < 5);
  });

  test("what the role does not allow is refused", async () => {
    await kit.write("roles/r", userRole({ max_ttl: "1h", allowed_extensions: "permit-pty" }));
    const refused = async (data: Record<string, unknown>, problem: RegExp): Promise<void> => {
      await assert.rejects(kit.write("sign/r", { public_key: await newLine(), ...data }), problem);
    };
    await refused({ valid_principals: "root" }, /root is not a valid value for valid_principals/);
    await refused({ valid_principals: "ann,root" }, /root is not a valid value/);
    await refused({ ttl: "2h" }, /ttl is larger than maximum allowed/);
    await refused({ cert_type: "host" }, /cert_type 'host' is not allowed by role/);
    await refused({ key_id: "me" }, /setting key_id is not allowed by role/);
    await refused({ extensions: { "permit-port-forwarding": "" } }, /are not on allowed list/);
    await refused({ public_key: "ssh-rsa AAAA" }, /failed to parse public_key/);
  });

  test("a certificate can't be signed as if it were a key", async () => {
    await kit.write("roles/r", userRole());
    const signed = String((await kit.write("sign/r", { public_key: await newLine() })).data!["signed_key"]);
    await assert.rejects(kit.write("sign/r", { public_key: signed }));
  });

  test("templates are filled in from the caller, and never with patterns", async () => {
    kit.entityId = "e1";
    kit.identity = { entity: { id: "e1", name: "ann", metadata: { team: "red", star: "*", two: "x,y" }, aliases: [] }, groups: [] };
    const sign = async (users: string, wanted: string): Promise<readonly string[]> => {
      await kit.write("roles/t", userRole({ allowed_users: users, allowed_users_template: true }));
      return certificateIn(await kit.write("sign/t", { public_key: await newLine(), valid_principals: wanted })).principals;
    };
    assert.deepEqual(await sign("{{identity.entity.metadata.team}}-{{identity.entity.name}}", "red-ann"), ["red-ann"]);
    assert.deepEqual(await sign("{{identity.entity.metadata.two}}", "y"), ["y"]);
    await assert.rejects(sign("{{identity.entity.metadata.star}}", "root"), /globs and wildcards are not allowed/);
    await assert.rejects(sign("a,{{identity.entity.metadata.none}}", "a"), /no value could be found/);
    kit.entityId = "";
    await assert.rejects(sign("{{identity.entity.name}}", "ann"), /ann is not a valid value/);
  });

  test("issue makes a key that fits its certificate", async () => {
    await kit.write("roles/r", userRole());
    const { data } = await kit.write("issue/r", { key_type: "ec", key_bits: 256 });
    const certificate = certificateIn({ data: data! });
    assert.deepEqual([certificate.keyType, certificate.verified], ["ecdsa-sha2-nistp256", true]);
    assert.equal(publicBlob(parsePrivateKey(String(data!["private_key"]))).toString("base64").length > 0, true);
    assert.match(String(data!["private_key"]), /^-----BEGIN EC PRIVATE KEY-----/);
  });
});

describe("one-time passwords", () => {
  beforeEach(async () => {
    await kit.write("roles/otp", { key_type: "otp", default_user: "ubuntu", cidr_list: "10.0.0.0/8", exclude_cidr_list: "10.9.0.0/16" });
  });

  test("a password works once, also when it is tried many times at once", async () => {
    const { data } = await kit.write("creds/otp", { ip: "10.1.2.3" });
    const tries = await Promise.allSettled(Array.from({ length: 10 }, () => kit.write("verify", { otp: data!["key"] })));
    const good = tries.filter((entry) => entry.status === "fulfilled" && entry.value.data?.["username"] === "ubuntu");
    assert.equal(good.length, 1);
  });

  test("revoking the lease takes the password back, and it is not stored in plain text", async () => {
    const answer = await kit.write("creds/otp", { ip: "10.1.2.3" });
    const key = String(answer.data!["key"]);
    assert.ok(!(await kit.stored()).some((name) => name.includes(key)));
    await kit.revoke(answer);
    await assert.rejects(kit.write("verify", { otp: key }), /OTP not found/);
  });

  test("only addresses of the role get one", async () => {
    for (const ip of ["11.0.0.1", "10.9.1.1", "::1", "10.1.2", "nonsense", ""]) await assert.rejects(kit.write("creds/otp", { ip }), Error, ip);
    assert.deepEqual((await kit.write("lookup", { ip: "10.1.1.1" })).data, { roles: ["otp"] });
    assert.deepEqual((await kit.write("lookup", { ip: "10.9.1.1" })).data, { roles: null });
  });
});
