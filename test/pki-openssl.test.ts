import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, test, type TestContext } from "node:test";
import { pkiBackend } from "../src/builtin/logical/pki.ts";
import { temporary } from "./helpers.ts";
import { MountKit } from "./mount-kit.ts";

const missing = spawnSync("openssl", ["version"]).status !== 0 && "openssl is not installed";

/** Runs openssl in a directory of its own and returns what it printed. */
function shell(t: TestContext): { put: (name: string, content: string | Uint8Array) => string; openssl: (...args: string[]) => { ok: boolean; text: string }; get: (name: string) => Buffer } {
  const directory = temporary(t);
  return {
    put: (name, content) => {
      writeFileSync(join(directory, name), content);
      return name;
    },
    get: (name) => readFileSync(join(directory, name)),
    openssl: (...args) => {
      const run = spawnSync("openssl", args, { cwd: directory, encoding: "utf8", input: "", timeout: 10_000 });
      return { ok: run.status === 0, text: run.stdout + run.stderr };
    },
  };
}

describe("openssl agrees", { skip: missing }, () => {
  for (const [name, root, role] of [
    ["ec", { key_type: "ec", key_bits: 384 }, { key_type: "ec", key_bits: 256 }],
    ["rsa with PSS", { key_type: "rsa", key_bits: 2048, use_pss: true }, { key_type: "rsa", key_bits: 2048, use_pss: true, signature_bits: 384 }],
    ["ed25519", { key_type: "ed25519" }, { key_type: "ed25519" }],
  ] as const) {
    test(`with certificates, lists and OCSP answers for ${name}`, async (t) => {
      const kit = await MountKit.start(pkiBackend);
      const { put, openssl, get } = shell(t);
      await kit.write("root/generate/internal", { common_name: "Test Root", ttl: "20h", permitted_dns_domains: ["example.com"], ...root });
      await kit.write("roles/any", { allow_any_name: true, allowed_uri_sans: "*", ttl: "1h", policy_identifiers: ["1.3.6.1.4.1.1"], ...role });
      const issue = async (file: string): Promise<string> => {
        const { data } = await kit.write("issue/any", { common_name: `${file}.example.com`, alt_names: "x.example.com", ip_sans: "::1,10.0.0.1", uri_sans: "spiffe://example.com/a" });
        put(`${file}.pem`, String(data!["certificate"]));
        put(`${file}.key`, String(data!["private_key"]));
        return String(data!["serial_number"]);
      };
      const [, bad] = [await issue("good"), await issue("bad")];
      await kit.write("revoke", { serial_number: bad });
      const raw = async (path: string): Promise<Uint8Array> => (await kit.call("read", path)).raw!.body as Uint8Array;
      put("ca.pem", await raw("ca/pem"));
      put("crl.pem", await raw("crl/pem"));

      assert.match(openssl("verify", "-x509_strict", "-purpose", "sslserver", "-verify_hostname", "x.example.com", "-CAfile", "ca.pem", "good.pem").text, /good\.pem: OK/);
      assert.match(openssl("verify", "-crl_check", "-CRLfile", "crl.pem", "-CAfile", "ca.pem", "good.pem").text, /good\.pem: OK/);
      assert.match(openssl("verify", "-crl_check", "-CRLfile", "crl.pem", "-CAfile", "ca.pem", "bad.pem").text, /certificate revoked/);
      assert.match(openssl("crl", "-in", "crl.pem", "-CAfile", "ca.pem", "-noout").text, /verify OK/);
      assert.match(openssl("pkey", "-in", "good.key", "-check", "-noout").text, /Key is valid|valid/);

      for (const [file, wanted] of [["good", /good\.pem: good/], ["bad", /bad\.pem: revoked/]] as const) {
        assert.ok(openssl("ocsp", "-issuer", "ca.pem", "-cert", `${file}.pem`, "-reqout", "req.der", "-no_nonce").ok);
        const request = get("req.der");
        put("resp.der", (await kit.call("read", `ocsp/${encodeURIComponent(request.toString("base64"))}`)).raw!.body as Uint8Array);
        const { text } = openssl("ocsp", "-respin", "resp.der", "-issuer", "ca.pem", "-cert", `${file}.pem`, "-CAfile", "ca.pem", "-no_nonce");
        assert.doesNotMatch(openssl("ocsp", "-respin", "resp.der", "-resp_text", "-noverify").text.split("BEGIN CERTIFICATE")[0]!, /Signature Algorithm: rsassaPss/, "many can't read PSS here");
        assert.match(text, /Response verify OK/);
        assert.match(text, wanted);
      }
    });
  }
});
