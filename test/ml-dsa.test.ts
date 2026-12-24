import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { octetString, integer, oid, sequence, toPem } from "../src/crypto/asn1.ts";
import { MlDsaKey, mlDsaOid } from "../src/crypto/ml-dsa.ts";
import { createRequest, keyTypeOf, parseRequest, privateKeyPem, readPrivateKey } from "../src/crypto/pkcs.ts";
import { OID, createCertificate, encodeName, extension, isSignedBy, parseCertificate, signDer, verifyDer } from "../src/crypto/x509.ts";
import { parseDer, parsePem } from "../src/crypto/asn1.ts";

/** Seeds and public keys from the test vectors of NIST (ACVP, FIPS 204), as SHA-256. The code that made these signatures agrees with all of the others there. */
const VECTORS = [
  { set: "ml-dsa-44", seed: "0b12fa1c4d28bc2ee27d7973ae400991b26c7d97497b4f4eef66d2d945bdd22b", publicKey: "a7c7d2055af14cf83f371b775bdc826a1f4c06ff753a141a9e99d15ddf27086b", signature: "47d3fce99c98d2a39503f41d19ca6a6d3aafe01c4d4f8c2f3fac96c4a4994654" },
  { set: "ml-dsa-65", seed: "89fa68c4fb91ef4b99881feec9c101b9b58387d20ac49067fcd0948ee63abdf7", publicKey: "2e1ce7bf4fa9e8fe95222ee73e72656b3fda0c15b5f0fc0f5906f4a20254c9e7", signature: "bc59bddb797672295602ff1d84131c08886447377c12df3bddd5f1530ef58865" },
  { set: "ml-dsa-87", seed: "8998d24ac3c5bc14f7a882db264ad148bda19ca0245b5ff3619c23886eaae8e8", publicKey: "50fd0cb1bdcec5db75098c5acfd140cd0cf09ebae89b761fab699e549b81f8ef", signature: "d121315485cc0e22cf1aff3407cec94689c0401c9f4a90f36b5f12ba88a64081" },
] as const;

const sha256 = (data: Uint8Array): string => createHash("sha256").update(data).digest("hex");
const text = (value: string): Buffer => Buffer.from(value);

test("keys and signatures agree with the vectors of NIST", () => {
  for (const { set, seed, publicKey, signature } of VECTORS) {
    const key = MlDsaKey.fromSeed(set, Buffer.from(seed, "hex"));
    assert.equal(sha256(key.rawPublicKey), publicKey, set);
    assert.equal(sha256(key.sign(text("message"), { context: text("context"), random: Buffer.alloc(32) })), signature, set);
  }
});

test("only the untouched signature of the same message is good", () => {
  for (const { set } of VECTORS) {
    const [key, other] = [MlDsaKey.generate(set), MlDsaKey.generate(set)];
    const signature = key.sign(text("message"));
    const pub = key.toPublic();
    assert.ok(pub.verify(text("message"), signature));
    assert.notDeepEqual(key.sign(text("message")), signature);
    assert.equal(pub.verify(text("massage"), signature), false);
    assert.equal(pub.verify(text("message"), signature, text("context")), false);
    assert.equal(other.verify(text("message"), signature), false);
    // The challenge, the answer, the hints, their counters and the padding.
    for (const at of [0, 40, 100, 1000, signature.length - 80, signature.length - 1]) {
      const changed = Buffer.from(signature);
      changed[at]! ^= 1;
      assert.equal(pub.verify(text("message"), changed), false, `${set} ${at}`);
    }
    for (const odd of [Buffer.alloc(0), signature.subarray(1), Buffer.concat([signature, Buffer.alloc(1)]), Buffer.alloc(signature.length, 255)]) assert.equal(pub.verify(text("message"), odd), false);
  }
});

test("private keys go through PEM, also in the longer form of OpenSSL", () => {
  for (const { set, seed: hex } of VECTORS) {
    const seed = Buffer.from(hex, "hex");
    const key = MlDsaKey.fromSeed(set, seed);
    const read = (pem: string): ReturnType<typeof readPrivateKey> => readPrivateKey(parsePem(pem)[0]!);
    assert.ok(key.equals(read(privateKeyPem(key))!));
    const all = createHash("shake256", { outputLength: 128 }).update(seed).update(Uint8Array.of(...{ "ml-dsa-44": [4, 4], "ml-dsa-65": [6, 5], "ml-dsa-87": [8, 7] }[set])).digest();
    const long = Buffer.concat([all.subarray(0, 32), all.subarray(96), createHash("shake256", { outputLength: 64 }).update(key.rawPublicKey).digest(), Buffer.alloc(100)]);
    const both = (one: Uint8Array): string => toPem("PRIVATE KEY", sequence(integer(0), sequence(oid(mlDsaOid(set))), octetString(sequence(octetString(one), octetString(long)))));
    assert.ok(key.equals(read(both(seed))!));
    assert.equal(read(both(Buffer.alloc(32))), undefined, "the two forms have to belong together");
    assert.equal(read(toPem("PRIVATE KEY", sequence(integer(0), sequence(oid(mlDsaOid(set))), octetString(octetString(long))))), undefined, "without the seed");
  }
});

test("certificates and requests with ML-DSA keys", () => {
  const [ca, leaf] = [MlDsaKey.generate("ml-dsa-65"), MlDsaKey.generate("ml-dsa-44")];
  const [issuer, subject] = [encodeName([[OID.commonName, "CA"]]), encodeName([[OID.commonName, "leaf"]])];
  const make = (name: Buffer, publicKey: MlDsaKey): ReturnType<typeof parseCertificate> => parseCertificate(createCertificate({
    serial: Buffer.from([1]), issuer, subject: name, notBefore: new Date(), notAfter: new Date(Date.now() + 1000), publicKey, extensions: [extension.basicConstraints(name === issuer)],
  }, ca));
  const [root, certificate] = [make(issuer, ca), make(subject, leaf)];
  assert.ok(isSignedBy(certificate, root) && isSignedBy(root, root));
  assert.equal(isSignedBy(root, certificate), false);
  assert.equal(keyTypeOf(certificate.publicKey), "ml-dsa");
  assert.ok(leaf.toPublic().equals(certificate.publicKey));
  const request = parseRequest(createRequest({ subject, extensions: [] }, leaf));
  assert.ok(request.signedByOwnKey);
  // The algorithm next to a signature has to fit the key.
  const { algorithm, signature } = signDer(text("x"), ca);
  assert.ok(verifyDer(text("x"), parseDer(algorithm), signature, ca.toPublic()));
  assert.equal(verifyDer(text("x"), parseDer(sequence(oid(mlDsaOid("ml-dsa-44")))), signature, ca.toPublic()), false);
  assert.equal(verifyDer(text("x"), parseDer(sequence(oid(OID.ed25519))), signature, ca.toPublic()), false);
});
