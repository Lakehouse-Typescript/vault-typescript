import { decodeCertificate, parsePublicKey } from "../../src/crypto/openssh.ts";

const FULL = /^((?:sk-)?(?:ssh|ecdsa)-[\w@.-]+) ([A-Za-z0-9+/]+={0,2})\n?$/;

/** Turns SSH keys and certificates into a text that shows what matters and leaves out what is random. */
export function describeSsh(text: string): string | undefined {
  const match = FULL.exec(text);
  if (!match) return undefined;
  try {
    const blob = Buffer.from(match[2]!, "base64");
    if (!match[1]!.includes("-cert-")) {
      const key = parsePublicKey(blob);
      return `<ssh key ${match[1]} ${key.type} ${key.bits}${text.endsWith("\n") ? " newline" : ""}>`;
    }
    const c = decodeCertificate(blob);
    const skew = Math.round((Date.now() / 1000 - c.validAfter) / 10);
    return JSON.stringify({
      line: match[1], newline: text.endsWith("\n"), nonce: c.nonce.length, key: c.keyType, type: c.type, id: c.keyId.replace(/[\da-f]{64}/, "<sha256>"), principals: c.principals, life: c.validBefore - c.validAfter, skew,
      critical: c.criticalOptions, extensions: c.extensions, signer: `${c.signer.type} ${c.signer.bits}`, signature: c.signatureFormat, verified: c.verified,
    });
  } catch (error) {
    return `<broken ssh key: ${String(error)}>`;
  }
}

/** Generated user names keep their fixed parts and lose the random ones. */
const USER_NAMES: [RegExp, string][] = [
  [/\b([vV][-_][\w.-]{1,60}?[-_])[A-Za-z0-9]{20}([-_])1\d{9}\b/g, "$1<random>$2<now>"],
  // MySQL has room for 32 characters, or 16 in old versions, so the end is cut off.
  [/\b(v-\w{1,10}-[\w.-]{1,10}-)[A-Za-z0-9]{13,20}(?:-1?)?(?![\w-])/g, "$1<random>"],
  [/\b(v-\w{4}-)[A-Za-z0-9]{9}\b/g, "$1<random>"],
];

/** What the ssh and database engines answer with, without the random parts. Undefined when the value is something else. */
export function describeSshDb(key: string, value: string): string | undefined {
  const ssh = describeSsh(value);
  if (ssh) return ssh;
  if ((key === "lease_id" || key === "id") && /\/[A-Za-z0-9]{24}(\.\w+)?$/.test(value)) return value.replace(/[^/]+$/, "<lease>");
  if (key === "password" && /^[\w-]{20}$/.test(value)) return "<password>";
  if (key === "serial_number" && /^[\da-f]{12,16}$/.test(value)) return "<serial>";
  if (key === "private_key") return value.replace(/^[^-].*$/gm, "").replace(/\n+/g, "|");
  let out = value;
  for (const [from, to] of USER_NAMES) out = out.replace(from, to);
  return out === value ? undefined : out;
}
