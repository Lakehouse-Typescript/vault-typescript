import { createHash, randomBytes } from "node:crypto";
import { named, optional, type FieldData, type FieldSpec, type PathSpec } from "../../logical/framework.ts";
import type { Request, Response } from "../../logical/types.ts";
import { LogicalError, badRequest } from "../../util/errors.ts";
import { decodeBase64 } from "../../util/base64.ts";
import { quote } from "../../util/quote.ts";

export const HASHES: Readonly<Record<string, string>> = {
  "sha2-224": "sha224", "sha2-256": "sha256", "sha2-384": "sha384", "sha2-512": "sha512", "sha3-224": "sha3-224", "sha3-256": "sha3-256", "sha3-384": "sha3-384", "sha3-512": "sha3-512",
};

const SOURCES = ["platform", "seal", "all"];
const MAX_BYTES = 10_485_760;

/** Random bytes and hashes, shared by sys/tools and transit. Only transit insists on an input for a hash. */
export function toolPaths(prefix = "tools/", needsInput = false): PathSpec[] {
  const random = (_r: Request, d: FieldData): Response => {
    // A value alone after the slash is the number of bytes, unless it names a source.
    let source = "source" in d.raw ? d.string("source") : "";
    let text = d.string("urlbytes");
    if (source === "") text = "";
    else if (text === "" && !SOURCES.includes(source)) [source, text] = ["platform", source];
    const count = text !== "" ? Number(text) : d.number("bytes");
    if (!Number.isInteger(count)) throw badRequest(`error parsing url-set byte count: strconv.Atoi: parsing ${quote(text)}: invalid syntax`);
    if (count < 1) throw badRequest('"bytes" cannot be less than 1');
    if (count > MAX_BYTES) throw badRequest(`"bytes" must be less than ${MAX_BYTES}`);
    if (!["", "auto", "hmacdrbg"].includes(d.string("drbg"))) throw badRequest("invalid setting for drbg, must absent, auto, or hmacdrbg");
    const format = d.string("format");
    if (format !== "hex" && format !== "base64") throw badRequest(`unsupported encoding format ${quote(format)}; must be "hex" or "base64"`);
    if (source !== "" && !SOURCES.includes(source)) throw badRequest(`unsupported entropy source ${quote(source)}; must be "platform" or "seal", or "all"`);
    const response: Response = { data: { random_bytes: randomBytes(count).toString(format) } };
    if (source === "seal") response.warnings = ["no seal/entropy augmentation available, using platform entropy source"];
    return response;
  };
  const hash = (_r: Request, d: FieldData): Response => {
    if (needsInput && !d.has("input")) throw badRequest("input missing");
    let input: Buffer;
    try {
      input = decodeBase64(d.string("input"));
    } catch (error) {
      throw new LogicalError(400, `unable to decode input as base64: ${(error as Error).message}`);
    }
    const format = d.string("format");
    if (format !== "hex" && format !== "base64") throw badRequest(`unsupported encoding format ${format}; must be "hex" or "base64"`);
    const name = d.string("urlalgorithm") || d.string("algorithm");
    const algorithm = Object.hasOwn(HASHES, name) ? HASHES[name] : undefined;
    if (!algorithm) throw badRequest(`unsupported algorithm ${name}`);
    return { data: { sum: createHash(algorithm).update(input).digest(format) } };
  };
  const randomFields: Record<string, FieldSpec> = {
    urlbytes: { type: "string" }, bytes: { type: "int", default: 32, description: "Number of bytes." }, format: { type: "string", default: "base64", description: "'hex' or 'base64'." },
    source: { type: "string", default: "platform" }, drbg: { type: "string", description: "'auto' or 'hmacdrbg'. The bytes always come from the generator of the system." },
  };
  const hashFields: Record<string, FieldSpec> = {
    input: { type: "string", description: "Data in base64." }, algorithm: { type: "string", default: "sha2-256" }, urlalgorithm: { type: "string" }, format: { type: "string", default: "hex" },
  };
  return [
    { pattern: `${prefix}random(?:/${named("source")})?${optional("urlbytes")}`, summary: "Makes random bytes.", fields: randomFields, operations: { update: random } },
    { pattern: `${prefix}hash${optional("urlalgorithm")}`, summary: "Hashes data.", fields: hashFields, operations: { update: hash } },
  ];
}
