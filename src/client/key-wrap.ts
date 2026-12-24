import { fromPem, toBase64 } from "./bytes.ts";

/** Encrypts a key for the import of the transit engine: a fresh AES key wraps it (RFC 5649), and the RSA key of the engine wraps the AES key. */
export async function wrapForImport(key: Uint8Array, wrappingKeyPem: string, hash: "SHA-1" | "SHA-256" | "SHA-384" | "SHA-512"): Promise<string> {
  const { subtle } = crypto;
  const fresh = crypto.getRandomValues(new Uint8Array(32));
  const wrapped = await wrapPadded(key, fresh);
  const publicKey = await subtle.importKey("spki", fromPem(wrappingKeyPem) as Uint8Array<ArrayBuffer>, { name: "RSA-OAEP", hash }, false, ["encrypt"]);
  const sealed = new Uint8Array(await subtle.encrypt({ name: "RSA-OAEP" }, publicKey, fresh));
  fresh.fill(0);
  const all = new Uint8Array(sealed.length + wrapped.length);
  all.set(sealed);
  all.set(wrapped, sealed.length);
  return toBase64(all);
}

/** AES key wrap with padding, RFC 5649. */
export async function wrapPadded(plain: Uint8Array, wrappingKey: Uint8Array): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", wrappingKey as Uint8Array<ArrayBuffer>, "AES-CBC", false, ["encrypt"]);
  // One block of CBC with an empty start is one block of plain AES. The padding block after it is dropped.
  const encrypt = async (block: Uint8Array): Promise<Uint8Array> => new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv: new Uint8Array(16) }, key, block as Uint8Array<ArrayBuffer>)).subarray(0, 16);
  const parts = Math.ceil(plain.length / 8);
  const out = new Uint8Array(8 + parts * 8);
  out.set([0xa6, 0x59, 0x59, 0xa6]);
  new DataView(out.buffer).setUint32(4, plain.length);
  out.set(plain, 8);
  if (parts === 1) return encrypt(out);
  for (let round = 0; round < 6; round++) {
    for (let i = 1; i <= parts; i++) {
      const block = new Uint8Array(16);
      block.set(out.subarray(0, 8));
      block.set(out.subarray(i * 8, i * 8 + 8), 8);
      const mixed = await encrypt(block);
      const view = new DataView(mixed.buffer, mixed.byteOffset);
      view.setUint32(4, view.getUint32(4) ^ (round * parts + i));
      out.set(mixed.subarray(0, 8));
      out.set(mixed.subarray(8), i * 8);
    }
  }
  return out;
}
