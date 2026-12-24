import { randomBytes, createCipheriv, createDecipheriv } from "node:crypto";
import { readFileSync } from "node:fs";
import { errorMessage } from "../util/errors.ts";
import { httpCall } from "../util/http-client.ts";
import type { Logger } from "../util/logger.ts";
import type { AutoSeal } from "./seal.ts";
import { quote } from "../util/quote.ts";

export interface TransitSealOptions {
  /** URL of the other Vault. */
  readonly address: string;
  readonly token: string;
  readonly keyName: string;
  readonly mountPath: string;
  readonly namespace?: string | undefined;
  readonly keyIdPrefix?: string | undefined;
  readonly disableRenewal?: boolean | undefined;
  /** Files in PEM. */
  readonly caCertFile?: string | undefined;
  readonly clientCertFile?: string | undefined;
  readonly clientKeyFile?: string | undefined;
  readonly tlsServerName?: string | undefined;
  readonly tlsSkipVerify?: boolean | undefined;
}

/** Unseals with a key that lives in the transit engine of another Vault. */
export class TransitSeal implements AutoSeal {
  readonly type = "transit";
  readonly #options: TransitSealOptions;
  readonly #logger: Logger;
  #timer: NodeJS.Timeout | undefined;

  constructor(options: TransitSealOptions, logger: Logger) {
    for (const [name, value] of [["address", options.address], ["token", options.token], ["key_name", options.keyName], ["mount_path", options.mountPath]] as const) {
      if (!value) throw new Error(`the transit seal needs ${name}`);
    }
    this.#options = options;
    this.#logger = logger;
    if (!options.disableRenewal) this.#renewLater(0);
  }

  async #call(path: string, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const { address, token, namespace, caCertFile, clientCertFile, clientKeyFile, tlsServerName, tlsSkipVerify } = this.#options;
    const answer = await httpCall(`${address.replace(/\/+$/, "")}/v1/${path}`, {
      method: "PUT", body: JSON.stringify(body), timeoutMs: 30_000, redirects: 2,
      headers: { "Content-Type": "application/json", "X-Vault-Token": token, "X-Vault-Request": "true", ...(namespace ? { "X-Vault-Namespace": namespace } : {}) },
      ca: caCertFile && readFileSync(caCertFile, "utf8"), cert: clientCertFile && readFileSync(clientCertFile, "utf8"), key: clientKeyFile && readFileSync(clientKeyFile, "utf8"),
      serverName: tlsServerName, insecure: tlsSkipVerify,
    });
    const parsed = JSON.parse(answer.body.toString() || "{}") as Record<string, unknown> & { errors?: string[] };
    if (answer.status !== 200) throw new Error(`the transit seal at ${address} answered ${answer.status}: ${parsed.errors?.join("; ") ?? ""}`);
    return parsed;
  }

  async #transit(action: "encrypt" | "decrypt", body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const { mountPath, keyName } = this.#options;
    return (await this.#call(`${mountPath.replace(/^\/+|\/+$/g, "")}/${action}/${encodeURIComponent(keyName)}`, body))["data"] as Record<string, unknown>;
  }

  async encrypt(plain: Uint8Array): Promise<Buffer> {
    return Buffer.from(String((await this.#transit("encrypt", { plaintext: Buffer.from(plain).toString("base64") }))["ciphertext"]));
  }

  async decrypt(box: Uint8Array): Promise<Buffer> {
    return Buffer.from(String((await this.#transit("decrypt", { ciphertext: Buffer.from(box).toString() }))["plaintext"]), "base64");
  }

  #renewLater(ms: number): void {
    this.#timer = setTimeout(() => {
      this.#call("auth/token/renew-self", {}).then((answer) => {
        const auth = answer["auth"] as { lease_duration?: number; renewable?: boolean } | null;
        if (auth?.renewable && auth.lease_duration) this.#renewLater(Math.min(auth.lease_duration * 500, 86_400_000));
      }, (error: unknown) => {
        // A token without renewal lives as long as it lives; asking again changes nothing.
        if (/not renewable/.test(errorMessage(error))) return this.#logger.info("the token of the transit seal can't be renewed");
        this.#logger.warn("the token of the transit seal could not be renewed", { error: errorMessage(error) });
        this.#renewLater(30_000);
      });
    }, ms);
    this.#timer.unref();
  }

  close(): void {
    clearTimeout(this.#timer);
  }
}

export interface StaticSealOptions {
  readonly currentKeyId: string;
  /** The key in base64 or hex, or where it is: "env://NAME" or "file:///path". */
  readonly currentKey: string;
  readonly previousKeyId?: string | undefined;
  readonly previousKey?: string | undefined;
}

function readKey(text: string, name: string): Buffer {
  let source: Buffer | string = text;
  if (text.startsWith("file://")) source = readFileSync(text.slice(7));
  else if (text.startsWith("env://")) source = process.env[text.slice(6)] ?? "";
  if (Buffer.isBuffer(source)) {
    if (source.length === 32) return source;
    source = source.toString();
  }
  const clean = source.trim();
  const key = /^[\da-f]{64}$/i.test(clean) ? Buffer.from(clean, "hex") : Buffer.from(clean, "base64");
  if (key.length !== 32) throw new Error(`${name} of the static seal has to be a key of 32 bytes`);
  return key;
}

/** Unseals with a key that the operator puts next to the configuration. */
export class StaticSeal implements AutoSeal {
  readonly type = "static";
  readonly #current: string;
  readonly #keys = new Map<string, Buffer>();

  constructor(options: StaticSealOptions) {
    if (!options.currentKeyId || !options.currentKey) throw new Error("the static seal needs current_key_id and current_key");
    this.#current = options.currentKeyId;
    if (options.previousKeyId && options.previousKey) this.#keys.set(options.previousKeyId, readKey(options.previousKey, "previous_key"));
    this.#keys.set(options.currentKeyId, readKey(options.currentKey, "current_key"));
  }

  async encrypt(plain: Uint8Array): Promise<Buffer> {
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.#keys.get(this.#current)!, nonce);
    const data = Buffer.concat([nonce, cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
    return Buffer.from(JSON.stringify({ key_id: this.#current, data: data.toString("base64") }));
  }

  async decrypt(box: Uint8Array): Promise<Buffer> {
    const { key_id: id, data: text } = JSON.parse(Buffer.from(box).toString()) as { key_id: string; data: string };
    const key = this.#keys.get(id);
    if (!key) throw new Error(`the static seal has no key with the id ${quote(id)}`);
    const data = Buffer.from(text, "base64");
    const decipher = createDecipheriv("aes-256-gcm", key, data.subarray(0, 12));
    decipher.setAuthTag(data.subarray(data.length - 16));
    return Buffer.concat([decipher.update(data.subarray(12, data.length - 16)), decipher.final()]);
  }
}
