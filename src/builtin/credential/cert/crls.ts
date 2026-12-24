import { parsePem } from "../../../crypto/asn1.ts";
import { parseCrl } from "../../../crypto/crl.ts";
import type { ParsedCertificate } from "../../../crypto/x509.ts";
import type { Storage } from "../../../logical/storage.ts";
import { LogicalError, badRequest, errorMessage, internalError } from "../../../util/errors.ts";
import type { Logger } from "../../../util/logger.ts";
import { KeyedMutex } from "../../../util/sync.ts";
import { addressProblem, callForBytes } from "../remote.ts";
import { quote } from "../../../util/quote.ts";

interface StoredList {
  /** Serial numbers in decimal. */
  serials: string[];
  /** Where the list comes from, when the server fetches it by itself. */
  url?: string;
  /** Milliseconds since 1970 after which it is time for a new one. */
  validUntil?: number;
}

const FOLDER = "crls/";
const MAX_LIST = 64 * 1024 * 1024;
/** For lists that do not say when the next one comes. */
const DEFAULT_LIFE_MS = 60 * 60_000;

export const serialNumber = (certificate: { readonly serial: Uint8Array }): string => BigInt(`0x${Buffer.from(certificate.serial).toString("hex") || "0"}`).toString();

/** Lists of revoked certificates. They are kept in memory too, as every login looks into all of them. */
export class RevocationLists {
  readonly #storage: Storage;
  readonly #logger: Logger;
  readonly #locks = new KeyedMutex();
  #loaded: Promise<Map<string, { list: StoredList; serials: Set<string> }>> | undefined;

  constructor(storage: Storage, logger: Logger) {
    this.#storage = storage;
    this.#logger = logger;
  }

  async read(name: string): Promise<Record<string, unknown>> {
    const found = (await this.#all()).get(name);
    if (!found) throw badRequest(`no such CRL ${name}`);
    const { serials, url, validUntil } = found.list;
    return { serials: Object.fromEntries(serials.map((serial) => [serial, {}])), cdp: url === undefined ? null : { url, valid_until: new Date(validUntil ?? 0).toISOString().replace(".000Z", "Z") } };
  }

  async write(name: string, pem: string | undefined, url: string | undefined): Promise<void> {
    if (pem === undefined && url === undefined) throw badRequest("one of 'crl' or 'url' must be provided");
    if (pem === undefined && url === "") throw badRequest("empty CRL url");
    let list: StoredList;
    if (pem !== undefined || url === undefined) {
      const text = pem ?? "";
      const block = parsePem(text)[0];
      try {
        list = { serials: readSerials(block?.der ?? Buffer.from(text)).serials };
      } catch (error) {
        throw badRequest(`failed to parse CRL: ${errorMessage(error)}`);
      }
    } else {
      const problem = addressProblem(url);
      if (problem) throw badRequest(`invalid CRL url: parse ${quote(url)}: ${problem}`);
      try {
        list = await fetchList(url);
      } catch (error) {
        throw internalError(errorMessage(error));
      }
    }
    await this.#locks.run(name, () => this.#save(name, list));
  }

  async delete(name: string): Promise<void> {
    await this.#locks.run(name, async () => {
      const all = await this.#all();
      if (!all.has(name)) throw badRequest(`no such CRL ${name}`);
      await this.#storage.delete(FOLDER + name);
      all.delete(name);
    });
  }

  /** Whether one of the certificates stands on a list. The number alone counts, whoever issued the list. */
  async revoked(chain: readonly ParsedCertificate[]): Promise<boolean> {
    const serials = chain.map(serialNumber);
    return [...(await this.#all()).values()].some((entry) => serials.some((serial) => entry.serials.has(serial)));
  }

  /** Gets a new copy of the lists that have run out. When that fails the old one stays in force. */
  async refresh(): Promise<void> {
    for (const [name, { list }] of await this.#all()) {
      const { url } = list;
      if (url === undefined || (list.validUntil ?? 0) > Date.now()) continue;
      try {
        const next = await fetchList(url);
        // Somebody may have deleted or replaced the list in the meantime.
        await this.#locks.run(name, async () => { if ((await this.#all()).get(name)?.list === list) await this.#save(name, next); });
      } catch (error) {
        this.#logger.warn("could not get a new revocation list", { name, error: errorMessage(error) });
      }
    }
  }

  async #save(name: string, list: StoredList): Promise<void> {
    const all = await this.#all();
    await this.#storage.putJson(FOLDER + name, list);
    all.set(name, { list, serials: new Set(list.serials) });
  }

  #all(): Promise<Map<string, { list: StoredList; serials: Set<string> }>> {
    if (!this.#loaded) {
      this.#loaded = this.#load();
      this.#loaded.catch(() => { this.#loaded = undefined; });
    }
    return this.#loaded;
  }

  async #load(): Promise<Map<string, { list: StoredList; serials: Set<string> }>> {
    const all = new Map<string, { list: StoredList; serials: Set<string> }>();
    for (const name of await this.#storage.list(FOLDER)) {
      const list = await this.#storage.getJson<StoredList>(FOLDER + name);
      if (list) all.set(name, { list, serials: new Set(list.serials) });
    }
    return all;
  }
}

function readSerials(der: Buffer): { serials: string[]; nextUpdate: Date | undefined } {
  const list = parseCrl(der);
  return { serials: [...new Set(list.entries.map(serialNumber))], nextUpdate: list.nextUpdate };
}

async function fetchList(url: string): Promise<StoredList> {
  const answer = await callForBytes(url, { maxBytes: MAX_LIST });
  if (answer.status !== 200) throw new LogicalError(500, `unexpected response code ${answer.status} fetching CRL from ${url}`);
  const block = answer.body.subarray(0, 100).includes("-----BEGIN") ? parsePem(answer.body.toString("latin1"))[0] : undefined;
  const { serials, nextUpdate } = readSerials(block?.der ?? answer.body);
  return { serials, url, validUntil: nextUpdate?.getTime() ?? Date.now() + DEFAULT_LIFE_MS };
}
