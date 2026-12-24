import { SealManager, ShareCollector, checkShares, makeShares, type SealConfig } from "../seal/seal.ts";
import { encryptToKey, parsePublicKey, type PgpKey } from "../crypto/pgp.ts";
import { LogicalError, badRequest, errorMessage } from "../util/errors.ts";
import { base62, uuid } from "../util/random.ts";
import { Mutex } from "../util/sync.ts";
import { unixNow } from "../util/duration.ts";
import type { Core } from "./core.ts";
import { quote } from "../util/quote.ts";

export const OTP_LENGTH = 28;
const BACKUP_PATH = "rekey-backup";

interface RootGeneration {
  collector: ShareCollector;
  otp: string;
  pgp: PgpKey | undefined;
}

interface Rekey {
  recovery: boolean;
  config: SealConfig;
  pgp: PgpKey[];
  backup: boolean;
  verify: boolean;
  startedAt: number;
  collector: ShareCollector;
  /** Set while the new shares wait to be proven. */
  pending?: { key: Buffer; collector: ShareCollector };
}

/** Reads a key share in hex or base64. */
export function decodeShare(text: unknown): Buffer {
  if (text === undefined || text === null || text === "") throw badRequest("'key' must be specified in request body as JSON");
  if (typeof text === "string") {
    if (/^(?:[\da-f]{2})+$/i.test(text)) return Buffer.from(text, "hex");
    if (/^[A-Za-z0-9+/]+={0,2}$/.test(text) && text.length % 4 === 0) return Buffer.from(text, "base64");
  }
  throw badRequest("'key' must be a valid hex or base64 string");
}

type Kind = "string" | "boolean" | "number";

/** Refuses fields of the wrong kind, before their values say something else than the operator meant. */
export function checkKinds(body: Record<string, unknown>, kinds: Readonly<Record<string, Kind>>): void {
  for (const [name, kind] of Object.entries(kinds)) {
    const value = body[name];
    if (value !== undefined && value !== null && typeof value !== kind) throw badRequest(`failed to parse JSON input: ${name} has to be a ${kind}, not ${Array.isArray(value) ? "a list" : `a ${typeof value}`}`);
  }
}

function parsePgpKeys(list: unknown, count: number, what: string): PgpKey[] {
  if (list === undefined || list === null) return [];
  if (!Array.isArray(list) || list.some((k) => typeof k !== "string")) throw badRequest("invalid seal configuration: PGP keys have to be a list of strings");
  if (list.length === 0) return [];
  if (list.length !== count) throw badRequest(`incorrect number of ${what}`);
  return list.map((key: string) => {
    try {
      return parsePublicKey(key);
    } catch (error) {
      const why = errorMessage(error);
      throw badRequest(`invalid seal configuration: ${why.startsWith("error ") ? "" : "error parsing given PGP key: "}${why}`);
    }
  });
}

/** Key ceremonies: things that need several people to hand in their key shares. */
export class Operator {
  readonly #core: Core;
  readonly #lock = new Mutex();
  #root: RootGeneration | undefined;
  #rekey: { unseal: Rekey | undefined; recovery: Rekey | undefined } = { unseal: undefined, recovery: undefined };

  constructor(core: Core) {
    this.#core = core;
    core.onSeal(() => {
      this.#root = undefined;
      this.#rekey = { unseal: undefined, recovery: undefined };
    });
  }

  get #seal(): SealManager {
    return this.#core.seal;
  }

  // ---- Init ---------------------------------------------------------------------------------------------------

  async init(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    checkKinds(body, { secret_shares: "number", secret_threshold: "number", recovery_shares: "number", recovery_threshold: "number", root_token_pgp_key: "string" });
    const number = (name: string): number => Number(body[name] ?? 0);
    const auto = this.#seal.auto !== undefined;
    const shares = number("secret_shares");
    const recoveryShares = number("recovery_shares") || 5;
    if (!auto && (number("recovery_shares") > 0 || number("recovery_threshold") > 0)) throw badRequest("parameters recovery_shares,recovery_threshold not applicable to seal type shamir");
    if (auto && (number("secret_shares") > 0 || number("secret_threshold") > 0)) throw badRequest(`parameters secret_shares,secret_threshold not applicable to seal type ${this.#seal.type}`);
    if (!auto) checkShares(shares, number("secret_threshold"));
    const pgp = parsePgpKeys(body["pgp_keys"], shares, "PGP keys");
    const recoveryPgp = parsePgpKeys(body["recovery_pgp_keys"], recoveryShares, "recovery PGP keys");
    const rootPgp = parsePgpKeys(body["root_token_pgp_key"] ? [body["root_token_pgp_key"]] : undefined, 1, "root tokens")[0];
    const result = await this.#core.initialize({ shares, threshold: number("secret_threshold"), recoveryShares, recoveryThreshold: number("recovery_threshold") || 3 });
    const keys = await sealShares(result.keys, pgp);
    const recovery = await sealShares(result.recoveryKeys, recoveryPgp);
    if (auto) await this.#core.autoUnseal();
    return {
      keys: keys.hex, keys_base64: keys.base64,
      ...(auto ? { recovery_keys: recovery.hex, recovery_keys_base64: recovery.base64 } : {}),
      root_token: rootPgp ? (await encryptToKey(rootPgp, Buffer.from(result.rootToken))).toString("base64") : result.rootToken,
    };
  }

  // ---- Root token ----------------------------------------------------------------------------------------------

  async rootStatus(): Promise<Record<string, unknown>> {
    const config = await this.#seal.operatorConfig();
    const now = this.#root;
    return {
      nonce: now?.collector.nonce ?? "", started: now !== undefined, progress: now?.collector.progress ?? 0, required: config?.secret_threshold ?? 0, complete: false, encoded_token: "",
      encoded_root_token: "", pgp_fingerprint: now?.pgp?.fingerprint ?? "", otp: "", otp_length: OTP_LENGTH,
    };
  }

  async rootStart(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.#lock.run(async () => {
      if (this.#core.sealed) throw new LogicalError(503, "Vault is sealed");
      checkKinds(body, { otp: "string", pgp_key: "string" });
      let otp = typeof body["otp"] === "string" ? body["otp"] : "";
      if (otp !== "" && otp.length !== OTP_LENGTH) throw badRequest("OTP string is wrong length");
      const key = typeof body["pgp_key"] === "string" ? body["pgp_key"] : "";
      let pgp: PgpKey | undefined;
      let show = "";
      if (key) {
        try {
          pgp = parsePublicKey(key);
        } catch (error) {
          throw badRequest(`error parsing PGP key: ${errorMessage(error)}`);
        }
        otp = "";
      } else if (!otp) show = otp = base62(OTP_LENGTH);
      if (this.#root) throw badRequest("root generation already in progress");
      this.#root = { collector: new ShareCollector(), otp, pgp };
      return { ...(await this.rootStatus()), otp: show };
    });
  }

  rootCancel(): void {
    this.#root?.collector.reset();
    this.#root = undefined;
  }

  async rootUpdate(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const share = decodeShare(body["key"]);
    return this.#lock.run(async () => {
      checkLength(share, "invalid key: ");
      const now = this.#root;
      if (!now) throw badRequest("no root generation in progress");
      if (body["nonce"] !== now.collector.nonce) throw badRequest(`incorrect nonce supplied; nonce for this root generation operation is ${quote(now.collector.nonce)}`);
      const config = await this.#seal.operatorConfig();
      const key = await this.#collect(now.collector, share, config!.secret_threshold, "root generation");
      const status = { ...(await this.rootStatus()), progress: key ? config!.secret_threshold : now.collector.progress };
      if (!key) return status;
      const { token } = await this.#core.createRootToken(undefined, "auth/token/generate-root");
      let encoded: string;
      if (now.pgp) encoded = (await encryptToKey(now.pgp, Buffer.from(token))).toString("base64");
      else {
        const pad = Buffer.from(now.otp);
        encoded = Buffer.from(Buffer.from(token).map((byte, i) => byte ^ pad[i]!)).toString("base64").replace(/=+$/, "");
      }
      this.#root = undefined;
      this.#core.log.info("root generation finished");
      return { ...status, started: true, complete: true, otp_length: 0, encoded_token: encoded, encoded_root_token: encoded };
    });
  }

  /** Adds a share. Once enough are there, proves them against the seal and returns the key. */
  async #collect(collector: ShareCollector, share: Buffer, threshold: number, what: string): Promise<Buffer | undefined> {
    try {
      const key = collector.add(share, threshold);
      if (key) await this.#seal.verifyOperatorKey(key);
      return key;
    } catch (error) {
      collector.reset();
      throw badRequest(`${what} aborted: unable to authenticate: ${errorMessage(error)}`);
    }
  }

  // ---- Rekey ---------------------------------------------------------------------------------------------------

  #slot(recovery: boolean): "recovery" | "unseal" {
    if (recovery && !this.#seal.auto) throw badRequest("recovery rekeying not supported");
    return recovery ? "recovery" : "unseal";
  }

  async rekeyStatus(recovery: boolean): Promise<Record<string, unknown>> {
    const now = this.#rekey[this.#slot(recovery)];
    const config = await this.#seal.operatorConfig();
    return {
      nonce: now?.collector.nonce ?? "", started: now !== undefined, t: now?.config.secret_threshold ?? 0, n: now?.config.secret_shares ?? 0, progress: now?.collector.progress ?? 0,
      required: config?.secret_threshold ?? 0, pgp_fingerprints: now?.pgp.length ? now.pgp.map((k) => k.fingerprint) : null, backup: now?.backup ?? false, verification_required: now?.verify ?? false,
      ...(now?.pending ? { verification_nonce: now.pending.collector.nonce } : {}),
    };
  }

  async rekeyStart(recovery: boolean, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const slot = this.#slot(recovery);
    return this.#lock.run(async () => {
      if (!recovery && this.#seal.auto) throw badRequest("rekeying unseal keys is not supported with an automatic seal; use recovery keys");
      checkKinds(body, { secret_shares: "number", secret_threshold: "number", backup: "boolean", require_verification: "boolean" });
      const config: SealConfig = { type: "shamir", secret_shares: Number(body["secret_shares"] ?? 0), secret_threshold: Number(body["secret_threshold"] ?? 0) };
      const { secret_shares: shares, secret_threshold: threshold } = config;
      if (shares > 0 && shares < 256 && threshold > shares) throw badRequest("provided threshold greater than the total shares");
      if (Array.isArray(body["pgp_keys"]) && body["pgp_keys"].length > 0 && body["pgp_keys"].length !== shares) throw badRequest("incorrect number of PGP keys for rekey");
      checkShares(shares, threshold, (why) => { throw new LogicalError(500, `invalid rekey seal configuration: ${why}`); });
      const pgp = parsePgpKeys(body["pgp_keys"], shares, "PGP keys");
      // The original command line writes this name with a capital letter.
      const backup = (body["backup"] ?? body["Backup"]) === true;
      if (backup && pgp.length === 0) throw badRequest("cannot request a backup of the new keys without providing PGP keys for encryption");
      if (this.#rekey[slot]) throw badRequest("rekey already in progress");
      this.#rekey[slot] = { recovery, config, pgp, backup, verify: body["require_verification"] === true, startedAt: Date.now(), collector: new ShareCollector() };
      return this.rekeyStatus(recovery);
    });
  }

  rekeyCancel(recovery: boolean, nonce?: unknown): void {
    const slot = this.#slot(recovery);
    const now = this.#rekey[slot];
    // Whoever cancels something new has to know what it is.
    if (now && nonce !== now.collector.nonce && (nonce || Date.now() - now.startedAt < 600_000)) throw badRequest("1 error occurred:\n\t* failed to cancel rekey: invalid request\n\n");
    now?.collector.reset();
    this.#rekey[slot] = undefined;
  }

  async rekeyUpdate(recovery: boolean, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const slot = this.#slot(recovery);
    const share = decodeShare(body["key"]);
    return this.#lock.run(async () => {
      checkLength(share);
      const now = this.#rekey[slot];
      if (!now) throw badRequest(`no ${recovery ? "recovery" : "barrier"} rekey in progress`);
      if (now.pending) throw badRequest("rekey operation already finished; verification must be performed");
      if (body["nonce"] !== now.collector.nonce) throw badRequest(`incorrect nonce supplied; nonce for this rekey operation is ${quote(now.collector.nonce)}`);
      const old = await this.#seal.operatorConfig();
      const key = await this.#collect(now.collector, share, old!.secret_threshold, "rekey");
      if (!key) return this.rekeyStatus(recovery);
      const made = makeShares(now.config.secret_shares, now.config.secret_threshold);
      const shares = await sealShares(made.shares, now.pgp);
      const result: Record<string, unknown> = {
        nonce: now.collector.nonce, complete: true, keys: shares.hex, keys_base64: shares.base64, pgp_fingerprints: now.pgp.length ? now.pgp.map((k) => k.fingerprint) : null, backup: now.backup,
        verification_required: now.verify,
      };
      if (now.backup) {
        const keys: Record<string, string[]> = {};
        now.pgp.forEach((k, i) => (keys[k.fingerprint] ??= []).push(shares.hex[i]!));
        await this.#core.systemStorage.putJson(`${BACKUP_PATH}/${slot}`, { nonce: now.collector.nonce, keys });
      }
      if (now.verify) {
        now.pending = { key: made.key, collector: new ShareCollector() };
        return { ...result, verification_nonce: now.pending.collector.nonce };
      }
      await this.#finishRekey(now, made.key);
      this.#rekey[slot] = undefined;
      return result;
    });
  }

  /** Puts the new key in place. */
  async #finishRekey(rekey: Rekey, key: Buffer): Promise<void> {
    if (rekey.recovery) await this.#seal.write(await this.#seal.recoveryOps(key, rekey.config));
    else {
      const rootKey = this.#core.barrier.rootKey;
      await this.#seal.write(this.#seal.shamirOps(rootKey, key, rekey.config));
    }
    key.fill(0);
    this.#core.log.info("rekey finished", { recovery: rekey.recovery, shares: rekey.config.secret_shares, threshold: rekey.config.secret_threshold });
  }

  verifyStatus(recovery: boolean): Record<string, unknown> {
    const now = this.#rekey[this.#slot(recovery)];
    if (!now) throw badRequest("no rekey configuration found");
    return { nonce: now.pending?.collector.nonce ?? "", started: now.pending !== undefined, t: now.config.secret_threshold, n: now.config.secret_shares, progress: now.pending?.collector.progress ?? 0 };
  }

  verifyRestart(recovery: boolean): Record<string, unknown> {
    const now = this.#rekey[this.#slot(recovery)];
    if (!now) throw badRequest("no rekey configuration found");
    now.pending?.collector.reset();
    if (now.pending) now.pending = { key: now.pending.key, collector: new ShareCollector() };
    else return { ...this.verifyStatus(recovery), nonce: uuid() };
    return this.verifyStatus(recovery);
  }

  async verifyUpdate(recovery: boolean, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const slot = this.#slot(recovery);
    const share = decodeShare(body["key"]);
    return this.#lock.run(async () => {
      checkLength(share);
      const now = this.#rekey[slot];
      if (!now) throw badRequest("no rekey configuration found");
      if (!now.pending) throw badRequest("no rekey verification in progress");
      const { collector } = now.pending;
      if (body["nonce"] !== collector.nonce) throw badRequest(`incorrect nonce supplied; nonce for this verify operation is ${quote(collector.nonce)}`);
      let key: Buffer | undefined;
      try {
        key = collector.add(share, now.config.secret_threshold);
      } catch {
        key = Buffer.alloc(0);
      }
      if (!key) return this.verifyStatus(recovery);
      if (!key.equals(now.pending.key)) {
        this.verifyRestart(recovery);
        throw badRequest("rekey verification failed; incorrect key shares supplied");
      }
      await this.#finishRekey(now, now.pending.key);
      this.#rekey[slot] = undefined;
      return { nonce: collector.nonce, complete: true };
    });
  }

  async backup(recovery: boolean): Promise<Record<string, unknown>> {
    const saved = await this.#core.systemStorage.getJson<{ nonce: string; keys: Record<string, string[]> }>(`${BACKUP_PATH}/${recovery ? "recovery" : "unseal"}`);
    if (!saved) throw badRequest("no backed-up keys found");
    return { nonce: saved.nonce, keys: saved.keys, keys_base64: Object.fromEntries(Object.entries(saved.keys).map(([k, v]) => [k, v.map((hex) => Buffer.from(hex, "hex").toString("base64"))])) };
  }

  async dropBackup(recovery: boolean): Promise<void> {
    await this.#core.systemStorage.delete(`${BACKUP_PATH}/${recovery ? "recovery" : "unseal"}`);
  }

  // ---- State ---------------------------------------------------------------------------------------------------

  async sealStatus(storageType: string, buildDate: string, version: string): Promise<Record<string, unknown>> {
    const core = this.#core;
    const initialized = await core.initialized();
    const config = initialized ? await this.#seal.operatorConfig() : undefined;
    const { progress, nonce } = core.unsealProgress;
    return {
      type: this.#seal.type, initialized, sealed: core.sealed, t: config?.secret_threshold ?? 0, n: config?.secret_shares ?? 0, progress, nonce, version, build_date: buildDate, migration: false,
      ...(core.sealed || !core.cluster ? {} : { cluster_name: core.cluster.name, cluster_id: core.cluster.id }), recovery_seal: this.#seal.auto !== undefined, storage_type: storageType,
      ...(core.options.ha?.removed === undefined ? {} : { removed_from_cluster: core.options.ha.removed }),
    };
  }

  async health(version: string): Promise<{ state: "active" | "standby" | "sealed" | "uninitialized" | "removed"; body: Record<string, unknown> }> {
    const core = this.#core;
    const initialized = core.sealed ? await core.initialized() : true;
    const removed = core.options.ha?.removed === true;
    const mode = removed || core.sealed ? "unknown" : "disabled";
    const state = removed ? "removed" : !initialized ? "uninitialized" : core.sealed ? "sealed" : core.active ? "active" : "standby";
    return {
      state,
      body: {
        initialized, sealed: core.sealed, standby: !core.active, performance_standby: false, replication_performance_mode: mode, replication_dr_mode: mode,
        server_time_utc: unixNow(), version, enterprise: false, ...(core.sealed || !core.cluster ? {} : { cluster_name: core.cluster.name, cluster_id: core.cluster.id }),
        echo_duration_ms: 0, clock_skew_ms: 0, replication_primary_canary_age_ms: 0, ...core.options.ha?.health?.(),
      },
    };
  }
}

function checkLength(share: Buffer, prefix = ""): void {
  if (share.length < 16) throw badRequest(`${prefix}key is shorter than minimum 16 bytes`);
  if (share.length > 33) throw badRequest("invalid key: key is longer than maximum 33 bytes");
}

/** Shares as text. With PGP keys, every share is readable only by its owner, who finds its hex form inside. */
async function sealShares(shares: Buffer[], keys: PgpKey[]): Promise<{ hex: string[]; base64: string[] }> {
  const out = await Promise.all(shares.map((share, i) => (keys[i] ? encryptToKey(keys[i], Buffer.from(share.toString("hex"))) : share)));
  return { hex: out.map((b) => b.toString("hex")), base64: out.map((b) => b.toString("base64")) };
}
