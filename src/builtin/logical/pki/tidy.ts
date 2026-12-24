/** Clears out certificates, revocations and issuers that ended long ago. */
import type { BackendConfig } from "../../../core/types.ts";
import { parseCertificate } from "../../../crypto/x509.ts";
import type { FieldData, FieldSpec, PathSpec } from "../../../logical/framework.ts";
import type { Response } from "../../../logical/types.ts";
import { formatDuration, formatNs, formatTimeNs, nowNs, readDuration } from "../../../util/duration.ts";
import { badRequest, errorMessage } from "../../../util/errors.ts";
import { uuid } from "../../../util/random.ts";
import type { AcmeStore } from "./acme/store.ts";
import type { Revocations, Revoked } from "./crl.ts";
import type { CaStore } from "./state.ts";

const TASKS = [
  "tidy_cert_store", "tidy_revoked_certs", "tidy_revoked_cert_issuer_associations", "tidy_expired_issuers", "tidy_move_legacy_ca_bundle", "tidy_acme", "tidy_cross_cluster_revoked_certs", "tidy_revocation_queue", "tidy_cert_metadata",
  "tidy_cmpv2_nonce_store",
] as const;
type Task = (typeof TASKS)[number];
const BUFFERS = ["safety_buffer", "issuer_safety_buffer", "acme_account_safety_buffer", "revocation_queue_safety_buffer"] as const;
const NOTHING_CHOSEN = `Enable at least one tidy operation to be run (${TASKS.join(" / ")}).`;

type TidyOptions = Record<Task, boolean> & Record<(typeof BUFFERS)[number], number> & { pause_duration: string };

interface AutoTidy extends TidyOptions {
  enabled: boolean; interval_duration: number; min_startup_backoff_duration: number; max_startup_backoff_duration: number; maintain_stored_certificate_counts: boolean; publish_stored_certificate_count_metrics: boolean;
}

const DEFAULTS: AutoTidy = {
  acme_account_safety_buffer: 2_592_000, enabled: false, interval_duration: 43_200, issuer_safety_buffer: 31_536_000, maintain_stored_certificate_counts: false, max_startup_backoff_duration: 900, min_startup_backoff_duration: 300,
  pause_duration: "0s", publish_stored_certificate_count_metrics: false, revocation_queue_safety_buffer: 172_800, safety_buffer: 259_200, tidy_acme: false, tidy_cert_metadata: false, tidy_cert_store: false, tidy_cmpv2_nonce_store: false,
  tidy_cross_cluster_revoked_certs: false, tidy_expired_issuers: false, tidy_move_legacy_ca_bundle: false, tidy_revocation_queue: false, tidy_revoked_cert_issuer_associations: false, tidy_revoked_certs: false,
};

const YES = (description: string): FieldSpec => ({ type: "bool", description });
const TIME = (description: string, fallback: number): FieldSpec => ({ type: "duration", description, default: fallback });
const TIDY_FIELDS: Record<string, FieldSpec> = {
  tidy_cert_store: YES("Removes certificates that ended."), tidy_revoked_certs: YES("Removes revoked certificates that ended, from the store and the lists."), tidy_revoked_cert_issuer_associations: YES("Finds the issuers of revoked certificates again."),
  tidy_expired_issuers: YES("Removes issuers that ended, but not their keys."), tidy_move_legacy_ca_bundle: YES("Has no effect here."), tidy_acme: YES("Removes old orders and accounts of ACME."),
  tidy_cross_cluster_revoked_certs: YES("Has no effect here."), tidy_revocation_queue: YES("Has no effect here."), tidy_revocation_list: YES("Old name of tidy_revoked_certs."), tidy_cert_metadata: YES("Needs Vault Enterprise."),
  tidy_cmpv2_nonce_store: YES("Has no effect here."), safety_buffer: TIME("How long after its end a certificate is kept.", DEFAULTS.safety_buffer), issuer_safety_buffer: TIME("How long after its end an issuer is kept.", DEFAULTS.issuer_safety_buffer),
  acme_account_safety_buffer: TIME("How long an ACME account without orders is kept.", DEFAULTS.acme_account_safety_buffer), revocation_queue_safety_buffer: TIME("Has no effect here.", DEFAULTS.revocation_queue_safety_buffer),
  pause_duration: { type: "string", description: "Pause between two certificates.", default: "0s" },
};

interface Status {
  state: "Inactive" | "Running" | "Cancelling" | "Cancelled" | "Finished" | "Error";
  options: TidyOptions | undefined;
  message: string | null;
  error: string | null;
  started: string | null;
  finished: string | null;
  readonly counts: { certs: number; revoked: number; missing: number; orders: number; accountsRevoked: number; accountsDeleted: number; accounts: number };
}

const fresh = (): Status => ({ state: "Inactive", options: undefined, message: null, error: null, started: null, finished: null, counts: { certs: 0, revoked: 0, missing: 0, orders: 0, accountsRevoked: 0, accountsDeleted: 0, accounts: 0 } });

export class Tidy {
  readonly #config: BackendConfig;
  readonly #ca: CaStore;
  readonly #revocations: Revocations;
  readonly #acme: AcmeStore;
  readonly #id = uuid();
  #status = fresh();
  #lastRun = nowNs();
  #stopping: AbortController | undefined;
  /** Start of the first automatic run after the server came up. */
  #firstRun: number | undefined;

  constructor(config: BackendConfig, ca: CaStore, revocations: Revocations, acme: AcmeStore) {
    this.#config = config;
    this.#ca = ca;
    this.#revocations = revocations;
    this.#acme = acme;
  }

  async #auto(): Promise<AutoTidy> {
    return { ...DEFAULTS, ...(await this.#config.storage.getJson<AutoTidy>("config/auto-tidy")) };
  }

  close(): void {
    this.#stopping?.abort();
  }

  async periodic(): Promise<void> {
    const auto = await this.#auto();
    if (!auto.enabled || this.#stopping) return;
    const now = Date.now();
    this.#firstRun ??= now + (auto.min_startup_backoff_duration + Math.random() * (auto.max_startup_backoff_duration - auto.min_startup_backoff_duration)) * 1000;
    if (now < this.#firstRun || now < Number(this.#lastRun / 1_000_000n) + auto.interval_duration * 1000) return;
    this.#start(auto);
  }

  #start(options: TidyOptions): void {
    const stopping = new AbortController();
    this.#stopping = stopping;
    this.#lastRun = nowNs();
    const status: Status = { ...fresh(), state: "Running", options, started: formatTimeNs(this.#lastRun) };
    this.#status = status;
    void this.#run(options, status, stopping.signal).then(
      () => { status.state = stopping.signal.aborted ? "Cancelled" : "Finished"; },
      (error: unknown) => {
        status.state = "Error";
        status.error = errorMessage(error);
        this.#config.logger.warn("tidy failed", { error: status.error });
      },
    ).finally(() => {
      if (status.state === "Finished") status.message = null;
      status.finished = formatTimeNs(nowNs());
      this.#stopping = undefined;
    });
  }

  async #run(options: TidyOptions, status: Status, stop: AbortSignal): Promise<void> {
    const asked = readDuration(options.pause_duration);
    const pause = typeof asked === "string" ? 0 : Number(asked / 1_000_000n);
    const step = async (): Promise<void> => {
      if (pause > 0) await new Promise<void>((resolve) => {
        const done = (): void => { clearTimeout(timer); stop.removeEventListener("abort", done); resolve(); };
        const timer = setTimeout(done, pause);
        timer.unref();
        stop.addEventListener("abort", done);
      });
    };
    if (options.tidy_cert_store) await this.#certificates(options.safety_buffer, status, stop, step);
    if ((options.tidy_revoked_certs || options.tidy_revoked_cert_issuer_associations) && !stop.aborted) await this.#revoked(options, status, stop, step);
    if (options.tidy_expired_issuers && !stop.aborted) await this.#issuers(options.issuer_safety_buffer);
    if (options.tidy_acme && !stop.aborted) await this.#acme.tidy(options.safety_buffer, options.acme_account_safety_buffer, status.counts, stop);
  }

  async #certificates(buffer: number, status: Status, stop: AbortSignal, step: () => Promise<void>): Promise<void> {
    const { storage } = this.#config;
    const names = await storage.list("certs/");
    for (const [i, name] of names.entries()) {
      if (stop.aborted) return;
      status.message = `Tidying certificate store: checking entry ${i} of ${names.length}`;
      const der = await storage.get(`certs/${name}`);
      if (der && endedBefore(Buffer.from(der), buffer)) {
        await storage.delete(`certs/${name}`);
        status.counts.certs++;
      }
      await step();
    }
  }

  async #revoked(options: TidyOptions, status: Status, stop: AbortSignal, step: () => Promise<void>): Promise<void> {
    const all = await this.#revocations.all();
    const groups = new Set((await this.#ca.state()).issuers.keys());
    const old: string[] = [];
    for (const [i, one] of all.entries()) {
      if (stop.aborted) break;
      status.message = `Tidying revoked certificates: checking certificate ${i} of ${all.length}`;
      if (!groups.has(one.issuerId)) status.counts.missing++;
      if (options.tidy_revoked_certs && await this.#isOld(one, options.safety_buffer)) old.push(one.serial.toString("hex").replace(/..(?=.)/g, "$&-"));
      await step();
    }
    if (old.length === 0) return;
    await this.#revocations.forget(old);
    await this.#revocations.publish();
    status.counts.revoked += old.length;
  }

  async #isOld(one: Revoked, buffer: number): Promise<boolean> {
    const record = await this.#config.storage.getJson<{ certificate: string }>(`revoked/${one.serial.toString("hex").replace(/..(?=.)/g, "$&-")}`);
    return record !== undefined && endedBefore(Buffer.from(record.certificate, "base64"), buffer);
  }

  async #issuers(buffer: number): Promise<void> {
    await this.#ca.change(async (state, save) => {
      const old = [...state.issuers.values()].filter((issuer) => issuer.record.id !== state.defaultIssuer && issuer.certificate.notAfter.getTime() + buffer * 1000 < Date.now());
      if (old.length > 0) await save({ removeIssuers: old.map((issuer) => issuer.record.id) });
      this.#revocations.forgetLists();
    });
  }

  async #statusData(): Promise<Record<string, unknown>> {
    const { state, options, message, error, started, finished, counts } = this.#status;
    const ran = options !== undefined;
    const count = (value: number): number | null => (ran ? value : null);
    const auto = await this.#auto();
    const counted = auto.maintain_stored_certificate_counts;
    return {
      acme_account_deleted_count: count(counts.accountsDeleted), acme_account_revoked_count: count(counts.accountsRevoked), acme_account_safety_buffer: options?.acme_account_safety_buffer ?? null, acme_orders_deleted_count: count(counts.orders),
      cert_metadata_deleted_count: count(0), cert_store_deleted_count: count(counts.certs), cmpv2_nonce_deleted_count: count(0), cross_revoked_cert_deleted_count: count(0),
      current_cert_store_count: counted ? (await this.#config.storage.list("certs/")).length : null, current_revoked_cert_count: counted ? (await this.#revocations.all()).length : null, error, internal_backend_uuid: this.#id,
      issuer_safety_buffer: options?.issuer_safety_buffer ?? null, last_auto_tidy_finished: formatTimeNs(this.#lastRun), message, missing_issuer_cert_count: count(counts.missing), pause_duration: options?.pause_duration ?? null,
      revocation_queue_deleted_count: count(0), ...(options ? { revocation_queue_safety_buffer: options.revocation_queue_safety_buffer } : {}), revoked_cert_deleted_count: count(counts.revoked), safety_buffer: options?.safety_buffer ?? null, state,
      ...Object.fromEntries(TASKS.map((task) => [task, options?.[task] ?? null])), time_finished: finished, time_started: started, total_acme_account_count: count(counts.accounts),
    };
  }

  #begin(data: FieldData): Response {
    const options = this.#optionsFrom(data);
    if (this.#stopping) return { data: undefined, status: 200, warnings: ["Tidy operation already in progress."] };
    const chosen = TASKS.some((task) => options[task]);
    if (chosen) this.#start(options);
    return {
      data: undefined, status: 202, noRequestId: true,
      warnings: [chosen ? "Tidy operation successfully started. Any information from the operation will be printed to Vault's server logs." : `Manual tidy requested but no tidy operations were set. ${NOTHING_CHOSEN}`],
    };
  }

  #optionsFrom(data: FieldData): TidyOptions {
    for (const name of BUFFERS) if (data.number(name) < 1) throw badRequest(`${name} must be greater than zero`);
    const pause = data.string("pause_duration");
    const parsed = readDuration(pause);
    if (typeof parsed === "string") throw badRequest(`Error parsing pause_duration: ${parsed}`);
    if (parsed < 0n) throw badRequest("received invalid, negative pause_duration");
    if (data.bool("tidy_cert_metadata")) throw badRequest("certificate metadata is only supported on Vault Enterprise");
    return {
      ...(Object.fromEntries(TASKS.map((task) => [task, data.bool(task) || (task === "tidy_revoked_certs" && data.bool("tidy_revocation_list"))])) as Record<Task, boolean>),
      ...(Object.fromEntries(BUFFERS.map((name) => [name, data.number(name)])) as Record<(typeof BUFFERS)[number], number>), pause_duration: formatNs(parsed),
    };
  }

  async #cancel(): Promise<Response> {
    if (!this.#stopping) return { data: undefined, status: 200, warnings: ["Tidy operation cannot be cancelled as none is currently running."] };
    this.#status.state = "Cancelling";
    const data = await this.#statusData();
    this.#stopping.abort();
    return { data };
  }

  async #configure(data: FieldData): Promise<Response> {
    const before = await this.#auto();
    const next: AutoTidy = { ...before };
    const set = <K extends keyof AutoTidy>(name: K, value: AutoTidy[K]): void => { if (data.has(name)) next[name] = value; };
    for (const name of [...TASKS, "enabled", "maintain_stored_certificate_counts", "publish_stored_certificate_count_metrics"] as const) set(name, data.bool(name));
    for (const name of [...BUFFERS, "interval_duration", "min_startup_backoff_duration", "max_startup_backoff_duration"] as const) set(name, data.number(name));
    for (const name of BUFFERS) if (data.has(name) && next[name] < 1) throw badRequest(`given ${name === "issuer_safety_buffer" ? "safety_buffer" : name} must be at least one second; got: ${data.any(name) as number}`);
    if (data.has("pause_duration")) {
      const text = data.string("pause_duration");
      const ns = readDuration(text);
      if (typeof ns === "string") throw badRequest(`unable to parse given pause_duration: ${ns}`);
      if (ns < 0n) throw badRequest("received invalid, negative pause_duration");
      next.pause_duration = formatNs(ns);
    }
    for (const name of ["min_startup_backoff_duration", "max_startup_backoff_duration"] as const) if (next[name] < 1) throw badRequest(`${name} must be at least 1 second: parsed: 0s`);
    if (next.max_startup_backoff_duration < next.min_startup_backoff_duration) {
      throw badRequest(`max_startup_backoff_duration ${formatDuration(next.max_startup_backoff_duration)} must be greater or equal to min_startup_backoff_duration ${formatDuration(next.min_startup_backoff_duration)}`);
    }
    if (next.tidy_cert_metadata) throw badRequest("certificate metadata is only supported on Vault Enterprise");
    if (next.tidy_cmpv2_nonce_store) throw badRequest("CMPv2 is only supported on Vault Enterprise");
    if (next.enabled && !TASKS.some((task) => next[task])) throw badRequest(`Auto-tidy enabled but no tidy operations were requested. ${NOTHING_CHOSEN}`);
    if (next.publish_stored_certificate_count_metrics && !next.maintain_stored_certificate_counts) {
      throw badRequest("Can not publish a running storage metrics count to metrics without first maintaining that count.  Enable `maintain_stored_certificate_counts` to enable `publish_stored_certificate_count_metrics`.");
    }
    await this.#config.storage.putJson("config/auto-tidy", next);
    return { data: { ...next } };
  }

  paths(): PathSpec[] {
    return [
      { pattern: "tidy", summary: "Clears out what ended long ago.", fields: TIDY_FIELDS, operations: { update: (_r, data) => this.#begin(data) } },
      { pattern: "tidy-status", summary: "Shows what the last clean-up did.", operations: { read: async () => ({ data: await this.#statusData() }) } },
      { pattern: "tidy-cancel", summary: "Stops a running clean-up.", operations: { update: () => this.#cancel() } },
      {
        pattern: "config/auto-tidy", summary: "Sets up clean-ups by the clock.",
        fields: {
          ...TIDY_FIELDS, enabled: YES("Turns this on."), interval_duration: TIME("Time between two runs.", DEFAULTS.interval_duration), min_startup_backoff_duration: TIME("Shortest wait after a start.", DEFAULTS.min_startup_backoff_duration),
          max_startup_backoff_duration: TIME("Longest wait after a start.", DEFAULTS.max_startup_backoff_duration), maintain_stored_certificate_counts: YES("Shows the number of stored certificates in the status."),
          publish_stored_certificate_count_metrics: YES("Has no effect here."),
        },
        operations: { read: async () => ({ data: { ...(await this.#auto()) } }), update: (_r, data) => this.#configure(data) },
      },
    ];
  }
}

function endedBefore(der: Buffer, bufferSeconds: number): boolean {
  try {
    return parseCertificate(der).notAfter.getTime() + bufferSeconds * 1000 < Date.now();
  } catch {
    return false;
  }
}
