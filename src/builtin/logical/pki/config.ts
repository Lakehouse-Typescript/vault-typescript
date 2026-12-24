import type { FieldData, PathSpec } from "../../../logical/framework.ts";
import type { Response } from "../../../logical/types.ts";
import { formatDuration, parseTtl, readDuration } from "../../../util/duration.ts";
import { badRequest, internalError } from "../../../util/errors.ts";
import type { CrlConfig, Revocations } from "./crl.ts";
import type { CaStore } from "./state.ts";
import { isWebUrl, type Urls } from "./urls.ts";

const LIST = (description: string) => ({ type: "comma-string-list", description }) as const;
const YES = (description: string) => ({ type: "bool", description }) as const;
const TEXT = (description: string) => ({ type: "string", description }) as const;

export function configPaths(ca: CaStore, urls: Urls, revocations: Revocations): PathSpec[] {
  return [
    {
      pattern: "config/urls", summary: "Sets the addresses that go into certificates.",
      fields: {
        issuing_certificates: LIST("URLs of the CA certificate."), crl_distribution_points: LIST("URLs of the revocation list."), delta_crl_distribution_points: LIST("URLs of the delta revocation list."),
        ocsp_servers: LIST("URLs of OCSP responders."), enable_templating: YES("Fills in {{cluster_path}}, {{cluster_aia_path}} and {{issuer_id}} in these URLs."),
      },
      operations: {
        read: async () => ({ data: { ...(await urls.settings()).urls } }),
        update: async (_r, data) => {
          const { urls: now, warnings } = await urls.update(data, (await ca.state()).issuers.size > 0);
          return { data: { ...now }, ...(warnings.length > 0 ? { warnings } : {}) };
        },
      },
    },
    {
      pattern: "config/cluster", summary: "Sets the addresses under which this mount is reached.", fields: { path: TEXT("Address of the mount with /v1/, used by ACME."), aia_path: TEXT("Address of the mount for files, http is fine here.") },
      operations: { read: async () => ({ data: { ...(await urls.settings()).cluster } }), update: (_r, data) => setCluster(urls, data) },
    },
    {
      pattern: "config/crl", summary: "Sets how revocation lists are made.",
      fields: {
        expiry: TEXT("How long a list is good for."), disable: YES("Makes lists without entries."), ocsp_disable: YES("Turns the OCSP responder off."), ocsp_expiry: TEXT("How long an OCSP answer is good for."),
        auto_rebuild: YES("Makes new lists by the clock, not with each revocation."), auto_rebuild_grace_period: TEXT("How long before the end of a list the next one is made."), enable_delta: YES("Makes delta lists between two full ones."),
        delta_rebuild_interval: TEXT("Time between two delta lists."), max_crl_entries: { type: "int", description: "Most entries on a list, -1 for any number." },
        cross_cluster_revocation: YES("Needs Vault Enterprise."), unified_crl: YES("Needs Vault Enterprise."), unified_crl_on_existing_paths: YES("Needs Vault Enterprise."),
      },
      operations: { read: async () => ({ data: { ...(await revocations.settings()) } }), update: (_r, data) => setCrl(revocations, data) },
    },
  ];
}

async function setCluster(urls: Urls, data: FieldData): Promise<Response> {
  const { cluster } = await urls.settings();
  const next = { ...cluster };
  for (const name of ["path", "aia_path"] as const) {
    if (!data.has(name)) continue;
    next[name] = data.string(name);
    if (!isWebUrl(next[name])) throw internalError(`invalid, non-URL ${name} given to cluster: ${next[name]}`);
  }
  await urls.saveCluster(next);
  return { data: { ...next } };
}

/** Text of a duration as it was given, once it was found to be one. */
function durationText(data: FieldData, name: string, before: string): string {
  if (!data.has(name)) return before;
  const text = data.string(name);
  const ns = readDuration(text);
  if (typeof ns === "string") throw badRequest(`given ${name} could not be decoded: ${ns}`);
  return text;
}

async function setCrl(revocations: Revocations, data: FieldData): Promise<Response> {
  const before = await revocations.settings();
  const flag = (name: "disable" | "ocsp_disable" | "auto_rebuild" | "enable_delta" | "cross_cluster_revocation" | "unified_crl" | "unified_crl_on_existing_paths"): boolean => (data.has(name) ? data.bool(name) : before[name]);
  // Zero and numbers below -1 say nothing, so they change nothing.
  const most = data.number("max_crl_entries");
  const next: CrlConfig = {
    auto_rebuild: flag("auto_rebuild"), auto_rebuild_grace_period: before.auto_rebuild_grace_period, cross_cluster_revocation: flag("cross_cluster_revocation"), delta_rebuild_interval: before.delta_rebuild_interval, disable: flag("disable"),
    enable_delta: flag("enable_delta"), expiry: durationText(data, "expiry", before.expiry), max_crl_entries: most === 0 || most < -1 ? before.max_crl_entries : most, ocsp_disable: flag("ocsp_disable"),
    ocsp_expiry: durationText(data, "ocsp_expiry", before.ocsp_expiry), unified_crl: flag("unified_crl"), unified_crl_on_existing_paths: flag("unified_crl_on_existing_paths"),
  };
  if (parseTtl(next.ocsp_expiry) < 0) throw badRequest(`ocsp_expiry must be greater than or equal to 0 got: ${formatDuration(parseTtl(next.ocsp_expiry))}`);
  next.auto_rebuild_grace_period = durationText(data, "auto_rebuild_grace_period", before.auto_rebuild_grace_period);
  next.delta_rebuild_interval = durationText(data, "delta_rebuild_interval", before.delta_rebuild_interval);
  if (next.unified_crl_on_existing_paths && !next.unified_crl) throw badRequest("unified_crl_on_existing_paths cannot be enabled if unified_crl is disabled");
  if (next.auto_rebuild && parseTtl(next.auto_rebuild_grace_period) >= parseTtl(next.expiry)) {
    throw badRequest(`CRL auto-rebuilding grace period (${next.auto_rebuild_grace_period}) must be strictly shorter than CRL expiry (${next.expiry}) value when auto-rebuilding of CRLs is enabled`);
  }
  if (next.enable_delta && !next.auto_rebuild) throw badRequest("Delta CRLs cannot be enabled when auto rebuilding is disabled as the complete CRL is always regenerated!");
  if (next.cross_cluster_revocation && !next.auto_rebuild) throw badRequest("Global, cross-cluster revocation queue cannot be enabled when auto rebuilding is disabled as the local cluster may not have the certificate entry!");
  if (next.cross_cluster_revocation) throw badRequest("Global, cross-cluster revocation queue (cross_cluster_revocation) can only be enabled on Vault Enterprise.");
  if (next.unified_crl) throw badRequest("unified_crl can only be enabled on Vault Enterprise");
  await revocations.configure(next);
  return { data: { ...next } };
}
