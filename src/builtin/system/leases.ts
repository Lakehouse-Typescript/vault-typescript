import type { Lease } from "../../core/leases.ts";
import type { FieldData, FieldSpec, PathSpec } from "../../logical/framework.ts";
import { listResponse } from "../../logical/framework.ts";
import type { Request, Response } from "../../logical/types.ts";
import { pageNames } from "../../storage/memory.ts";
import { LogicalError, badRequest, errorMessage, notFound } from "../../util/errors.ts";
import { PAGE_FIELDS, pageOf } from "../token.ts";
import { TIDY_STARTED, type SystemContext } from "./shared.ts";

const ID_FIELDS: Record<string, FieldSpec> = {
  lease_id: { type: "string", description: "Id of the lease." }, url_lease_id: { type: "string" },
};

const RENEW_FIELDS: Record<string, FieldSpec> = { ...ID_FIELDS, increment: { type: "duration", description: "How long the lease should live from now on." } };
const REVOKE_FIELDS: Record<string, FieldSpec> = { ...ID_FIELDS, sync: { type: "bool", default: true, description: "Answer only once the secret is taken back." } };

export function leasePaths(ctx: SystemContext): PathSpec[] {
  const { core, namespace } = ctx;
  const leases = core.leases;

  const idOf = (d: FieldData): string => {
    const id = d.string("lease_id") || d.string("url_lease_id");
    if (!id) throw badRequest("lease_id must be specified");
    return id;
  };
  const find = (d: FieldData, unknown = "no namespace"): Lease | undefined => {
    const id = idOf(d);
    // A lease of another namespace has the id of that at its end.
    const suffix = /\.([^./]+)$/.exec(id)?.[1];
    if (suffix !== undefined && suffix !== "root" && !core.namespaces.byId(suffix)) {
      if (typeof d.raw["lease_id"] === "string" && d.string("url_lease_id") === "") throw new LogicalError(500, "no namespace");
      throw badRequest(unknown);
    }
    const lease = leases.get(id);
    return lease?.namespaceId === namespace.id ? lease : undefined;
  };

  const lookup = (_r: Request, d: FieldData): Response => {
    const lease = find(d, "invalid lease");
    if (!lease) throw badRequest("invalid lease");
    return {
      data: {
        expire_time: lease.expireTimeText || null, id: lease.id, issue_time: lease.issueTimeText, last_renewal: lease.lastRenewal ?? null, renewable: lease.renewable,
        ttl: lease.expireTime > 0 ? Math.max(0, Math.floor((lease.expireTime - Date.now()) / 1000)) : 0,
      },
    };
  };

  const renew = async (_r: Request, d: FieldData): Promise<Response> => {
    const lease = find(d);
    if (!lease) throw badRequest("lease not found");
    const { lease: next, response } = await core.renewLease(lease, d.number("increment"));
    return { ...(response?.data ? { data: response.data } : {}), ...(response?.warnings?.length ? { warnings: response.warnings } : {}), lease: { id: next.id, duration: next.ttl, renewable: next.renewable } };
  };

  const revoke = async (_r: Request, d: FieldData): Promise<Response | undefined> => {
    const lease = find(d);
    if (!d.bool("sync")) {
      if (lease) leases.revokeSoon(lease.id);
      return { raw: { status: 202 } };
    }
    if (lease) await leases.revoke(lease.id);
    return undefined;
  };

  const revokePrefix = (force: boolean) => async (_r: Request, d: FieldData): Promise<Response | undefined> => {
    const prefix = d.string("prefix");
    if (force || d.bool("sync")) {
      await leases.revokePrefix(namespace.id, prefix, { force });
      return undefined;
    }
    for (const lease of leases.withPrefix(namespace.id, prefix)) leases.revokeSoon(lease.id);
    return { raw: { status: 202 } };
  };

  const irrevocable = (d: FieldData): Lease[] => {
    if (d.string("type") !== "irrevocable") throw d.string("type") === "" ? notFound() : badRequest("invalid lease type specified; must be \"irrevocable\"");
    return [...leases.all()].filter((l) => l.revokeError && (l.namespaceId === namespace.id || (d.bool("include_child_namespaces") && core.namespaces.byId(l.namespaceId)?.path.startsWith(namespace.path))));
  };
  const listFields: Record<string, FieldSpec> = { type: { type: "string" }, include_child_namespaces: { type: "bool" }, limit: { type: "string" } };

  const prefixField: Record<string, FieldSpec> = { prefix: { type: "string" }, sync: { type: "bool", default: true } };

  return [
    {
      pattern: "leases/lookup(?:/(?<prefix>.*))?", summary: "Shows a lease, or lists leases below a prefix.", fields: { ...ID_FIELDS, prefix: { type: "string" }, ...PAGE_FIELDS },
      operations: {
        update: lookup,
        list: (_r, d) => {
          const prefix = d.string("prefix");
          return listResponse(pageNames(leases.list(namespace.id, prefix === "" || prefix.endsWith("/") ? prefix : `${prefix}/`), pageOf(d)));
        },
      },
    },
    { pattern: "(?:leases/)?renew(?:/(?<url_lease_id>.+))?", summary: "Extends a lease.", fields: RENEW_FIELDS, operations: { update: renew } },
    { pattern: "(?:leases/)?revoke(?:/(?<url_lease_id>.+))?", summary: "Ends a lease now.", fields: REVOKE_FIELDS, operations: { update: revoke } },
    { pattern: "(?:leases/)?revoke-prefix/(?<prefix>.+)", summary: "Ends all leases below a prefix.", fields: prefixField, operations: { update: revokePrefix(false) } },
    { pattern: "(?:leases/)?revoke-force/(?<prefix>.+)", summary: "Ends all leases below a prefix, even when taking back a secret fails.", fields: { prefix: { type: "string" } }, operations: { update: revokePrefix(true) } },
    {
      pattern: "leases/tidy", summary: "Cleans up leases whose token is gone.",
      operations: {
        update: () => {
          void (async () => {
            let dropped = 0;
            for (const lease of [...leases.all()]) {
              if (lease.auth ? await core.tokens.byHash(lease.auth.tokenHash) : !lease.tokenHash || (await core.tokens.byHash(lease.tokenHash))) continue;
              leases.revokeSoon(lease.id);
              dropped++;
            }
            ctx.config.logger.info("lease tidy finished", { dropped });
          })().catch((error: unknown) => ctx.config.logger.error("lease tidy failed", { error: errorMessage(error) }));
          return { status: 202, warnings: [TIDY_STARTED] };
        },
      },
    },
    {
      pattern: "leases/count", summary: "Counts leases that can't be revoked.", fields: listFields,
      operations: {
        read: (_r, d) => {
          const counts: Record<string, number> = {};
          const found = irrevocable(d);
          for (const lease of found) counts[lease.mountAccessor] = (counts[lease.mountAccessor] ?? 0) + 1;
          return { data: { counts, lease_count: found.length } };
        },
      },
    },
    {
      pattern: "leases", summary: "Lists leases that can't be revoked.", fields: listFields,
      operations: {
        read: (_r, d) => {
          const found = irrevocable(d);
          const limit = d.string("limit") === "none" ? Infinity : Number(d.string("limit") || 10_000);
          if (Number.isNaN(limit) || limit < 0) throw new LogicalError(400, "invalid 'limit' provided");
          return { data: { lease_count: found.length, leases: found.slice(0, limit).map((l) => ({ error: l.revokeError, lease_id: l.id })) } };
        },
      },
    },
  ];
}
