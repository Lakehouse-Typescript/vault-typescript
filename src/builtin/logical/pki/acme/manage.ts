/** Paths for operators: keys that bind accounts, and the accounts themselves. */
import { randomBytes } from "node:crypto";
import { named, listResponse, type PathSpec } from "../../../../logical/framework.ts";
import { LogicalError, badRequest } from "../../../../util/errors.ts";
import { uuid } from "../../../../util/random.ts";
import { PAGE_FIELDS, pageOf } from "../../../token.ts";
import { EAB_PREFIX } from "./jws.ts";
import type { Orders } from "./orders.ts";
import { now } from "./runner.ts";
import type { Account, AcmeStore, EabKey } from "./store.ts";
import { quote } from "../../../../util/quote.ts";

export const UUID = "[\\da-fA-F]{8}-[\\da-fA-F]{4}-[\\da-fA-F]{4}-[\\da-fA-F]{4}-[\\da-fA-F]{12}";

export function managementPaths(store: AcmeStore, orders: Orders, prefix: string): PathSpec[] {
  return [
    {
      pattern: `${prefix}new-eab`, summary: "Makes a key that binds a new ACME account to its receiver.", fields: { issuer_ref: { type: "string", description: "Name or id of an issuer." }, role: { type: "string", description: "Name of a role." } },
      operations: {
        update: async (_r, data) => {
          const directory = `${data.has("issuer_ref") ? `issuer/${data.string("issuer_ref")}/` : ""}${data.has("role") ? `roles/${data.string("role")}/` : ""}`;
          const eab: EabKey = { id: uuid(), key_type: "hs", key: randomBytes(32).toString("base64url"), directory, created_on: now() };
          await store.saveEab(eab);
          return { data: { ...shownEab(eab), id: eab.id, key: EAB_PREFIX + eab.key } };
        },
      },
    },
    {
      pattern: "eab", summary: "Lists the unused keys for new ACME accounts.", fields: PAGE_FIELDS,
      operations: {
        list: async (_r, data) => {
          const keys = (await Promise.all((await store.eabIds(pageOf(data))).map((id) => store.eab(id)))).filter((one) => one !== undefined);
          return listResponse(keys.map((one) => one.id), Object.fromEntries(keys.map((one) => [one.id, shownEab(one)])));
        },
      },
    },
    { pattern: `eab/(?<key_id>${UUID})`, summary: "Deletes an unused key for a new ACME account.", fields: { key_id: { type: "string", description: "Id of the key." } }, operations: { delete: async (_r, data) => { await store.deleteEab(data.string("key_id")); return { data: undefined, status: 200 }; } } },
    { pattern: "acme/mgmt/account/keyid", summary: "Lists the ACME accounts.", operations: { list: async () => listResponse(await store.accountIds()) } },
    {
      pattern: `acme/mgmt/account/keyid/${named("keyid")}`, summary: "Shows an ACME account or changes its status.", fields: { keyid: { type: "string", description: "Id of the account." }, status: { type: "string", description: "New status: valid or revoked.", allowed: ["valid", "revoked"] } },
      operations: {
        read: async (_r, data) => {
          const account = await store.account(data.string("keyid"));
          if (!account) throw new LogicalError(404, `ACME key id ${data.string("keyid")} did not exist`);
          const list = await orders.ofAccount(account.id);
          return {
            data: {
              ...shownAccount(account),
              orders: list.map((order) => ({
                cert_expiry: order.certificate_expires, cert_serial_number: order.serial.replaceAll("-", ":"), identifiers: order.identifiers.map((one) => one.value.replace(/^\*\./, "")), order_expiry: order.expires, order_id: order.id, status: order.status,
              })),
            },
          };
        },
        update: (_r, data) => {
          const status = data.string("status");
          const id = data.string("keyid");
          if (status !== "valid" && status !== "revoked") throw badRequest(`invalid status ${quote(status)}`);
          return store.locks.run(id, async () => {
            const account = await store.account(id);
            if (!account) throw new LogicalError(404, `ACME key id ${quote(id)} did not exist`);
            const next: Account = { ...account, status, revoked_at: status === "revoked" ? now() : "" };
            await store.saveAccount(next);
            return { data: shownAccount(next) };
          });
        },
      },
    },
  ];
}

const shownEab = (eab: EabKey): Record<string, unknown> => ({ acme_directory: `${eab.directory}acme/directory`, created_on: eab.created_on, key_type: eab.key_type });

function shownAccount(account: Account): Record<string, unknown> {
  const { eab } = account;
  return {
    contacts: account.contact.length > 0 ? account.contact : null, created_time: account.created, directory: `${account.directory}acme/`, eab: eab ? { created_time: eab.created, directory: `${eab.directory}acme/`, eab_id: eab.id, key_type: eab.key_type } : {},
    key_id: account.id, revoked_time: account.revoked_at, status: account.status,
  };
}
