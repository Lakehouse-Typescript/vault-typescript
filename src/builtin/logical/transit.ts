import type { BackendConfig } from "../../core/types.ts";
import type { Backend, FieldData, PathSpec } from "../../logical/framework.ts";
import type { Request, Response } from "../../logical/types.ts";
import { badRequest, errorMessage } from "../../util/errors.ts";
import { toolPaths } from "../system/tools.ts";
import { backupPaths } from "./transit/backup.ts";
import { certificatePaths } from "./transit/certificates.ts";
import { cipherPaths } from "./transit/encrypting.ts";
import { Keyring } from "./transit/keyring.ts";
import { managePaths, rotateDueKeys } from "./transit/manage.ts";
import { signingPaths } from "./transit/signing.ts";
import { transferPaths } from "./transit/transfer.ts";

const SMALLEST_CACHE = 10;

/** Encrypts, signs and makes HMACs for callers who never see the keys. */
export async function transitBackend(config: BackendConfig): Promise<Backend> {
  const { storage } = config;
  const settings = storage.view("config/");
  const keys = new Keyring(storage);
  let cacheSize = (await settings.getJson<{ size: number }>("cache"))?.size ?? 0;
  let upsertDisabled = (await settings.getJson<{ disable_upsert: boolean }>("keys"))?.disable_upsert ?? false;
  keys.resize(cacheSize);

  const configPaths: PathSpec[] = [
    {
      pattern: "cache-config", summary: "Reads and sets how many keys stay in memory.", fields: { size: { type: "int", description: "Number of keys, at least 10. Zero for no limit." } },
      operations: {
        read: () => ({ data: { size: cacheSize } }),
        update: async (_request: Request, data: FieldData): Promise<Response> => {
          const size = data.number("size");
          if (size !== 0 && size < SMALLEST_CACHE) throw badRequest(`size must be 0 or a value greater or equal to ${SMALLEST_CACHE}`);
          await settings.putJson("cache", { size });
          cacheSize = size;
          keys.resize(size);
          return { data: { size } };
        },
      },
    },
    {
      pattern: "config/keys", summary: "Reads and sets what goes for all keys.", fields: { disable_upsert: { type: "bool", description: "Stops encrypt requests from making a key that does not exist." } },
      operations: {
        read: () => ({ data: { disable_upsert: upsertDisabled } }),
        update: async (_request: Request, data: FieldData): Promise<Response> => {
          const disabled = data.bool("disable_upsert");
          await settings.putJson("keys", { disable_upsert: disabled });
          upsertDisabled = disabled;
          return { data: { disable_upsert: disabled } };
        },
      },
    },
  ];

  return {
    help: "The transit engine encrypts and signs data without storing it. The keys stay on the server.",
    paths: [
      ...managePaths(keys), ...certificatePaths(keys), ...transferPaths(keys, storage.view("import/")), ...backupPaths(keys), ...cipherPaths(keys, async () => !upsertDisabled), ...signingPaths(keys),
      ...toolPaths("", true), ...configPaths,
    ],
    async periodic() {
      await rotateDueKeys(keys, (key, error) => config.logger.warn("a key could not be rotated", { key, error: errorMessage(error) }));
    },
    close() {
      keys.clear();
    },
  };
}
