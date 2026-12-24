import type { Core } from "../../core/core.ts";
import type { BackendConfig, NamespaceRecord } from "../../core/types.ts";
import { listResponse, rest, type Backend } from "../../logical/framework.ts";
import type { Storage } from "../../logical/storage.ts";
import type { Request } from "../../logical/types.ts";
import { LogicalError, badRequest, multiError, notFound } from "../../util/errors.ts";
import { parseJson } from "../../util/json.ts";

/** Private storage of every token at cubbyhole/. It ends with the token. */
export function cubbyholeBackend(core: Core, _namespace: NamespaceRecord, config: BackendConfig): Backend {
  const hole = async (request: Request): Promise<Storage> => {
    if (request.path === "" && request.operation !== "list" && request.operation !== "delete") throw new LogicalError(500, "1 error occurred:\n\t* missing path\n\n");
    const entry = await core.tokens.lookup(request.clientToken ?? "");
    if (!entry?.cubbyholeId) throw badRequest("cubbyhole operations are only supported by service tokens");
    return config.storage.view(`${entry.cubbyholeId}/`);
  };
  return {
    help: "The cubbyhole engine keeps secrets that only the token that wrote them can read.",
    paths: [{
      pattern: rest("path"), summary: "Reads, writes, lists and deletes private secrets.", takesArbitraryInput: true, unchecked: true, fields: { path: { type: "string" } },
      exists: async (r) => (await (await hole(r)).get(r.path)) !== undefined,
      operations: {
        read: async (r) => {
          const saved = await (await hole(r)).get(r.path);
          if (!saved) throw notFound();
          return { data: parseJson(saved.toString()) as Record<string, unknown> };
        },
        update: async (r) => {
          if (Object.keys(r.data).length === 0) throw new LogicalError(500, multiError("missing data fields"));
          await (await hole(r)).put(r.path, JSON.stringify(r.data));
        },
        delete: async (r) => (await hole(r)).delete(r.path),
        list: async (r) => listResponse(await (await hole(r)).list(r.path === "" || r.path.endsWith("/") ? r.path : `${r.path}/`)),
      },
    }],
  };
}
