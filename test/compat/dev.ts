import { startServer } from "../../src/server/index.ts";

/** Trial server for the comparisons with real Vault. */
const server = await startServer({ dev: { rootToken: "root", listenAddress: `127.0.0.1:${process.env["PORT"] ?? 18400}` }, logLevel: "info" });
console.log(server.url);
