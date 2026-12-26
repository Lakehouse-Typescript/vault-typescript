#!/usr/bin/env node
import { existsSync } from "node:fs";
import { basename } from "node:path";

const built = new URL("../dist/cli/start.js", import.meta.url);
// A checkout without a build runs the sources.
const { start } = await import(existsSync(built) ? built.href : new URL("../src/cli/start.ts", import.meta.url).href);
await start(process.argv.slice(2), basename(process.argv[1] ?? "").replace(/^vault-ts\.js$/, "vault"));
