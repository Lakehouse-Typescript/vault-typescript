import { processIo } from "./io.ts";
import { run } from "./main.ts";

/** Runs the command line of this process. `name` is what the program was called by. */
export async function start(args: readonly string[], name: string): Promise<void> {
  // The same as the flag --disable-proto=delete: names from outside can never reach the prototype of all objects.
  delete (Object.prototype as { __proto__?: unknown }).__proto__;
  process.exitCode = await run(args, await processIo(), name || "vault-ts");
}
