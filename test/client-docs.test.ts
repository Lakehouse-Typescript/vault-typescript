import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { it } from "node:test";

const root = resolve(import.meta.dirname, "..");

/** All blocks with code, from the guide and from the comments that editors show. */
function examples(): Map<string, string> {
  const found = new Map<string, string>();
  const add = (name: string, text: string): void => { for (const [i, block] of [...text.matchAll(/```ts\n([\s\S]*?)```/g)].entries()) found.set(`${name}-${i}`, block[1]!); };
  for (const file of ["README.md", "docs/client.md", "docs/server.md"]) add(file.replace(/\W/g, "_"), readFileSync(join(root, file), "utf8"));
  for (const file of readdirSync(join(root, "src/client"), { recursive: true, encoding: "utf8" }).filter((name) => name.endsWith(".ts"))) {
    add(file.replace(/\W/g, "_"), readFileSync(join(root, "src/client", file), "utf8").replace(/^ *\* ?/gm, ""));
  }
  return found;
}

it("has examples that compile", () => {
  const directory = mkdtempSync(join(tmpdir(), "vault-docs-"));
  try {
    const all = examples();
    assert.ok(all.size > 50, String(all.size));
    for (const [name, code] of all) {
      const imported = /import \{([^}]*)\} from "vault-typescript";/.exec(code)?.[1] ?? "";
      const missing = ["VaultClient", "isVaultError", "nodeTransport", "fetchTransport"].filter((word) => new RegExp(`\\b${word}\\b`).test(code) && !new RegExp(`\\b${word}\\b`).test(imported) && !code.includes(`{ ${word} }`));
      const start = missing.map((word) => `import { ${word} } from "vault-typescript${word === "nodeTransport" ? "/node" : ""}";\n`).join("");
      const vault = /\bvault\b/.test(code) && !/\b(?:const|using) vault\b/.test(code) ? 'declare const vault: import("vault-typescript").VaultClient;\n' : "";
      writeFileSync(join(directory, `${name}.ts`), `${start}${vault}${code}\nexport {};\n`);
    }
    mkdirSync(join(directory, "node_modules"));
    symlinkSync(join(root, "node_modules/@types"), join(directory, "node_modules/@types"));
    const { compilerOptions } = JSON.parse(readFileSync(join(root, "tsconfig.json"), "utf8")) as { compilerOptions: object };
    // The parts of Zod that the examples use, so that the tests need no further package.
    writeFileSync(join(directory, "zod.d.ts"), `import type { InferOutput, StandardSchema } from "vault-typescript";
export declare const z: { string(): StandardSchema<unknown, string>; number(): StandardSchema<unknown, number>; object<S extends Record<string, StandardSchema<unknown, unknown>>>(shape: S): StandardSchema<unknown, { [K in keyof S]: InferOutput<S[K]> }> };`);
    writeFileSync(join(directory, "package.json"), '{ "type": "module" }');
    writeFileSync(join(directory, "tsconfig.json"), JSON.stringify({
      compilerOptions: { ...compilerOptions, paths: { zod: [join(directory, "zod.d.ts")], "vault-typescript": [join(root, "src/client/index.ts")], "vault-typescript/node": [join(root, "src/client/node-transport.ts")], "vault-typescript/server": [join(root, "src/server/index.ts")] } }, include: ["*.ts"],
    }));
    const { stdout, status } = spawnSync(process.execPath, [join(root, "node_modules/typescript/bin/tsc"), "-p", directory, "--noEmit"], { encoding: "utf8" });
    assert.equal(stdout, "");
    assert.equal(status, 0);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
