import { createRequire } from "node:module";
import { BUILD_DATE, VAULT_VERSION } from "../version.ts";

/** Starts like the text scripts look for. */
export function versionText(): string {
  const { version } = createRequire(import.meta.url)("../../package.json") as { version: string };
  return `Vault v${VAULT_VERSION} (vault-typescript ${version}), built ${BUILD_DATE}`;
}
