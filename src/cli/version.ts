import { BUILD_DATE, PACKAGE_VERSION, VAULT_VERSION } from "../version.ts";

/** Starts like the text scripts look for. */
export function versionText(): string {
  return `Vault v${VAULT_VERSION} (vault-typescript ${PACKAGE_VERSION}), built ${BUILD_DATE}`;
}
