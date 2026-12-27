import assert from "node:assert/strict";
import { test } from "node:test";
import { VaultError, isVaultError } from "../src/client/index.ts";
import { VaultError as CatalogError, isVaultError as fromCatalog } from "../src/error-catalog.ts";

test("the error entry point preserves VaultError identity", () => {
  assert.equal(CatalogError, VaultError);
  assert.equal(fromCatalog, isVaultError);
});
