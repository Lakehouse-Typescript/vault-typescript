import type { Core } from "../../core/core.ts";
import type { BackendConfig, NamespaceRecord } from "../../core/types.ts";
import type { Backend } from "../../logical/framework.ts";
import { infoPaths } from "./info.ts";
import { leasePaths } from "./leases.ts";
import { mountPaths } from "./mounts.ts";
import { namespacePaths } from "./namespaces.ts";
import { pluginPaths } from "./plugins.ts";
import { policyPaths } from "./policies.ts";
import { settingPaths } from "./settings.ts";
import { toolPaths } from "./tools.ts";

/** The engine behind sys/. */
export function systemBackend(core: Core, namespace: NamespaceRecord, config: BackendConfig): Backend {
  const ctx = { core, namespace, config };
  return {
    help: "The system engine controls the server itself: mounts, policies, leases, audit and more.",
    headersPassed: ["accept", "x-vault-mfa"],
    paths: [
      ...(core.options.systemPaths?.(core, namespace) ?? []),
      ...mountPaths(ctx), ...policyPaths(ctx), ...leasePaths(ctx), ...settingPaths(ctx), ...toolPaths(), ...infoPaths(ctx), ...namespacePaths(ctx), ...pluginPaths(ctx),
    ],
    special: {
      unauthenticated: [
        "wrapping/lookup", "wrapping/pubkey", "replication/status", "internal/specs/openapi", "internal/ui/mounts", "internal/ui/mounts/*", "internal/ui/namespaces", "internal/ui/feature-flags",
        "internal/ui/unauthenticated-messages", "mfa/validate", "storage/raft/bootstrap/challenge", "storage/raft/bootstrap/answer", ...(core.options.unauthenticatedAccess?.includes("metrics") ? ["metrics"] : []),
      ],
      sudo: [
        "auth/*", "mounts/auth/+/tune", "remount", "audit", "audit/*", "raw", "raw/*", "rotate", "rotate/*", "seal", "step-down", "config/cors", "config/auditing/*", "config/ui/headers", "config/ui/headers/*",
        "plugins/catalog/*", "revoke-prefix/*", "revoke-force/*", "leases/revoke-prefix/*", "leases/revoke-force/*", "leases/lookup/*", "leases", "storage/raft/snapshot-auto/config/*", "leases/tidy",
        "internal/inspect/*", "internal/counters/activity/export", "host-info", "in-flight-req", "pprof/*", "namespaces/api-lock/*",
      ],
    },
  };
}
