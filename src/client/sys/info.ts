/** Whether the server is open, and how far the holders are. */
export interface SealStatus {
  readonly type: string;
  readonly initialized: boolean;
  readonly sealed: boolean;
  /** Parts needed to unseal. */
  readonly t: number;
  /** All parts. */
  readonly n: number;
  /** Parts given so far. */
  readonly progress: number;
  readonly nonce: string;
  readonly version: string;
  readonly buildDate?: string;
  readonly migration: boolean;
  readonly recoverySeal: boolean;
  readonly storageType?: string;
  readonly clusterName?: string;
  readonly clusterId?: string;
  readonly commitDate?: string;
}

/** State of one node. */
export interface Health {
  readonly initialized: boolean;
  readonly sealed: boolean;
  /** True for a node that waits to take over. */
  readonly standby: boolean;
  readonly performanceStandby?: boolean;
  readonly version: string;
  readonly enterprise?: boolean;
  readonly clusterName?: string;
  readonly clusterId?: string;
  /** Unix seconds. */
  readonly serverTimeUtc: number;
  readonly replicationPerformanceMode?: string;
  readonly replicationDrMode?: string;
  readonly echoDurationMs?: number;
  readonly clockSkewMs?: number;
}

/** The active node of a cluster. */
export interface Leader {
  readonly haEnabled: boolean;
  readonly isSelf: boolean;
  readonly activeTime?: string;
  /** Address of the active node. */
  readonly leaderAddress: string;
  readonly leaderClusterAddress: string;
  readonly performanceStandby?: boolean;
  readonly raftCommittedIndex?: number;
  readonly raftAppliedIndex?: number;
}

/** One node of a cluster. */
export interface HaNode {
  readonly hostname: string;
  readonly apiAddress: string;
  readonly clusterAddress: string;
  readonly activeNode: boolean;
  readonly lastEcho: string | null;
  readonly version?: string;
  readonly upgradeVersion?: string;
  readonly echoDurationMs?: number;
  readonly clockSkewMs?: number;
}

/** The current encryption key of the storage. */
export interface KeyStatus {
  /** Number of the current encryption key. */
  readonly term: number;
  readonly installTime: string;
  readonly encryptions: number;
}

/** When the server changes its encryption key on its own. */
export interface KeyRotation {
  readonly enabled: boolean;
  readonly maxOperations: number;
  /** Seconds. 0 means no fixed time. */
  readonly interval: number;
}

/** Which web pages may call the server. */
export interface Cors {
  readonly enabled: boolean;
  readonly allowedOrigins?: readonly string[];
  readonly allowedHeaders?: readonly string[];
}

/** How much the server logs. */
export type LogLevel = "trace" | "debug" | "info" | "warn" | "error";
