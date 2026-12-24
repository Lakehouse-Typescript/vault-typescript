import { Area, typed } from "../area.ts";
import { VaultError } from "../errors.ts";
import type { CallOptions, WithRaw } from "../types.ts";
import { mapFromWire } from "../wire.ts";

/** How to split the unseal key. */
export interface InitSettings {
  /** Parts that the unseal key is split into. */
  readonly secretShares?: number;
  /** Parts that it takes to unseal. */
  readonly secretThreshold?: number;
  /** PGP keys in base64, one per part, so that each holder can read only their own. */
  readonly pgpKeys?: readonly string[];
  readonly rootTokenPgpKey?: string;
  /** For servers that unseal themselves: parts of the recovery key. */
  readonly recoveryShares?: number;
  readonly recoveryThreshold?: number;
  readonly recoveryPgpKeys?: readonly string[];
}

/** The unseal key parts and the first root token. */
export interface InitResult {
  /** The unseal key parts in hex. Store them apart from each other. */
  readonly keys: readonly string[];
  readonly keysBase64: readonly string[];
  readonly recoveryKeys?: readonly string[] | null;
  readonly recoveryKeysBase64?: readonly string[] | null;
  readonly rootToken: string;
}

/** How far a new split of the unseal key is. */
export interface RekeyStatus {
  readonly nonce: string;
  readonly started: boolean;
  /** Parts needed to unseal afterwards. */
  readonly t: number;
  /** Parts afterwards. */
  readonly n: number;
  readonly progress: number;
  readonly required: number;
  readonly pgpFingerprints: readonly string[] | null;
  readonly backup: boolean;
  readonly verificationRequired: boolean;
  readonly verificationNonce?: string;
}

/** The state after one more part. */
export interface RekeyUpdate extends Partial<RekeyStatus> {
  readonly nonce: string;
  /** True when the last part came in. The new parts are in `keys` then. */
  readonly complete?: boolean;
  readonly keys?: readonly string[];
  readonly keysBase64?: readonly string[];
}

/** Splits the unseal key anew. Each holder of an old part gives it in turn. */
export class Rekey extends Area {
  start(settings: { readonly secretShares: number; readonly secretThreshold: number; readonly pgpKeys?: readonly string[]; readonly backup?: boolean; /** Uses the new key only after `verify` got enough of its parts. */ readonly requireVerification?: boolean }, options?: CallOptions): Promise<WithRaw<RekeyStatus>> {
    return this.call<RekeyStatus>("POST", "rekey/init", settings, options);
  }

  readStatus(options?: CallOptions): Promise<WithRaw<RekeyStatus>> {
    return this.call<RekeyStatus>("GET", "rekey/init", undefined, options);
  }

  /** Gives one old part. */
  submit(key: string, nonce: string, options?: CallOptions): Promise<WithRaw<RekeyUpdate>> {
    return this.call<RekeyUpdate>("POST", "rekey/update", { key, nonce }, options);
  }

  /** Gives one new part, when the start asked for verification. */
  verify(key: string, nonce: string, options?: CallOptions): Promise<WithRaw<{ readonly nonce: string; readonly complete?: boolean; readonly progress?: number }>> {
    return this.call("POST", "rekey/verify", { key, nonce }, options);
  }

  cancel(options?: CallOptions & { readonly nonce?: string }): Promise<void> {
    return this.tell("DELETE", "rekey/init", options?.nonce === undefined ? undefined : { nonce: options.nonce }, options);
  }
}

/** How far a new root token is. */
export interface GenerateRootStatus {
  readonly nonce: string;
  readonly started: boolean;
  readonly progress: number;
  readonly required: number;
  readonly complete: boolean;
  /** The new token in its encoded form, after the last part. */
  readonly encodedToken: string;
  readonly encodedRootToken: string;
  readonly pgpFingerprint: string;
  /** Opens the encoded token. Only the answer to `start` has it. */
  readonly otp: string;
  readonly otpLength: number;
}

/**
 * Makes a new root token from the unseal key parts.
 *
 * @example
 * ```ts
 * const { otp, nonce } = await vault.sys.generateRoot.start();
 * const status = await vault.sys.generateRoot.submit("key part", nonce);
 * if (status.complete) console.log(vault.sys.generateRoot.decode(status.encodedToken, otp));
 * ```
 */
export class GenerateRoot extends Area {
  start(settings: { /** Encrypts the token with this key instead of a one-time password. */ readonly pgpKey?: string } = {}, options?: CallOptions): Promise<WithRaw<GenerateRootStatus>> {
    return this.call<GenerateRootStatus>("POST", "generate-root/attempt", settings, options);
  }

  readStatus(options?: CallOptions): Promise<WithRaw<GenerateRootStatus>> {
    return this.call<GenerateRootStatus>("GET", "generate-root/attempt", undefined, options);
  }

  submit(key: string, nonce: string, options?: CallOptions): Promise<WithRaw<GenerateRootStatus>> {
    return this.call<GenerateRootStatus>("POST", "generate-root/update", { key, nonce }, options);
  }

  cancel(options?: CallOptions): Promise<void> {
    return this.tell("DELETE", "generate-root/attempt", undefined, options);
  }

  /** Opens the encoded token with the one-time password of `start`. Nothing leaves this process. */
  decode(encodedToken: string, otp: string): string {
    let bytes: string;
    try {
      bytes = atob(encodedToken);
    } catch (cause) {
      throw new VaultError("INVALID_ARGUMENT", "The encoded token is not base64.", { cause });
    }
    if (bytes.length !== otp.length) throw new VaultError("INVALID_ARGUMENT", "The one-time password does not belong to this token.");
    return Array.from(bytes, (letter, i) => String.fromCharCode(letter.charCodeAt(0) ^ otp.charCodeAt(i))).join("");
  }
}

/** One node in the storage cluster. */
export interface RaftServer {
  readonly nodeId: string;
  /** Address for other nodes. */
  readonly address: string;
  readonly leader: boolean;
  readonly voter: boolean;
  readonly protocolVersion: string;
}

/** How the storage cluster looks after its nodes. */
export interface AutopilotConfig {
  readonly cleanupDeadServers: boolean;
  readonly deadServerLastContactThreshold: string;
  readonly lastContactThreshold: string;
  readonly maxTrailingLogs: number;
  readonly minQuorum: number;
  readonly serverStabilizationTime: string;
  readonly disableUpgradeMigration?: boolean;
}

/** Health of the storage cluster. */
export interface AutopilotState {
  readonly healthy: boolean;
  /** Nodes that may fail while the cluster keeps working. */
  readonly failureTolerance: number;
  readonly leader: string;
  readonly voters: readonly string[];
  readonly nonVoters?: readonly string[] | null;
  readonly servers: Readonly<Record<string, AutopilotServer>>;
}

/** Health of one node. */
export interface AutopilotServer {
  readonly id: string;
  readonly name: string;
  readonly address: string;
  readonly nodeStatus: string;
  readonly status: string;
  readonly healthy: boolean;
  readonly lastContact: string;
  readonly lastTerm: number;
  readonly lastIndex: number;
  readonly stableSince: string;
  readonly version: string;
  readonly nodeType: string;
}

/** How a node finds the cluster and trusts it. */
export interface RaftJoinSettings {
  /** Address of a node of the cluster, such as "https://vault-1:8200". */
  readonly leaderApiAddr?: string;
  readonly leaderCaCert?: string;
  readonly leaderClientCert?: string;
  readonly leaderClientKey?: string;
  readonly leaderTlsServername?: string;
  /** Finds nodes through a cloud provider. */
  readonly autoJoin?: string;
  readonly autoJoinScheme?: "https" | "http";
  readonly autoJoinPort?: number;
  readonly nonVoter?: boolean;
  /** Tries again until it works. */
  readonly retry?: boolean;
}

/**
 * The built-in cluster storage.
 *
 * @example
 * ```ts
 * import { createWriteStream } from "node:fs";
 * import { pipeline } from "node:stream/promises";
 *
 * await pipeline(await vault.sys.raft.snapshot(), createWriteStream("vault.snap"));
 * ```
 */
export class Raft extends Area {
  /** The nodes of the cluster. */
  async listServers(options?: CallOptions): Promise<RaftServer[]> {
    return (await this.call<{ config: { servers: RaftServer[] } }>("GET", "storage/raft/configuration", undefined, options)).config.servers;
  }

  /** Lets this node join a cluster. */
  async join(settings: RaftJoinSettings, options?: CallOptions): Promise<boolean> {
    return (await this.call<{ joined: boolean }>("POST", "storage/raft/join", settings, options)).joined;
  }

  removeServer(serverId: string, options?: CallOptions): Promise<void> {
    return this.tell("POST", "storage/raft/remove-peer", { serverId }, options, true);
  }

  /** Health of every node. */
  async readAutopilotState(options?: CallOptions): Promise<WithRaw<AutopilotState> | undefined> {
    const answer = await this.find<AutopilotState>("storage/raft/autopilot/state", options);
    // The names of the nodes are keys here, so they stay as they are.
    return answer && typed<AutopilotState>({ ...answer, servers: mapFromWire((answer.raw["data"] as { servers?: unknown }).servers) }, answer.raw);
  }

  readAutopilotConfig(options?: CallOptions): Promise<WithRaw<AutopilotConfig> | undefined> {
    return this.find<AutopilotConfig>("storage/raft/autopilot/configuration", options);
  }

  writeAutopilotConfig(config: Partial<AutopilotConfig>, options?: CallOptions): Promise<void> {
    return this.tell("POST", "storage/raft/autopilot/configuration", config, options, true);
  }

  /** A backup of all data as a stream. It is encrypted, and restoring it takes the same unseal key. */
  async snapshot(options?: CallOptions): Promise<ReadableStream<Uint8Array>> {
    return (await this.vault.request("GET", "sys/storage/raft/snapshot", { ...options, as: "stream" })).data;
  }

  /** Brings a backup back. Takes bytes, a file or a stream. `force` accepts one of another cluster. */
  async restore(snapshot: Uint8Array | Blob | ReadableStream<Uint8Array> | AsyncIterable<Uint8Array>, options?: CallOptions & { readonly force?: boolean }): Promise<void> {
    await this.vault.request("POST", options?.force ? "sys/storage/raft/snapshot-force" : "sys/storage/raft/snapshot", { ...options, body: snapshot });
  }
}
