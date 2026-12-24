import type { Core } from "../core/core.ts";
import type { NamespaceRecord } from "../core/types.ts";
import type { PathSpec } from "../logical/framework.ts";
import { LogicalError, badRequest, errorMessage, internalError, unsupportedPath } from "../util/errors.ts";
import { decodeBase64 } from "../util/base64.ts";
import type { JoinTarget, RaftStorage } from "./storage.ts";

/** Reads the body of a join request. */
export function joinTarget(body: Record<string, unknown>): JoinTarget {
  const text = (name: string): string | undefined => {
    const value = body[name];
    return typeof value === "string" && value !== "" ? value : undefined;
  };
  if (text("auto_join")) throw badRequest("auto_join is not available; name the servers with leader_api_addr");
  return { leaderApiAddress: text("leader_api_addr") ?? "", caCert: text("leader_ca_cert"), clientCert: text("leader_client_cert"), clientKey: text("leader_client_key"), serverName: text("leader_tls_servername") };
}

/** Endpoints below sys/storage/raft. */
export function raftPaths(raft: RaftStorage): (core: Core, namespace: NamespaceRecord) => PathSpec[] {
  return (core, namespace) => {
    if (namespace.id !== "root") return [];
    const restore = (force: boolean): PathSpec => ({
      pattern: `storage/raft/snapshot${force ? "-force" : ""}`,
      summary: force ? "Restores a snapshot of any cluster." : "Saves the data of the cluster as one file, or restores such a file.",
      unchecked: true,
      takesArbitraryInput: true,
      operations: {
        ...(force ? {} : {
          read: async () => ({
            raw: { status: 200, contentType: "application/gzip", body: raft.saveSnapshot(core.barrier.rootKey) }, headers: { "Content-Disposition": "attachment" },
          }),
        }),
        update: async (request) => {
          if (!request.bodyStream) throw badRequest("no request body provided");
          try {
            await raft.restoreSnapshot(request.bodyStream, core.barrier.rootKey, force);
          } catch (error) {
            throw error instanceof LogicalError ? error : internalError(errorMessage(error));
          }
        },
      },
    });
    const paths: PathSpec[] = [
      {
        pattern: "storage/raft/bootstrap/challenge", summary: "First step of a new server on its way into the cluster.", fields: { server_id: { type: "string" } },
        operations: {
          update: async (_request, d) => {
            if (!d.string("server_id")) throw badRequest("no server id provided");
            return { data: await raft.challenge(core.seal, core.barrier.rootKey, d.string("server_id")) };
          },
        },
      },
      {
        pattern: "storage/raft/bootstrap/answer", summary: "Second step of a new server on its way into the cluster.",
        fields: { server_id: { type: "string" }, answer: { type: "string" }, cluster_addr: { type: "string" }, non_voter: { type: "bool" } },
        operations: {
          update: async (_request, d) => {
            const [serverId, answer, address] = [d.string("server_id"), d.string("answer"), d.string("cluster_addr")];
            if (!serverId) throw badRequest("no server_id provided");
            if (!answer) throw badRequest("no answer provided");
            if (!address) throw badRequest("no cluster_addr provided");
            return { data: await raft.admit({ serverId, answer: decodeBase64(answer).toString("base64"), address, observer: d.bool("non_voter") }) };
          },
        },
      },
      {
        pattern: "storage/raft/bootstrap", summary: "Makes a server the first member of a cluster. That happens with the initialization here.",
        operations: { update: () => { throw new LogicalError(500, "could not bootstrap clustered storage: error bootstrapping cluster: cluster already has state"); } },
      },
      { pattern: "storage/raft/configuration", summary: "Lists the servers of the cluster.", operations: { read: () => ({ data: raft.configuration() }) } },
      {
        pattern: "storage/raft/remove-peer", summary: "Takes a server out of the cluster.", fields: { server_id: { type: "string" } },
        operations: {
          update: async (_request, d) => {
            if (!d.string("server_id")) throw badRequest("no server id provided");
            await raft.removeMember(d.string("server_id"));
          },
        },
      },
      ...[true, false].map((voter): PathSpec => ({
        pattern: `storage/raft/${voter ? "promote" : "demote"}`, summary: voter ? "Gives a server a vote." : "Takes the vote of a server away. It keeps its copy of the data.", fields: { server_id: { type: "string" } },
        operations: {
          update: async (_request, d) => {
            if (!d.string("server_id")) throw badRequest("no server id provided");
            await raft.setVoter(d.string("server_id"), voter);
          },
        },
      })),
      restore(false), restore(true),
      { pattern: "storage/raft/autopilot/state", summary: "Health of the servers as the active one sees it.", operations: { read: () => ({ data: raft.autopilot.state() }) } },
      {
        pattern: "storage/raft/autopilot/configuration", summary: "Rules for new and lost servers.",
        fields: {
          cleanup_dead_servers: { type: "bool", description: "Take servers out that have been silent for too long. Needs min_quorum." },
          last_contact_threshold: { type: "duration", description: "Silence after which a server is unhealthy." },
          dead_server_last_contact_threshold: { type: "duration", description: "Silence after which a server is dead." },
          max_trailing_logs: { type: "int", description: "Entries a healthy server may be behind." },
          min_quorum: { type: "int", description: "Voters that always stay in the cluster." },
          server_stabilization_time: { type: "duration", description: "Time a new server has to be healthy before it gets a vote." },
          disable_upgrade_migration: { type: "bool" },
        },
        operations: {
          read: () => ({ data: raft.autopilot.describe() }),
          update: async (request) => { await raft.autopilot.configure(core.systemStorage, request.data); },
        },
      },
      { pattern: "storage/raft(?:/.*)?", summary: "The built-in storage for several servers.", unchecked: true, takesArbitraryInput: true, operations: { read: () => { throw unsupportedPath(); }, update: () => { throw unsupportedPath(); } } },
    ];
    return paths;
  };
}
