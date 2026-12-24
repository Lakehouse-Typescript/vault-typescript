import { commandFlags, type Command } from "../command.ts";
import { Fail } from "../fail.ts";
import { flag } from "../flags.ts";

export const server: Command = {
  synopsis: "Start a server", usage: "[options]", local: true,
  about: "Starts a server that answers until it gets SIGINT or SIGTERM.\n\nA server for real use needs a file with settings:\n\n    $ {vault} server -config=/etc/vault/config.hcl\n\nFor a try, -dev starts one that is unsealed right away and keeps everything in memory:\n\n    $ {vault} server -dev -dev-root-token-id=root\n\nWith SIGHUP it reads certificates, the log level and other settings again that can change while it runs.",
  flags: [commandFlags(
    flag("config", "list", "File with settings, or a directory whose .hcl and .json files are read."), flag("exit-on-core-shutdown", "bool", "Exit when the core stops. This server always does."),
    flag("log-file", "string", "File for the log, besides the output."), flag("log-format", "string", "Format of the log: standard or json.", { env: "VAULT_LOG_FORMAT" }), flag("log-level", "string", "Least level to log: trace, debug, info, warn or error.", { env: "VAULT_LOG_LEVEL" }),
    flag("log-rotate-bytes", "int", "Start a new log file at this size."), flag("log-rotate-duration", "duration", "Start a new log file after this time."), flag("log-rotate-max-files", "int", "Number of old log files to keep."),
    flag("recovery", "bool", "Not supported.", { hidden: true }), flag("experiment", "list", "Accepted for compatibility.", { hidden: true }), flag("pprof-dump-dir", "string", "Accepted for compatibility.", { hidden: true }),
  ), { title: "Dev Options", flags: [
    flag("dev", "bool", "Start a server for tests, in memory and unsealed. Never use it for real secrets."), flag("dev-listen-address", "string", "Address of the test server.", { env: "VAULT_DEV_LISTEN_ADDRESS", initial: "127.0.0.1:8200" }),
    flag("dev-root-token-id", "string", "Root token of the test server. A random one by default.", { env: "VAULT_DEV_ROOT_TOKEN_ID" }), flag("dev-no-store-token", "bool", "Do not write the root token to the token file of this user."), flag("dev-kv-v1", "bool", "Mount version 1 of the kv engine at secret/."),
    flag("dev-tls", "bool", "Serve HTTPS with certificates made for this run."), flag("dev-tls-cert-dir", "string", "Directory for these certificates."), flag("dev-tls-san", "list", "Not supported.", { hidden: true }),
    ...["dev-three-node", "dev-four-cluster", "dev-ha", "dev-transactional"].map((name) => flag(name, "bool", "Not supported.", { hidden: true })), flag("dev-cluster-json", "string", "Not supported.", { hidden: true }),
  ] }],
  async run({ flags }) {
    for (const name of ["recovery", "dev-tls-san", "dev-three-node", "dev-four-cluster", "dev-ha", "dev-transactional", "dev-cluster-json"]) if (flags.given(name)) throw new Fail(`This server does not know -${name}`, 1);
    const configPaths = flags.list("config");
    const dev = flags.bool("dev") || flags.bool("dev-tls") || flags.given("dev-tls-cert-dir");
    if (!dev && configPaths.length === 0) throw new Fail("Must specify at least one config path using -config", 1);
    const rotate = flags.duration("log-rotate-duration");
    const { runServerCommand } = await import("../../server/index.ts");
    return runServerCommand({
      dev: dev ? {
        rootToken: flags.string("dev-root-token-id") || undefined, listenAddress: flags.string("dev-listen-address") || undefined, tls: flags.bool("dev-tls") || flags.given("dev-tls-cert-dir"), tlsDirectory: flags.string("dev-tls-cert-dir") || undefined, kvV1: flags.bool("dev-kv-v1"),
        noStoreToken: flags.bool("dev-no-store-token"),
      } : undefined,
      configPaths, logLevel: flags.string("log-level") || undefined, logFormat: flags.string("log-format") || undefined, logFile: flags.string("log-file") || undefined, logRotateBytes: flags.number("log-rotate-bytes"),
      logRotateDuration: rotate === undefined ? undefined : Number(rotate / 1_000_000_000n), logRotateMaxFiles: flags.number("log-rotate-max-files"),
    });
  },
};
