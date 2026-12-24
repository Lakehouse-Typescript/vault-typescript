import { entries, type Command, type CommandGroup } from "../command.ts";
import { DETAILED_LIST, disable, enable, enableFlags, list, move, tune, tuneFlags, type MountKind } from "./mounts.ts";

const ENGINES: MountKind = { api: "sys/mounts", noun: "secrets engine", auth: false };

const enableEngine: Command = {
  synopsis: "Mount a secrets engine", usage: "[options] TYPE",
  about: "Mounts a secrets engine. TYPE is one of the built-in engines, or a plugin in the catalog.\n\n    $ {vault} secrets enable aws\n\nMount a second key/value store at another path:\n\n    $ {vault} secrets enable -path=team-a -version=2 kv",
  flags: [enableFlags(ENGINES)], run: (context) => enable(context, ENGINES),
};

const tuneEngine: Command = {
  synopsis: "Change the settings of a mount", usage: "[options] PATH",
  about: "Changes how the server treats a mount. PATH is where it is mounted, not its type. What is not named stays as it is.\n\n    $ {vault} secrets tune -default-lease-ttl=72h pki/",
  flags: [tuneFlags(ENGINES)], run: (context) => tune(context, ENGINES),
};

const disableEngine: Command = {
  synopsis: "Remove a secrets engine", usage: "[options] PATH",
  about: "Removes a mount. All leases of the engine end and everything it has stored is deleted.\n\n    $ {vault} secrets disable aws/",
  run: (context) => disable(context, ENGINES),
};

const moveEngine: Command = {
  synopsis: "Move a secrets engine to another path", usage: "[options] SOURCE DESTINATION",
  about: "Moves a mount. Leases of the old path end, settings and stored data stay.\n\n    $ {vault} secrets move secret/ kv/",
  run: (context) => move(context, ENGINES),
};

const listEngines: Command = { ...DETAILED_LIST, synopsis: "List secrets engines", about: "Lists all mounted secrets engines.\n\n    $ {vault} secrets list -detailed", run: (context) => list(context, ENGINES) };

export const secrets: CommandGroup = {
  synopsis: "Manage secrets engines",
  about: "Commands for secrets engines. An engine is mounted at a path and answers all requests below it.\n\nList them:\n\n    $ {vault} secrets list\n\nMount one:\n\n    $ {vault} secrets enable database",
  commands: entries({ disable: disableEngine, enable: enableEngine, list: listEngines, move: moveEngine, tune: tuneEngine }),
};
