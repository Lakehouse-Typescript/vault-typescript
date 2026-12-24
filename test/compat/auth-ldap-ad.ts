// Starts the test directory with entries in the way of Active Directory, for auth-ldap-ad.txt.
// Usage: node test/compat/auth-ldap-ad.ts [port]
import { sid, startDirectory } from "../ldap-server.ts";
const admins = sid(21, 1, 2, 3, 512);
const unknown = sid(21, 1, 2, 3, 999);
const users = sid(32, 545);
await startDirectory(Number(process.argv[2] ?? 25860), [
  { dn: "CN=Vault,DC=corp,DC=com", password: "vaultpw", upn: "vault@corp.com", attributes: { cn: ["Vault"] } },
  { dn: "CN=Alice Smith,CN=Users,DC=corp,DC=com", password: "alicepw", upn: "alice@corp.com", attributes: { cn: ["Alice Smith"], sAMAccountName: ["asmith"], userPrincipalName: ["alice@corp.com"], tokenGroups: [admins, unknown, users], memberOf: ["CN=Admins,CN=Users,DC=corp,DC=com"] } },
  { dn: "CN=Admins,CN=Users,DC=corp,DC=com", attributes: { cn: ["Admins"], sAMAccountName: ["admins-sam"], objectSid: [admins], member: ["CN=Alice Smith,CN=Users,DC=corp,DC=com"] } },
  { dn: "CN=Users,CN=Builtin,DC=corp,DC=com", attributes: { cn: ["Users"], objectSid: [users] } },
]);
