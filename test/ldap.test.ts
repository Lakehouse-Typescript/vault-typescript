import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import { OID } from "../src/crypto/x509.ts";
import { testCert } from "./cert-kit.ts";
import { sid, startDirectory, type TestDirectory } from "./ldap-server.ts";
import { LoginKit, type Answer } from "./login-kit.ts";

const PEOPLE = "ou=people,dc=x";
const [ADMINS, GHOST, NESTED] = [sid(21, 1, 2, 3, 512), sid(21, 1, 2, 3, 999), sid(21, 1, 2, 3, 513)];

async function started(t: TestContext, config: Record<string, unknown> = {}, tls?: { key: string; cert: string }): Promise<{ kit: LoginKit; directory: TestDirectory; login: (name: string, password?: string, address?: string) => Promise<Answer> }> {
  const directory = await startDirectory(0, [
    { dn: "cn=service,dc=x", password: "servicepw", attributes: { cn: ["service"] } },
    { dn: `cn=Anna Berg,${PEOPLE}`, password: "annapw", upn: "anna@corp.example", attributes: { cn: ["Anna Berg"], uid: ["anna"], userPrincipalName: ["anna@corp.example"], tokenGroups: [ADMINS, GHOST, NESTED] } },
    { dn: `cn=Star,${PEOPLE}`, password: "starpw", attributes: { cn: ["Star"], uid: ["a*"] } },
    { dn: "cn=Admins,ou=groups,dc=x", attributes: { cn: ["Admins"], member: [`cn=Anna Berg,${PEOPLE}`], objectSid: [ADMINS] } },
    { dn: "cn=Nested,ou=groups,dc=x", attributes: { cn: ["Nested"], memberUid: ["anna"], objectSid: [NESTED] } },
  ], tls);
  t.after(() => directory.close());
  const kit = await LoginKit.start(t, { ldap: "ldap" });
  await kit.write("auth/ldap/config", {
    url: `ldap://127.0.0.1:${directory.port}`, userdn: PEOPLE, userattr: "uid", groupdn: "ou=groups,dc=x", binddn: "cn=service,dc=x", bindpass: "servicepw", request_timeout: 1, connection_timeout: 1, ...config,
  });
  await kit.write("auth/ldap/groups/admins", { policies: "p-admins" });
  await kit.write("auth/ldap/groups/nested", { policies: "p-nested" });
  return { kit, directory, login: (name, password = "annapw", address = "127.0.0.1") => kit.login(`ldap/login/${name}`, { password }, { address }) };
}

const policies = (answer: Answer): readonly string[] => answer.auth?.tokenPolicies ?? answer.errors;

test("users and groups of the directory and of the server add up", async (t) => {
  const { kit, directory, login } = await started(t, { token_policies: "all" });
  await kit.write("auth/ldap/users/ANNA", { policies: "p-anna", groups: "Extra,admins" });
  await kit.write("auth/ldap/groups/extra", { policies: "p-extra" });
  const answer = await login("Anna");
  assert.deepEqual(policies(answer), ["all", "default", "p-admins", "p-anna", "p-extra", "p-nested"]);
  assert.deepEqual(answer.auth!.metadata, { username: "Anna" });
  assert.equal(answer.auth!.alias?.name, "anna");
  assert.ok(directory.log.includes(`bind cn=Anna Berg,${PEOPLE}`));
  assert.equal((await kit.read("auth/ldap/config")).data.bindpass, undefined);
  assert.ok(!kit.log.join("\n").match(/annapw|servicepw/));
});

test("a renewal asks the directory again", async (t) => {
  const { kit, directory, login } = await started(t);
  const token = (await login("anna")).auth!.clientToken!;
  const renew = (): Promise<Answer> => kit.call("update", "auth/token/renew-self", {}, { token });
  assert.equal((await renew()).status, 200);
  const groups = directory.entries.splice(3, 1);
  assert.match((await renew()).errors[0]!, /policies have changed/);
  directory.entries.push(...groups);
  assert.equal((await renew()).status, 200);
  directory.entries.find((entry) => entry.attributes["uid"]?.[0] === "anna")!.password = "changed";
  assert.ok((await renew()).errors.length > 0);
  assert.equal((await kit.read("auth/token/lookup-self", { token })).status, 200);
});

test("names that look like filters find nobody", async (t) => {
  const { login } = await started(t);
  for (const name of ["*", "ann*", "anna)(uid=*", "*)(objectClass=*", "anna\0", "x)(|(uid=anna"]) assert.deepEqual([(await login(name)).status, name], [400, name]);
  assert.equal((await login("a*", "starpw")).status, 200);
  assert.equal((await login("anna", "")).auth, undefined);
});

test("logins with names and token groups of Active Directory", async (t) => {
  const { login } = await started(t, { binddn: "", bindpass: "", upndomain: "corp.example", use_token_groups: true });
  assert.deepEqual(policies(await login("anna")), ["default", "p-admins", "p-nested"]);
  assert.equal((await login("anna@corp.example")).status, 400);
});

test("anonymous search for users and groups, templates, alias from the typed name", async (t) => {
  const { kit, directory, login } = await started(t, { binddn: "", bindpass: "", discoverdn: true, anonymous_group_search: true, groupfilter: "(memberUid={{.Username}})", username_as_alias: true });
  const answer = await login("ANNA");
  assert.deepEqual([policies(answer), answer.auth?.alias?.name], [["default", "p-nested"], "anna"]);
  assert.equal(directory.log.filter((line) => line === "bind ").length, 2);
  assert.equal((await kit.call("update", "auth/ldap/config", { groupfilter: "(((" })).status >= 400 || (await login("anna")).auth === undefined, true);
});

test("a rotation gives the service account a password that only the server knows", async (t) => {
  const { kit, directory, login } = await started(t);
  const service = directory.entries[0]!;
  await kit.write("auth/ldap/config/rotate-root");
  assert.notEqual(service.password, "servicepw");
  assert.ok(service.password!.length >= 20);
  assert.equal((await login("anna")).status, 200);
  assert.ok(!kit.log.join("\n").includes(service.password!));
  await kit.crash();
  assert.equal((await login("anna")).status, 200);
});

test("a crash in the middle of a rotation loses no password", async (t) => {
  const { kit, directory, login } = await started(t);
  // The directory takes the new password, the server dies before it can note that down.
  directory.intercept = (_socket, tag) => {
    if (tag === 0x66) kit.disk.fail = { when: "before", key: /config$/ };
    return false;
  };
  assert.equal((await kit.call("update", "auth/ldap/config/rotate-root")).status, 500);
  assert.notEqual(directory.entries[0]!.password, "servicepw");
  directory.intercept = undefined;
  await kit.crash();
  assert.equal((await login("anna")).status, 200);
  await kit.write("auth/ldap/config/rotate-root");
  assert.equal((await login("anna")).status, 200);
});

test("a rotation without an answer leaves both passwords in the running", async (t) => {
  const { kit, directory, login } = await started(t);
  directory.intercept = (socket, tag) => {
    if (tag === 0x66) socket.destroy();
    return tag === 0x66;
  };
  assert.equal((await kit.call("update", "auth/ldap/config/rotate-root")).status, 500);
  directory.intercept = undefined;
  assert.equal((await login("anna")).status, 200);
});

test("outages are errors of the server and lock nobody out, details go to the log", async (t) => {
  const { kit, directory, login } = await started(t);
  directory.silent = true;
  const answers = await Promise.all(Array.from({ length: 6 }, () => login("anna")));
  assert.ok(answers.every((answer) => answer.status === 500 && !answer.errors[0]!.includes(String(directory.port))), JSON.stringify(answers[0]));
  directory.silent = false;
  assert.equal((await login("anna")).status, 200);
  assert.ok(kit.log.some((line) => /within|timed out|time/.test(line)));
  await kit.write("auth/ldap/config", { url: `ldap://127.0.0.1:1,ldap://127.0.0.1:${directory.port}` });
  assert.equal((await login("anna")).status, 200);
});

test("TLS settings of the configuration are used", async (t) => {
  const cert = testCert({ cn: "directory", usages: [OID.serverAuth], names: [{ type: "ip", value: "127.0.0.1" }] });
  const { kit, directory, login } = await started(t, { starttls: true, certificate: cert.pem }, { key: cert.keyPem, cert: cert.pem });
  assert.equal((await login("anna")).status, 200);
  assert.equal(directory.log[0], "starttls");
  await kit.write("auth/ldap/config", { certificate: testCert({ cn: "other", ca: true }).pem });
  assert.equal((await login("anna")).status, 500);
  await kit.write("auth/ldap/config", { insecure_tls: true });
  assert.equal((await login("anna")).status, 200);
});

test("a person stays the same one however the name is typed", async (t) => {
  for (const more of [{}, { userattr: "cn" }, { binddn: "", bindpass: "", discoverdn: true }]) {
    const { kit, directory, login } = await started(t, { username_as_alias: true, ...more });
    await kit.write("auth/ldap/users/anna", { policies: "p-anna" });
    await kit.write("auth/ldap/users/anna berg", { policies: "p-anna" });
    // Directories see through spaces, wide letters and other names of the same entry.
    const entry = directory.entries.find((one) => one.password === "annapw")!;
    const typed = ["anna", "anna ", "ａnna", "anna@corp.example"];
    entry.attributes = { ...entry.attributes, uid: typed, cn: ["Anna Berg", ...typed] };
    const first = await login("anna");
    for (const name of ["ANNA", "anna ", "ａnna", "anna@corp.example"]) {
      const { auth } = await login(name);
      assert.deepEqual([auth?.entityId, auth?.alias?.name, auth?.tokenPolicies?.includes("p-anna")], [first.auth!.entityId, first.auth!.alias!.name, true], name);
    }
  }
});
