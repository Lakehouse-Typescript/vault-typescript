import assert from "node:assert/strict";
import { connect } from "node:http2";
import { test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { createAuthority, createIdentity } from "../src/raft/identity.ts";
import { ClusterClient, ClusterListener, type Kind } from "../src/raft/transport.ts";
import { startServer } from "../src/server/index.ts";
import { Logger } from "../src/util/logger.ts";
import { freePorts, temporary } from "./helpers.ts";

// An exception outside of a request ends the process, and with it these tests.

test("messages between servers can be given up at any moment", async (t) => {
  const authority = createAuthority();
  const listener = new ClusterListener(new Logger("", { level: "off" }), async (message) => {
    if (message.header["probe"] === true) return { header: { ok: true }, body: Buffer.alloc(0) };
    if (Math.random() < 0.5) await sleep(Math.random() * 6);
    if (Math.random() < 0.3) throw new Error("refused");
    return { header: { ok: true }, body: Buffer.alloc(Math.random() * 200_000) };
  });
  const port = await freePorts();
  await listener.listen([`127.0.0.1:${port}`], createIdentity(authority, "a"));
  t.after(() => listener.close());
  const to = { id: "a", address: `127.0.0.1:${port}`, voter: true };
  const probe = new ClusterClient(createIdentity(authority, "probe"));
  assert.deepEqual(await probe.call(to, "vote", { header: { probe: true } }, 1000), { ok: true });
  probe.close();
  const kinds: Kind[] = ["append", "vote", "forward", "snapshot", "stage"];
  const end = Date.now() + 2500;
  await Promise.all(Array.from({ length: 4 }, async (_, i) => {
    const client = new ClusterClient(createIdentity(authority, `b${i}`));
    while (Date.now() < end) {
      const patient = Math.random() < 0.7;
      await Promise.all(Array.from({ length: 10 }, async () => {
        const gone = new AbortController();
        if (Math.random() < 0.5) setTimeout(() => gone.abort(), Math.random() * 12);
        const kind = kinds[Math.floor(Math.random() * kinds.length)]!;
        await client.call(to, kind, { header: {}, body: Buffer.alloc(Math.random() * 100_000) }, patient ? 500 : 1 + Math.floor(Math.random() * 60), gone.signal).catch(() => undefined);
      }));
    }
    client.close();
  }));
});

test("clients can leave at any moment without a trace in the log", async (t) => {
  const lines: string[] = [];
  const server = await startServer({ dev: { listenAddress: "127.0.0.1:0", rootToken: "root", tls: true, tlsDirectory: temporary(t) }, logLevel: "warn", onLog: (line) => lines.push(line) });
  t.after(() => server.close());
  const body = JSON.stringify({ data: { a: "x".repeat(20_000) } });
  const end = Date.now() + 1500;
  lines.length = 0;
  while (Date.now() < end) {
    const session = connect(server.urls[0]!, { rejectUnauthorized: false });
    session.on("error", () => undefined);
    await Promise.race([sleep(1000), Promise.all(Array.from({ length: 30 }, () => new Promise((resolve) => {
      const request = session.request({ ":method": "POST", ":path": "/v1/secret/data/a", "x-vault-token": "root" });
      request.on("error", () => undefined).once("close", resolve).resume();
      request.write(body.slice(0, 100));
      setTimeout(() => { if (!request.destroyed) request.end(body.slice(100)); }, Math.random() * 4);
      if (Math.random() < 0.8) setTimeout(() => request.close(8), Math.random() * 12);
    })))]);
    session.destroy();
  }
  assert.deepEqual(lines, []);
  const answer = await new Promise((resolve, reject) => {
    const session = connect(server.urls[0]!, { rejectUnauthorized: false }).on("error", reject);
    session.request({ ":path": "/v1/sys/health" }).on("response", (headers) => { resolve(headers[":status"]); session.close(); }).resume();
  });
  assert.equal(answer, 200);
});
