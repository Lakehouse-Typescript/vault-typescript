import assert from "node:assert/strict";
import { createServer } from "node:http";
import { test } from "node:test";
import { httpCall } from "../src/util/http-client.ts";
import { listenOn } from "./ldap-server.ts";

test("a redirect repeats secrets only where the standard asks for it", async (t) => {
  const seen: string[] = [];
  const other = createServer(async (request, response) => {
    let body = "";
    for await (const part of request) body += part;
    seen.push([request.method, request.headers.authorization ?? "-", request.headers["content-type"] ?? "-", body || "-"].join(" "));
    response.end("there");
  });
  const there = await listenOn(other, 0);
  const server = createServer((request, response) => response.writeHead(Number(request.url!.slice(1)), { Location: `http://127.0.0.1:${there}/` }).end());
  const here = await listenOn(server, 0);
  t.after(() => { for (const one of [server, other]) { one.close(); one.closeAllConnections(); } });
  const call = (status: number, redirects = 3): ReturnType<typeof httpCall> => httpCall(`http://127.0.0.1:${here}/${status}`, {
    method: "POST", body: "client_secret=x", headers: { Authorization: "Basic abc", "Content-Type": "application/x-www-form-urlencoded" }, redirects,
  });
  for (const status of [301, 302, 303, 307, 308]) assert.equal((await call(status)).body.toString(), "there");
  const [bare, whole] = ["GET - - -", "POST - application/x-www-form-urlencoded client_secret=x"];
  assert.deepEqual(seen, [bare, bare, bare, whole, whole]);
  assert.equal((await call(302, 0)).status, 302);
});
