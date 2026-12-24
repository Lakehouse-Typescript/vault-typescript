import { spawn } from "node:child_process";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { parseBool } from "../flags.ts";
import type { Secret } from "../http.ts";
import { nonce, type LoginRequest } from "./methods.ts";

const WAIT_MS = 120_000;
const MAX_FORM = 64 * 1024;

function page(title: string, text: string): string {
  return `<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><title>${title}</title><style>body{font:16px system-ui,sans-serif;display:grid;place-items:center;height:80vh;margin:0}</style></head><body><main><h1>${title}</h1><p>${text}</p></main></body></html>\n`;
}

function reply(response: ServerResponse, status: number, title: string, text: string): Promise<void> {
  const safe = text.replaceAll("&", "&amp;").replaceAll("<", "&lt;");
  return new Promise((done) => {
    response.writeHead(status, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", connection: "close" });
    response.end(page(title, safe), () => done());
  });
}

async function form(request: IncomingMessage): Promise<URLSearchParams> {
  let text = "";
  for await (const part of request) {
    text += String(part);
    if (text.length > MAX_FORM) throw new Error("the form is too long");
  }
  return new URLSearchParams(text);
}

function listen(server: Server, host: string, port: number): Promise<void> {
  return new Promise((done, failed) => {
    server.once("error", failed);
    server.listen(port, host, () => done());
  });
}

/** Opens the link with what the system offers for that. Says whether something was started. */
function openBrowser(link: string): Promise<boolean> {
  if (!/^https?:\/\//.test(link)) return Promise.resolve(false);
  const [command, args] = process.platform === "darwin" ? ["open", [link]] as const : process.platform === "win32" ? ["rundll32", ["url.dll,FileProtocolHandler", link]] as const : ["xdg-open", [link]] as const;
  return new Promise((done) => {
    const child = spawn(command, args, { stdio: "ignore", detached: true });
    child.once("error", () => done(false));
    child.once("spawn", () => {
      child.unref();
      done(true);
    });
  });
}

async function authUrl(request: LoginRequest, redirect: string, clientNonce: string): Promise<string> {
  const role = request.config["role"] ?? "";
  const secret = await request.client.json("PUT", `auth/${request.mount}/oidc/auth_url`, { json: { role, redirect_uri: redirect, client_nonce: clientNonce }, token: "" });
  const link = String(secret?.data?.["auth_url"] ?? "");
  if (link === "") throw new Error(`Unable to authorize role ${JSON.stringify(role)} with redirect_uri ${JSON.stringify(redirect)}. Check Vault logs for more information.`);
  return link;
}

/** Signs in through the browser. Only an answer with the state of this sign-in counts, all others are refused. */
export async function oidcLogin(request: LoginRequest): Promise<Secret> {
  const { config, io, client } = request;
  const host = config["listenaddress"] || "localhost";
  const port = config["port"] || "8250";
  const redirect = `${config["callbackmethod"] || "http"}://${config["callbackhost"] || "localhost"}:${config["callbackport"] || port}/oidc/callback`;
  const skip = parseBool(config["skip_browser"] ?? "false") === true;
  const clientNonce = nonce();
  const link = await authUrl(request, redirect, clientNonce);
  const state = new URL(link).searchParams.get("state");

  const { promise, resolve, reject } = Promise.withResolvers<Secret>();
  const answer = async (incoming: IncomingMessage, response: ServerResponse): Promise<void> => {
    const url = new URL(incoming.url ?? "/", "http://localhost");
    if (url.pathname !== "/oidc/callback") return reply(response, 404, "Not found", "Nothing is here.");
    const values = incoming.method === "POST" ? await form(incoming) : url.searchParams;
    if (state !== null && values.get("state") !== state) return reply(response, 400, "Not signed in", "This answer does not belong to the sign-in that is running.");
    const problem = values.get("error");
    if (problem) {
      await reply(response, 400, "Not signed in", values.get("error_description") ?? problem);
      return reject(new Error(`the provider refused the sign-in: ${values.get("error_description") ?? problem}`));
    }
    try {
      const secret = await client.json("GET", `auth/${request.mount}/oidc/callback`, { query: { state: values.get("state") ?? "", code: values.get("code") ?? "", id_token: values.get("id_token") ?? "", client_nonce: clientNonce }, token: "" });
      if (!secret) throw new Error("empty response from credential provider");
      await reply(response, 200, "Signed in", "You can close this window and go back to the terminal.");
      resolve(secret);
    } catch (error) {
      await reply(response, 400, "Not signed in", error instanceof Error ? error.message : String(error));
      reject(error instanceof Error ? error : new Error(String(error)));
    }
  };
  const server = createServer((incoming, response) => void answer(incoming, response).catch(() => response.destroy()));
  await listen(server, host, Number(port));
  const timer = setTimeout(() => reject(new Error("Timed out waiting for response from provider")), WAIT_MS);
  try {
    const opened = !skip && (await openBrowser(link));
    io.err(`Complete the login via your OIDC provider. ${opened ? "Launching browser to" : "Open the following link in your browser"}:\n\n    ${link}\n\n\nWaiting for OIDC authentication to complete...\n`);
    return await promise;
  } finally {
    clearTimeout(timer);
    server.closeAllConnections();
    server.close();
  }
}
