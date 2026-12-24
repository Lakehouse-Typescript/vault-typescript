import { createHash, createHmac } from "node:crypto";
import { readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import type { Secret } from "../http.ts";
import type { LoginRequest } from "./methods.ts";

const BODY = "Action=GetCallerIdentity&Version=2011-06-15";
const CONTENT_TYPE = "application/x-www-form-urlencoded; charset=utf-8";

export interface AwsKeys {
  readonly id: string;
  readonly secret: string;
  readonly session: string;
}

function hmac(key: Buffer | string, text: string): Buffer {
  return createHmac("sha256", key).update(text).digest();
}

/** The headers of a signed GetCallerIdentity request. Whoever has them can prove the identity, but not use the keys. */
export function signedHeaders(keys: AwsKeys, region: string, host: string, now: Date, serverId = ""): Record<string, string> {
  const stamp = now.toISOString().replace(/[-:]|\.\d+/g, "");
  const day = stamp.slice(0, 8);
  const signed: Record<string, string> = {
    "content-length": String(BODY.length), "content-type": CONTENT_TYPE, host, "x-amz-date": stamp, ...(keys.session === "" ? {} : { "x-amz-security-token": keys.session }), ...(serverId === "" ? {} : { "x-vault-aws-iam-server-id": serverId }),
  };
  const names = Object.keys(signed).sort();
  const canonical = ["POST", "/", "", ...names.map((name) => `${name}:${signed[name]}`), "", names.join(";"), createHash("sha256").update(BODY).digest("hex")].join("\n");
  const scope = `${day}/${region}/sts/aws4_request`;
  const text = ["AWS4-HMAC-SHA256", stamp, scope, createHash("sha256").update(canonical).digest("hex")].join("\n");
  const key = [region, "sts", "aws4_request"].reduce<Buffer>((last, part) => hmac(last, part), hmac(`AWS4${keys.secret}`, day));
  const signature = hmac(key, text).toString("hex");
  return {
    Authorization: `AWS4-HMAC-SHA256 Credential=${keys.id}/${scope}, SignedHeaders=${names.join(";")}, Signature=${signature}`, "Content-Length": String(BODY.length), "Content-Type": CONTENT_TYPE, "X-Amz-Date": stamp,
    ...(keys.session === "" ? {} : { "X-Amz-Security-Token": keys.session }), ...(serverId === "" ? {} : { "X-Vault-AWS-IAM-Server-ID": serverId }),
  };
}

async function fileKeys(env: NodeJS.ProcessEnv): Promise<AwsKeys | undefined> {
  const path = env["AWS_SHARED_CREDENTIALS_FILE"] || join(env["HOME"] || homedir(), ".aws", "credentials");
  const text = await readFile(path, "utf8").catch(() => "");
  const wanted = env["AWS_PROFILE"] || "default";
  const found: Record<string, string> = {};
  let section = "";
  for (const line of text.split(/\r?\n/)) {
    const head = /^\s*\[\s*([^\]]+?)\s*\]/.exec(line);
    if (head) section = head[1]!;
    const pair = /^\s*([\w-]+)\s*=\s*(.*?)\s*$/.exec(line);
    if (pair && section === wanted) found[pair[1]!] = pair[2]!;
  }
  const { aws_access_key_id: id, aws_secret_access_key: secret, aws_session_token: session = "" } = found;
  return id && secret ? { id, secret, session } : undefined;
}

async function findKeys({ config, io: { env } }: LoginRequest): Promise<AwsKeys> {
  const [id, secret] = [config["aws_access_key_id"], config["aws_secret_access_key"]];
  if (id && secret) return { id, secret, session: config["aws_security_token"] ?? "" };
  const [envId, envSecret] = [env["AWS_ACCESS_KEY_ID"] || env["AWS_ACCESS_KEY"], env["AWS_SECRET_ACCESS_KEY"] || env["AWS_SECRET_KEY"]];
  if (envId && envSecret) return { id: envId, secret: envSecret, session: env["AWS_SESSION_TOKEN"] ?? "" };
  const keys = await fileKeys(env);
  if (!keys) throw new Error("no AWS keys found; give aws_access_key_id and aws_secret_access_key, set the AWS variables or write ~/.aws/credentials");
  return keys;
}

export async function awsLogin(request: LoginRequest): Promise<Secret> {
  const { config, io, client, mount } = request;
  const keys = await findKeys(request);
  const asked = config["region"] === "auto" ? io.env["AWS_REGION"] || io.env["AWS_DEFAULT_REGION"] : config["region"];
  const region = asked || "us-east-1";
  if (!/^[a-z\d-]+$/.test(region)) throw new Error("the region is not valid");
  const host = region === "us-east-1" ? "sts.amazonaws.com" : `sts.${region}.amazonaws.com${region.startsWith("cn-") ? ".cn" : ""}`;
  const { "Content-Length": _, ...headers } = signedHeaders(keys, region, host, new Date(), config["header_value"]);
  const base64 = (text: string): string => Buffer.from(text).toString("base64");
  const json = { role: config["role"] ?? "", iam_http_request_method: "POST", iam_request_url: base64(`https://${host}/`), iam_request_body: base64(BODY), iam_request_headers: base64(JSON.stringify(Object.fromEntries(Object.entries(headers).map(([name, value]) => [name, [value]])))) };
  const secret = await client.json("PUT", `auth/${mount}/login`, { json, token: "" });
  if (!secret) throw new Error("empty response from credential provider");
  return secret;
}
