import assert from "node:assert/strict";
import { constants, createDecipheriv, generateKeyPairSync, privateDecrypt } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, test } from "node:test";
import { decodeToken } from "../src/cli/commands/operator-keys.ts";
import { findTarget } from "../src/cli/commands/ssh.ts";
import { decodeBase64, wrapKey } from "../src/cli/commands/transit.ts";
import { commandFlags } from "../src/cli/command.ts";
import { flag, Flags } from "../src/cli/flags.ts";
import { formatHcl } from "../src/cli/hcl-format.ts";
import { cleanPath } from "../src/cli/http.ts";
import { readDuration } from "../src/util/duration.ts";
import { signedHeaders } from "../src/cli/login/aws.ts";
import { headed, wrap } from "../src/cli/table.ts";
import { packDirectory } from "../src/cli/tar.ts";
import { durationText, ordered, shortSeconds, toJson, toText } from "../src/cli/values.ts";
import { toYaml } from "../src/cli/yaml.ts";
import { temporary } from "./helpers.ts";

function parsed(args: string[], env: Record<string, string> = {}): Flags {
  const flags = new Flags([commandFlags(
    flag("name", "string", "", { env: "T_NAME", initial: "none" }), flag("force", "bool", "", { aliases: ["f"] }), flag("maybe", "maybe", ""), flag("count", "int", "", { env: "T_COUNT" }), flag("ttl", "duration", ""), flag("list", "list", ""), flag("meta", "pairs", ""),
  )], env);
  flags.parse(args);
  return flags;
}

describe("flags", () => {
  test("one or two dashes, with = or a space, up to the first argument", () => {
    const flags = parsed(["-name=a", "--force", "-count", "3", "path", "-name=b"]);
    assert.deepEqual([flags.string("name"), flags.bool("force"), flags.number("count"), flags.args], ["a", true, 3, ["path", "-name=b"]]);
    assert.deepEqual(parsed(["-f", "--", "-x"]).args, ["-x"]);
    assert.deepEqual(parsed(["-"]).args, ["-"]);
  });
  test("the command line goes before the environment, and that before the default", () => {
    assert.equal(parsed([]).string("name"), "none");
    assert.equal(parsed([], { T_NAME: "env" }).string("name"), "env");
    assert.equal(parsed(["-name=arg"], { T_NAME: "env" }).string("name"), "arg");
    assert.equal(parsed([], { T_COUNT: "x" }).number("count"), undefined);
  });
  test("a flag without a value is not the same as false", () => {
    assert.equal(parsed([]).maybe("maybe"), undefined);
    assert.equal(parsed(["-maybe=false"]).maybe("maybe"), false);
    assert.equal(parsed(["-maybe"]).maybe("maybe"), true);
  });
  test("lists and pairs collect", () => {
    const flags = parsed(["-list=a,b", "-list=c", "-meta=k=v=w", "-meta=x="]);
    assert.deepEqual(flags.list("list"), ["a", "b", "c"]);
    assert.deepEqual(flags.pairs("meta"), { k: "v=w", x: "" });
  });
  test("wrong flags are refused", () => {
    for (const [args, text] of [[["-nope"], /flag provided but not defined: -nope/], [["-name"], /flag needs an argument: -name/], [["-count=x"], /invalid value "x" for flag -count/], [["---x"], /bad flag syntax: ---x/], [["-force=maybe"], /invalid boolean value "maybe" for -force/]] as const) {
      assert.throws(() => parsed([...args]), text);
    }
  });
  test("durations", () => {
    for (const [text, seconds] of [["90", 90], ["1h30m", 5400], ["2d", 172_800], ["1.5s", 1.5]] as const) assert.equal(Number(readDuration(text)) / 1e9, seconds);
    assert.equal(typeof readDuration("nope"), "string");
  });
});

describe("values", () => {
  test("durations as text", () => {
    assert.deepEqual([0n, 1_500_000n, 90_000_000_000n, 3_600_000_000_000n].map(durationText), ["0s", "1.5ms", "1m30s", "1h0m0s"]);
    assert.deepEqual([0, 60, 3600, 2_764_800, 90].map(shortSeconds), ["0s", "1m", "1h", "768h", "1m30s"]);
  });
  test("lists and objects as text", () => {
    assert.equal(toText({ b: [1, "x", null], a: { c: true } }), "map[a:map[c:true] b:[1 x <nil>]]");
  });
  test("json sorts plain objects, keeps ordered ones and escapes what HTML would read", () => {
    assert.equal(toJson({ b: 1, a: "<&>" }), '{"a":"\\u003c\\u0026\\u003e","b":1}');
    assert.equal(toJson(ordered({ b: 1, a: [] }), true), '{\n  "b": 1,\n  "a": []\n}');
  });
  test("yaml quotes what would be read as something else", () => {
    const lines = toYaml({ a: "yes", b: "1", c: "x: y", d: "", e: null, f: [1, { g: "h" }], h: "a\nb\n", i: "- x", j: "plain text", k: {}, l: [] });
    assert.equal(lines, "a: \"yes\"\nb: \"1\"\nc: 'x: y'\nd: \"\"\ne: null\nf:\n- 1\n- g: h\nh: |\n  a\n  b\ni: '- x'\nj: plain text\nk: {}\nl: []\n");
  });
  test("tables", () => {
    assert.equal(headed(["Key", "Value"], [["a", "1"], ["long name", ""]]), "Key          Value\n---          -----\na            1\nlong name    n/a");
    assert.equal(wrap("one two three four", 10, "  "), "  one two\n  three\n  four");
  });
  test("lines come out about equally long", () => {
    const text = "* A login request was issued that is subject to MFA validation. Please make sure to validate the login by sending another request to mfa/validate endpoint.";
    assert.deepEqual(wrap(text, 78, "  ").split("\n").map((line) => line.length), [72, 76, 11]);
    assert.equal(wrap("a verylongword b", 5), "a\nverylongword\nb");
  });
  test("paths", () => {
    assert.deepEqual(["/a/b/", "a//b", " a"].map(cleanPath), ["a/b", "a//b", "a"]);
  });
});

describe("policies", () => {
  test("are written in one style", () => {
    const text = 'path "a/*" {\ncapabilities=["read","list"]\n  min_wrapping_ttl   = "1m"\n}\n\n\n\npath "b" { policy = "deny" }';
    const formatted = formatHcl(text);
    assert.match(formatted, /^path "a\/\*" \{\n  capabilities +=\s\["read", "list"\]\n  min_wrapping_ttl = "1m"\n\}\n\npath "b" \{/);
    assert.equal(formatHcl(formatted), formatted);
  });
});

describe("keys", () => {
  test("a root token is decoded with its password", () => {
    const [token, otp] = ["hvs.abcdefghijklmnopqrstuvwx", "0123456789abcdefghijklmnopqr"];
    const encoded = Buffer.from([...Buffer.from(token)].map((byte, i) => byte ^ otp.charCodeAt(i))).toString("base64").replace(/=+$/, "");
    assert.equal(decodeToken(encoded, otp), token);
  });
  test("a wrapped key can be opened with the private key", () => {
    const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    for (const [size, hash] of [[32, "sha256"], [33, "sha1"], [2, "sha512"]] as const) {
      const key = Buffer.alloc(size, 7);
      const bytes = Buffer.from(wrapKey(key, publicKey.export({ type: "spki", format: "pem" }) as string, hash), "base64");
      const fresh = privateDecrypt({ key: privateKey, oaepHash: hash, padding: constants.RSA_PKCS1_OAEP_PADDING }, bytes.subarray(0, 256));
      const cipher = createDecipheriv("id-aes256-wrap-pad", fresh, Buffer.from("a65959a6", "hex"));
      assert.deepEqual(Buffer.concat([cipher.update(bytes.subarray(256)), cipher.final()]), key);
    }
  });
  test("wrong base64 is refused with the place", () => {
    assert.equal(decodeBase64("YWJj\nYWI=\n").toString(), "abcab");
    for (const [text, at] of [["nope!", 4], ["-", 0], ["YWI", 0], ["YWJjYWI", 4], ["YWI=YWI=", 4]] as const) assert.throws(() => decodeBase64(text), new RegExp(`at input byte ${at}$`));
  });
  test("requests to AWS are signed", () => {
    const headers = signedHeaders({ id: "AKIDEXAMPLE", secret: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", session: "" }, "us-east-1", "sts.amazonaws.com", new Date("2015-08-30T12:36:00Z"), "vault.example.com");
    // The signature was computed with another program from the steps in the documentation of AWS.
    assert.equal(headers["Authorization"], "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/sts/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-date;x-vault-aws-iam-server-id, Signature=ce09df5789ee77754fa3b56c2c79d6e2a99fa8b01df29dc910c3abf6fb73eb98");
  });
});

describe("ssh", () => {
  test("the host is found between the arguments of ssh", () => {
    const cases: [string[], ReturnType<typeof findTarget>][] = [
      [["user@host"], { user: "user", host: "host", port: false }], [["host", "ls", "-p"], { user: undefined, host: "host", port: false }], [["-v", "-l", "x", "a@b@host"], { user: "a@b", host: "host", port: false }], [["-p", "22", "host"], { user: undefined, host: "host", port: true }],
      [["host", "-p2222", "--", "-p"], { user: undefined, host: "host", port: true }], [["-4Np", "22", "host"], { user: undefined, host: "host", port: true }], [["-v"], undefined],
    ];
    for (const [args, wanted] of cases) assert.deepEqual(findTarget(args), wanted, args.join(" "));
  });
});

describe("archives", () => {
  test("directories are packed with their files", async (t) => {
    const directory = temporary(t);
    mkdirSync(join(directory, "sub"));
    writeFileSync(join(directory, "a.txt"), "hello");
    writeFileSync(join(directory, "sub", "empty"), "");
    const parts: Uint8Array[] = [];
    for await (const part of packDirectory(directory, "x")) parts.push(part);
    const bytes = Buffer.concat(parts);
    const names: string[] = [];
    for (let at = 0; bytes[at] !== 0;) {
      const header = bytes.subarray(at, at + 512);
      const sum = header.reduce((total, byte, i) => total + (i >= 148 && i < 156 ? 32 : byte), 0);
      assert.equal(parseInt(header.toString("latin1", 148, 154), 8), sum);
      names.push(header.toString("latin1", 0, 100).replace(/\0+$/, ""));
      at += 512 + Math.ceil(parseInt(header.toString("latin1", 124, 135), 8) / 512) * 512;
    }
    assert.deepEqual(names, ["x/", "x/a.txt", "x/sub/", "x/sub/empty"]);
    assert.equal(bytes.length % 512, 0);
  });
});
