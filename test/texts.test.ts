import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { readUri, uriParseProblem } from "../src/builtin/logical/pki/uri.ts";
import { formatNs, formatTimeNs, readTime } from "../src/util/duration.ts";
import { jsonProblem, streamError } from "../src/util/json-problem.ts";
import { quote } from "../src/util/quote.ts";

describe("Points in time", () => {
  test("are read in every form of RFC 3339", () => {
    for (const [text, utc] of [
      ["2030-02-28T00:00:00Z", "2030-02-28T00:00:00Z"], ["2028-02-29T01:02:03.5+02:00", "2028-02-28T23:02:03.5Z"], ["2030-01-01T00:00:00.123456789-23:59", "2030-01-01T23:59:00.123456789Z"],
    ] as const) {
      const read = readTime(text);
      assert.equal(typeof read === "bigint" ? formatTimeNs(read) : read, utc, text);
    }
  });

  test("have to exist", () => {
    for (const [text, why] of [["2030-02-30T00:00:00Z", "day"], ["2030-02-29T00:00:00Z", "day"], ["2030-13-01T00:00:00Z", "month"], ["2030-01-01T24:00:00Z", "hour"], ["2030-01-01T00:60:00Z", "minute"], ["2030-01-01T00:00:60Z", "second"]] as const) {
      assert.equal(readTime(text), `parsing time "${text}": ${why} out of range`);
    }
  });

  test("tell where they break off", () => {
    const layout = '"2006-01-02T15:04:05Z07:00"';
    assert.equal(readTime("2030-02-28"), `parsing time "2030-02-28" as ${layout}: cannot parse "" as "T"`);
    assert.equal(readTime("2030-01-01T00:00:00"), `parsing time "2030-01-01T00:00:00" as ${layout}: cannot parse "" as "Z07:00"`);
    assert.equal(readTime("tomorrow"), `parsing time "tomorrow" as ${layout}: cannot parse "tomorrow" as "2006"`);
  });
});

test("Lengths of time are written with every unit from the largest one down", () => {
  for (const [ns, text] of [[0n, "0s"], [1n, "1ns"], [1500n, "1.5µs"], [2_000_000n, "2ms"], [3_600_000_000_000n, "1h0m0s"], [90_061_500_000_000n, "25h1m1.5s"], [-1_000_000_000n, "-1s"]] as const) assert.equal(formatNs(ns), text);
});

test("A quoted text hides nothing", () => {
  assert.equal(quote("plain é 漢"), '"plain é 漢"');
  assert.equal(quote('a"b\\\n\t'), '"a\\"b\\\\\\n\\t"');
  assert.equal(quote("\u0001\u007f\u00ad\u200b\ufeff\u{e0001}"), '"\\x01\\x7f\\u00ad\\u200b\\ufeff\\U000e0001"');
});

test("Broken JSON is told apart from missing JSON", () => {
  assert.equal(streamError(""), "EOF");
  assert.equal(streamError(' \n'), "EOF");
  assert.equal(streamError('{"a"'), "unexpected EOF");
  assert.equal(streamError(Buffer.from("7b22ff", "hex")), "unexpected EOF");
  assert.equal(streamError("x"), "invalid character 'x' looking for beginning of value");
  assert.equal(jsonProblem('{"a"'), "unexpected end of JSON input");
  assert.equal(jsonProblem('{"a":1}'), undefined);
});

describe("Addresses in certificates", () => {
  test("get one form", () => {
    for (const [given, form] of [["HTTP://A/b c", "http://A/b%20c"], ["http://é/", "http://%C3%A9/"], ["spiffe://trust/x", "spiffe://trust/x"], ["urn:a:b", "urn:a:b"]] as const) assert.equal(readUri(given), form);
    for (const bad of ["%", "http://a/%zz", "http://a b/", "1a:b", "http://[::1"]) assert.equal(readUri(bad), undefined, bad);
  });

  test("need a host that others can read", () => {
    assert.equal(uriParseProblem("http://a.test/x"), undefined);
    assert.equal(uriParseProblem("http://%C3%A9/"), 'cannot parse URI "http://%C3%A9/": invalid domain');
  });
});
