// Namespace selectors in all kinds of YAML and JSON, good and bad, to compare how they are read.

/** Written as the value of the label "v" in YAML. */
export const VALUES: readonly string[] = [
  "a", "a!", "'a!'", "\"a!\"", "a! # x", "a!#x", "a!: ", "'a' b", "\"a\" b", "'a'#", "'a' #", "\"\\x41!\"", "\"\\u0041!\"", "\"\\U00000041!\"", "\"\\q\"", "\"a\\\n    b!\"", "\"a!\n\n    b\"",
  "'a!\n\n\n    b'", "a!\n    b\n\n    c", "a!\n  b", "a!\n b", "|\n    a!", "|\n    a!\n", "|\n    a!\n\n\n", "|+\n    a!\n\n\n", "|-\n    a!\n\n\n", ">\n    a!\n    b\n\n    c\n     d\n    e\n",
  ">+\n    a!\n\n", "|2\n     a!\n", "|2-\n     a!\n", "|1\n     a!\n", "|\n   a!\n    b\n", "|\n    a!\n   b\n", "| # c\n    a!\n", "|x\n    a!\n", ">\n\n    a!\n", "|\n\n    a!\n", "!!str 1!",
  "!!str true", "!!int 5!", "!!int '5'", "!!bool 'yes'", "!!null ''", "!foo a!", "! 5", "&x a!", "&x", "&x\n  w: b", "!!str", "*x", "&x a\n  w: *x", "&x b\n  w: *x", "{a: b}", "[a]", "{}", "[]", "?",
  ":", "::", ":a!", "-a!", "--", "?a!", "a!?", "- ", "a! -", "a! - b", "a, b", "a]!", "a}!", "@", "=", "<<", "<", "0x!", "1!", "0b11", "0b2", "0o8", "08", "-08", "0_1", "1__0", "_1", "1_", "1.", "1.e3",
  "1e", "1e-3", "1E3", "+.5", "-.5", "-0", "+0", "0.0", "-0.0", "1.10", "100000000000000000000", "9223372036854775807", "9223372036854775808", "18446744073709551615", "18446744073709551616",
  "-9223372036854775809", "0xffffffffffffffff", "0x10000000000000000", "1e20", "1e21", "1e22", "1.5e300", "1e400", "1e-7", "0.000001", "0.0000001", "123456789.123", ".nan", ".NaN", "-.inf", ".INF",
  "+.inf", "nan", "inf", "12:30", "12:30:45", "1:2", "2001-12-14t21:59:43.10-05:00", "2001-12-14 21:59:43", "N", "n", "Y", "NO", "Off", "oN", "tRUE", "TRUE", "nULL", "NULL", "~a", "~ # c", "null # c",
  "\u00e9!", "\"\\ud83d\\ude00\"", "\"\\u00e9\"", "a\tb!", "a!\t", "\ta!", "\t'a!'", "a! \t# c", "'", "\"", "'a\\n!'", "\"a\\/!\"", "\"\\e!\"", "\"\\_!\"", "\"\\N\"", "\"\\L\"", "\"\\0\"", "\"\t!\"",
  "1e5", "1e6", "123456.7", "1234567.5", "0.1", "16777217.0", "0.0001", "0.00001", "-1.5", "1e5!", "!!float 1", "!!float x!", "!!null a", "!!bool a", "!!map a", "!foo 5", "!foo", "! a!",
];

/** The same in JSON. */
export const JSON_VALUES: readonly string[] = ["1e5", "1e6", "123456.7", "1234567.5", "1.0e2", "0.1", "0.00001", "16777217.0", "123456789012345678", "9223372036854775808"];

/** Whole selectors. */
export const DOCUMENTS: readonly string[] = [
  "matchLabels:\n  v: a\n  w: b", "matchLabels:\n  v: a\n   w: b", "matchLabels:\n  v: a\n# c\n  w: b", "matchLabels:\n  v: a\n\n\n  w: b", "matchLabels:\n  v: a\n    # c\n  w: b",
  "matchLabels:\n  v : a", "matchLabels :\n  v: a", "matchLabels:\n  v:a", "matchLabels:v", "matchLabels:\nv: a", "matchLabels:\n  - v", "matchLabels:\n- v", "matchLabels:\n  v:\n    a",
  "matchLabels:\n  v:\n  a", "matchLabels:\n  v:\n    a!\n    b", "matchLabels:\n  v:\n    # c\n    a", "matchLabels:\n  'v': a", "matchLabels:\n  \"v\" : a", "matchLabels:\n  ? v",
  "matchLabels:\n  ? v\n  : a\n  w: b", "matchLabels:\n  ? v!\n  : a", "matchLabels:\n  ? - v\n  : a", "matchLabels:\n  [v]: a", "matchLabels:\n  {v: b}: a", "matchLabels:\n  *x : a",
  "x: &x v\nmatchLabels:\n  *x : a", "x: &x v!\nmatchLabels:\n  *x : a", "x: &x [1]\nmatchLabels:\n  *x : a", "matchLabels:\n  &x v: a\n  w: *x", "matchLabels: &x\n  v: a", "matchLabels: !!map\n  v: a",
  "matchLabels: !!map {v: a}", "matchLabels: !!seq {v: a}", "x: &x {v: q}\nmatchLabels:\n  v: a\n  <<: *x", "x: &x {v: q}\nmatchLabels:\n  <<: *x\n  v: a",
  "x: &x {v: a}\ny: &y {v: q, w: b}\nmatchLabels:\n  <<: [*x, *y]", "x: &x {v: a}\ny: &y {v: q, w: b}\nmatchLabels:\n  <<: [*y, *x]", "x: &x {v: a}\nmatchLabels:\n  <<: 5",
  "x: &x {v: a}\nmatchLabels:\n  <<: *x\n  <<: {w: b}", "matchLabels:\n  '<<': a", "matchLabels:\n  1.0: a", "matchLabels:\n  null: a", "matchLabels:\n  ~: a", "matchLabels:\n  yes: a!",
  "matchLabels:\n  0x10: a!", "matchLabels:\n  v: a\nmatchLabels:\n  w: q", "matchLabels:\n  v: q\nmatchLabels:\n  w: b", "matchLabels: {v: a,}", "matchLabels: {v: a, , }", "matchLabels: {,}",
  "matchLabels: {v: a w: b}", "matchLabels: {v: a\n}", "matchLabels: {v: a\n  , w: b}", "matchLabels: {v: a}}", "matchLabels: {v: a} x", "matchLabels: {v: a} # x", "matchLabels: {v: a}# x",
  "matchLabels: {v:a}", "matchLabels: {'v':a}", "matchLabels: {\"v\":a}", "matchLabels: {\"v\": \"a\"}", "matchLabels: {v}", "matchLabels: {v, w: b}", "matchLabels: {v: }", "matchLabels: {v: a b!}",
  "matchLabels: {v: a#!}", "matchLabels: {v: a #!}", "matchLabels: {v: a #!\n}", "matchLabels: {v: a:b!}", "matchLabels: {v: http://x}", "matchLabels: {? v : a}", "matchLabels: {v: 'a', w: \"b\"}",
  "matchLabels: {v: -a!}", "matchLabels: {v: - a}", "matchLabels: {v: a!\n b}", "matchLabels: [v: a]", "matchLabels: [{v: a}]", "x: [a: b, c]\nmatchLabels: {v: a}",
  "x: [a, b\n, c]\nmatchLabels: {v: a}", "x: []\nmatchLabels: {v: a}", "x: [,]\nmatchLabels: {v: a}", "x: [a,,b]\nmatchLabels: {v: a}", "x: - a\nmatchLabels: {v: a}",
  "x:\n- a\n- b\nmatchLabels: {v: a}", "x:\n- a\n - b\nmatchLabels: {v: a}", "x:\n  - - a\n    - b\n  -\n    c\n  -\nmatchLabels: {v: a}", "x:\n  - a: 1\n    b: 2\n  - c:\n    - d\nmatchLabels: {v: a}",
  "x:\n  -\ta\nmatchLabels: {v: a}", "--- {matchLabels: {v: a}}", "--- # c\nmatchLabels: {v: a}", "---\n---\nmatchLabels: {v: q}", "---\nmatchLabels: {v: a}\n...\n", "matchLabels: {v: a}\n...\nxx: [",
  "matchLabels: {v: a}\n---\nxx: [", "matchLabels: {v: a}\nxx", "matchLabels: {v: a}\n xx: 1", "--- matchLabels: {v: a}", "---matchLabels: {v: a}", "'matchLabels': {v: a}", "MATCHLABELS: {v: a}",
  "matchLabels: {v: q}\nMatchLabels: {v: a}", "matchLabels: {v: q}\nMatchLabels: {w: b}", "matchLabels: null\nMatchLabels: {v: q}", "MatchLabels: {v: q}\nmatchLabels: null",
  "matchexpressions: []\nmatchLabels: {v: a}", "matchExpressions:\nmatchLabels: {v: a}", "matchExpressions: null\nmatchLabels: {v: a}", "matchExpressions: {}\nmatchLabels: {v: a}",
  "matchExpressions: 5", "\ufeffmatchLabels: {v: a}", "matchLabels: {v: a}\u0000", "matchLabels: {v: a}\n\u0007", "matchLabels: {v: a}\r\n# c\r\n", "matchLabels: {v: a}\rx: 1",
  "\n\n  \nmatchLabels: {v: a}", "\tmatchLabels: {v: a}", "matchLabels:\t{v: a}", "matchLabels:\n  v:\ta", "matchLabels: {\tv: a}", "matchLabels: {v: a}\t", "\"matchLabels\":\n  v: a",
  "x: \"\n\"\nmatchLabels: {v: a}", "x: \"a\nb\"\nmatchLabels: {v: a}", "x: |\n  a\nmatchLabels: {v: a}", "x: |\na\nmatchLabels: {v: a}", "x: |\n\n\nmatchLabels: {v: a}",
  "x: >\n  a\n\n  b\nmatchLabels: {v: a}", "'a'", "a", "a b", "a: b: c", "- a: b", "[a", "}", "{", "{}", "{} x", "{\"a\":1", "{\"matchLabels\":{\"v\":\"a\"},}", "{\"matchLabels\":{\"v\":\"a\"}",
  "{'matchLabels':{'v':'a'}}", "{\"matchLabels\":{\"v\":y}}", "{\"matchLabels\":{\"v\":\"a\"}}\nmatchLabels: {v: q}", "{matchLabels: {v: a}} x", "{matchLabels: {v: a}}\n---\nx",
  "{\"matchLabels\":{\"v\":\"\\q\"}}", "{\"matchLabels\":{\"v\":\"\\ud800!\"}}", "{\"matchLabels\":{\"v\":01}}", "{\"matchLabels\":{\"v\":-1}}", "{\"matchLabels\":{\"v\":100000000000000000000}}",
  "{\"matchLabels\":{\"v\":1.50}}", "{\"matchLabels\":{\"v\":1e400}}", " {\"matchLabels\":{\"v\":\"a\"}}", "\n{\"matchLabels\":{\"v\":\"a\"}}", "{\"matchLabels\":null}", "{\"matchLabels\":[]}",
  "{\"matchLabels\":{\"v\":\"a\"},\"matchLabels\":{\"w\":\"q\"}}", "{\"matchLabels\":{\"v\":\"q\"},\"MatchLabels\":{\"v\":\"a\"}}", "{\"matchLabels\":{\"v\":\"q\"},\"MatchLabels\":null}",
  "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[", "{\"matchLabels\":{\"v\":\"a\",\"v\":\"b\"}}",
  "{\"matchLabels\":{\"v\":\"a b\"}}", "{\"matchLabels\":{\"example.com/v\":\"a\"}}", "{\"matchLabels\":{\"Example.com/v\":\"a\"}}", "{\"matchLabels\":{\"a/b/c\":\"a\"}}",
  "{\"matchLabels\":{\"/v\":\"a\"}}", "{\"matchLabels\":{\"\":\"a\"}}", "{\"matchLabels\":{\"v\":\"-a\"}}", "{\"matchLabels\":{\"x_/v\":\"a\"}}", "{\"matchLabels\":{\"example.com/\":\"a\"}}",
];
