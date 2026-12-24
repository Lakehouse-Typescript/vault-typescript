const SHORT: Readonly<Record<string, string>> = { "\x07": "\\a", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\v": "\\v", '"': '\\"', "\\": "\\\\" };

/** Puts a text in quotes for an error or a log line. Everything that cannot be seen is written out, so nobody can hide something in it. */
export function quote(text: string): string {
  return `"${text.replace(/[^\p{L}\p{M}\p{N}\p{P}\p{S} ]|["\\]/gu, (char) => {
    const code = char.codePointAt(0)!;
    const hex = (digits: number): string => code.toString(16).padStart(digits, "0");
    return SHORT[char] ?? (code < 0x80 ? `\\x${hex(2)}` : code < 0x10000 ? `\\u${hex(4)}` : `\\U${hex(8)}`);
  })}"`;
}
