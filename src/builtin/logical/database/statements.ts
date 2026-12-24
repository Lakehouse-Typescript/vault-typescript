import { parseJson } from "../../../util/json.ts";

/**
 * Statements of the operator.
 *
 * Whoever may write roles and connections of this engine decides which SQL runs with the rights of the root user,
 * so statements are trusted and placeholders are put in as plain text, exactly where the operator wrote them. The
 * values on our side can't break out of the quotes around them: usernames are made from letters, digits and a few
 * harmless signs (see `plainName`), passwords come from the server's generator, and times are formatted here. The
 * name of a static user and the alphabet of a password policy are again the operator's own choice.
 */

/**
 * Reads the statements of a role. Every entry may be plain SQL, Base64 of it, or a JSON list (also in Base64) for
 * statements that must not be split.
 */
export function parseStatements(entries: readonly string[], split: (sql: string) => string[]): string[] {
  return entries.flatMap((entry) => {
    const text = decoded(entry);
    const list = jsonList(text);
    return (list ?? split(text)).map((statement) => statement.trim()).filter((statement) => statement !== "");
  });
}

/** Undoes Base64 when the entry is that. Words of four, eight, … letters look like Base64 too, so only real text counts. */
export function decoded(entry: string): string {
  if (entry.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(entry)) return entry;
  const bytes = Buffer.from(entry, "base64");
  const text = bytes.toString("utf8");
  return Buffer.from(text).equals(bytes) ? text : entry;
}

function jsonList(text: string): string[] | undefined {
  if (!text.trimStart().startsWith("[")) return undefined;
  try {
    const list = parseJson(text);
    return Array.isArray(list) && list.every((item) => typeof item === "string") ? list : undefined;
  } catch {
    return undefined;
  }
}

export interface Dialect {
  /** `$tag$ … $tag$` quotes. */
  readonly dollarQuotes: boolean;
  /** A backslash hides the next character in quotes. */
  readonly backslashes: boolean;
  /** Backticks quote names and "#" begins a comment. */
  readonly mysql: boolean;
}

/** Splits at semicolons outside of quotes and comments. */
export function splitSql(sql: string, dialect: Dialect): string[] {
  const out: string[] = [];
  let start = 0;
  let at = 0;
  while (at < sql.length) {
    if (sql[at] === ";") {
      out.push(sql.slice(start, at));
      start = ++at;
    } else at = skip(sql, at, dialect);
  }
  out.push(sql.slice(start));
  // A piece that is only a comment has nothing to run.
  return out.filter((piece) => !onlyComment(piece, dialect));
}

/** Index after the character, quoted text or comment that begins at `at`. */
function skip(sql: string, at: number, dialect: Dialect): number {
  const char = sql[at]!;
  if (char === "'" || char === '"' || (dialect.mysql && char === "`")) {
    // E'…' knows backslashes even where plain strings don't.
    const escapes = char !== "`" && (dialect.backslashes || (char === "'" && /(?:^|[^\w$])[eE]$/.test(sql.slice(Math.max(0, at - 2), at))));
    return skipQuoted(sql, at, char, escapes);
  }
  if (sql.startsWith("--", at) && (!dialect.mysql || /^\s?$/.test(sql[at + 2] ?? ""))) return endOfLine(sql, at);
  if (dialect.mysql && char === "#") return endOfLine(sql, at);
  if (sql.startsWith("/*", at)) return skipComment(sql, at, !dialect.mysql);
  if (dialect.dollarQuotes && char === "$" && !/[\w$]/.test(sql[at - 1] ?? "")) {
    const tag = /^\$(?:[A-Za-z_\u0080-\uffff][\w\u0080-\uffff]{0,62})?\$/.exec(sql.slice(at, at + 66))?.[0];
    if (tag) {
      const end = sql.indexOf(tag, at + tag.length);
      return end < 0 ? sql.length : end + tag.length;
    }
  }
  return at + 1;
}

function skipQuoted(sql: string, at: number, quote: string, escapes: boolean): number {
  for (let i = at + 1; i < sql.length; i++) {
    if (escapes && sql[i] === "\\") i++;
    else if (sql[i] === quote) return i + 1;
  }
  return sql.length;
}

function endOfLine(sql: string, at: number): number {
  const end = sql.indexOf("\n", at);
  return end < 0 ? sql.length : end + 1;
}

function skipComment(sql: string, at: number, nested: boolean): number {
  let depth = 1;
  let i = at + 2;
  while (i < sql.length && depth > 0) {
    if (sql.startsWith("*/", i)) {
      depth--;
      i += 2;
    } else if (nested && sql.startsWith("/*", i)) {
      depth++;
      i += 2;
    } else i++;
  }
  return i;
}

function onlyComment(piece: string, dialect: Dialect): boolean {
  let at = 0;
  while (at < piece.length) {
    if (/\s/.test(piece[at]!)) at++;
    else if (piece.startsWith("--", at) || (piece.startsWith("/*", at) && !/^\/\*[!M+]/.test(piece.slice(at, at + 3))) || (dialect.mysql && piece[at] === "#")) {
      const next = skip(piece, at, dialect);
      if (next === at + 1) return false;
      at = next;
    } else return false;
  }
  return true;
}

/** Puts values into `{{name}}` placeholders. Unknown ones stay as they are. */
export function fill(statement: string, values: Readonly<Record<string, string>>): string {
  return statement.replace(/\{\{(\w+)\}\}/g, (all, name: string) => Object.hasOwn(values, name) ? values[name]! : all);
}

/**
 * Makes a name from outside, such as the display name of a token, safe to stand inside of any kind of SQL quotes.
 * A user picks parts of it at login, so this is where an attack through quotes would begin.
 */
export function plainName(text: string): string {
  return text.replace(/[^\p{L}\p{N}_.@+=:,/ -]/gu, "-");
}

/** End of validity in the form both databases read, a few seconds late so that the lease ends first. */
export function expirationText(time: Date): string {
  return `${time.toISOString().slice(0, 19).replace("T", " ")}+0000`;
}
