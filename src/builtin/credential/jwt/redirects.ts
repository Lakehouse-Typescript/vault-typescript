const LOOPBACK = /^(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/;

/** Scheme and host in lower case, the rest as it is. Local programs listen on any port, so theirs is left out. */
function comparable(uri: string): string {
  const parts = /^([A-Za-z][\w+.-]*):\/\/([^/?#]*)([^]*)$/.exec(uri);
  if (!parts) return uri;
  const scheme = parts[1]!.toLowerCase();
  const host = parts[2]!.toLowerCase();
  const local = scheme === "http" ? LOOPBACK.exec(host) : null;
  return `${scheme}://${local ? local[1]! : host}${parts[3]!}`;
}

export function redirectAllowed(uri: string, allowed: readonly string[]): boolean {
  const wanted = comparable(uri);
  return allowed.some((item) => item === uri || comparable(item) === wanted);
}

/** Encodes text for a query the way HTML forms do, and nothing left out. */
export function queryEscape(text: string): string {
  return encodeURIComponent(text).replace(/[!'()*]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`).replaceAll("%20", "+");
}

export function queryString(values: Readonly<Record<string, string>>): string {
  return Object.keys(values).sort().map((name) => `${queryEscape(name)}=${queryEscape(values[name]!)}`).join("&");
}

/** Takes the namespace out of the query of an address, for providers that only know fixed addresses. */
export function splitNamespace(uri: string): { uri: string; namespace: string } {
  const at = uri.indexOf("?");
  const query = new URLSearchParams(at < 0 ? "" : uri.slice(at + 1));
  const namespace = query.get("namespace") ?? "";
  if (namespace === "") return { uri, namespace };
  query.delete("namespace");
  query.sort();
  const rest = [...query].map(([name, value]) => `${queryEscape(name)}=${queryEscape(value)}`).join("&");
  return { uri: uri.slice(0, at) + (rest ? `?${rest}` : ""), namespace };
}
