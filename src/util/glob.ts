/** Matches a pattern in which every `*` stands for any text. */
export function globMatch(pattern: string, text: string): boolean {
  if (!pattern.includes("*")) return pattern === text;
  const parts = pattern.split("*");
  const first = parts[0]!;
  const last = parts[parts.length - 1]!;
  if (!text.startsWith(first)) return false;
  let at = first.length;
  for (let i = 1; i < parts.length - 1; i++) {
    const found = text.indexOf(parts[i]!, at);
    if (found < 0) return false;
    at = found + parts[i]!.length;
  }
  return text.length - at >= last.length && text.endsWith(last);
}

/** True when the list holds the value itself or a pattern that matches it. */
export function globListContains(list: readonly string[], value: string): boolean {
  return list.some((item) => globMatch(item, value));
}
