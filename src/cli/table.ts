/** Spaces at the ends of a cell. A byte order mark is none, unlike in `trim`. */
const EDGES = /^[\t-\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+|[\t-\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+$/g;

/** Lines up rows of cells. The last column is not padded. */
export function table(rows: readonly (readonly string[])[], glue = "    ", empty = "n/a"): string {
  const cells = rows.map((row) => row.map((cell) => cell.replace(EDGES, "") || empty));
  const widths: number[] = [];
  for (const row of cells) row.forEach((cell, i) => { widths[i] = Math.max(widths[i] ?? 0, [...cell].length); });
  return cells.map((row) => row.map((cell, i) => (i === row.length - 1 ? cell : cell + " ".repeat(widths[i]! - [...cell].length))).join(glue)).join("\n");
}

/** Dashes of the length of each heading. */
export function underline(headings: readonly string[]): string[] {
  return headings.map((heading) => "-".repeat([...heading].length));
}

export function headed(headings: readonly string[], rows: readonly (readonly string[])[]): string {
  return table([headings, underline(headings), ...rows]);
}

/** Breaks lines so that they come out about equally long: the sum of the squares of what is missing to `width` is as small as possible. */
export function wrap(text: string, width: number, indent = ""): string {
  return text.split("\n").map((line) => wrapLine(line.split(/[ \t]/), width - indent.length).map((part) => (part === "" ? "" : indent + part)).join("\n")).join("\n");
}

function wrapLine(words: readonly string[], limit: number): string[] {
  const costs = new Array<number>(words.length + 1).fill(0);
  const ends = new Array<number>(words.length).fill(words.length);
  for (let first = words.length - 1; first >= 0; first--) {
    let length = -1;
    costs[first] = Infinity;
    for (let end = first + 1; end <= words.length; end++) {
      length += 1 + words[end - 1]!.length;
      const tooLong = length > limit;
      if (tooLong && end > first + 1) break;
      // The last line may be short.
      const cost = end === words.length && !tooLong ? 0 : (limit - length) ** 2 + costs[end]!;
      if (cost < costs[first]!) [costs[first], ends[first]] = [cost, end];
    }
  }
  const lines: string[] = [];
  for (let first = 0; first < words.length; first = ends[first]!) lines.push(words.slice(first, ends[first]).join(" "));
  return lines;
}
