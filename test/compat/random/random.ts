/** Random choices that can be repeated with the seed. */
export function random(text?: string) {
  const seed = text === undefined ? Math.floor(Math.random() * 2 ** 31) : Number(text);
  let state = seed;
  const next = (): number => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (from: number, below: number): number => from + Math.floor(next() * Math.max(1, below - from));
  return {
    seed, next, int,
    chance: (p: number): boolean => next() < p,
    pick: <T>(list: readonly T[]): T => list[int(0, list.length)]!,
    /** Some of the items in random order, at least `least`. */
    some: <T>(list: readonly T[], least: number): T[] => [...list].map((item) => [next(), item] as const).sort((a, b) => a[0] - b[0]).slice(0, int(least, list.length + 1)).map(([, item]) => item),
  };
}
