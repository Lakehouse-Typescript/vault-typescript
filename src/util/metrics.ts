type Labels = Readonly<Record<string, string>>;

interface Summary {
  count: number;
  sum: number;
  min: number;
  max: number;
  squares: number;
}

interface Series<T> {
  name: string;
  labels: Labels;
  value: T;
}

function keyOf(name: string, labels: Labels): string {
  let only = "";
  let count = 0;
  for (const label in labels) {
    only = label;
    if (++count > 1) break;
  }
  if (count === 0) return name;
  if (count === 1) return `${name}\0${only}=${labels[only]}`;
  return `${name}\0${Object.entries(labels).sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => `${k}=${v}`).join("\0")}`;
}

/** Counters, gauges and timings of the server, for sys/metrics. */
export class Metrics {
  readonly #counters = new Map<string, Series<number>>();
  readonly #samples = new Map<string, Series<Summary>>();
  readonly #sources: (() => Iterable<{ name: string; labels?: Labels; value: number }>)[] = [];

  count(name: string, labels: Labels = {}, by = 1): void {
    const key = keyOf(name, labels);
    const series = this.#counters.get(key);
    if (series) series.value += by;
    else if (this.#counters.size < 10_000) this.#counters.set(key, { name, labels, value: by });
  }

  /** Milliseconds since `start`, which comes from performance.now(). */
  time(name: string, start: number, labels: Labels = {}): void {
    this.observe(name, performance.now() - start, labels);
  }

  observe(name: string, value: number, labels: Labels = {}): void {
    const key = keyOf(name, labels);
    let series = this.#samples.get(key);
    if (!series) {
      if (this.#samples.size >= 10_000) return;
      this.#samples.set(key, series = { name, labels, value: { count: 0, sum: 0, min: Infinity, max: -Infinity, squares: 0 } });
    }
    const s = series.value;
    s.count++;
    s.sum += value;
    s.squares += value * value;
    s.min = Math.min(s.min, value);
    s.max = Math.max(s.max, value);
  }

  /** Adds values that are read only when somebody asks for them. */
  gauges(source: () => Iterable<{ name: string; labels?: Labels; value: number }>): void {
    this.#sources.push(source);
  }

  #gauges(): { name: string; labels: Labels; value: number }[] {
    return this.#sources.flatMap((source) => [...source()].map((g) => ({ name: g.name, labels: g.labels ?? {}, value: g.value })));
  }

  toJSON(): Record<string, unknown> {
    const seconds = Math.max(1, process.uptime());
    const describe = ({ name, labels, value: s }: Series<Summary>): Record<string, unknown> => {
      const mean = s.count ? s.sum / s.count : 0;
      const deviation = s.count > 1 ? Math.sqrt(Math.max(0, (s.squares - s.count * mean * mean) / (s.count - 1))) : 0;
      return { Name: `vault.${name}`, Count: s.count, Rate: s.sum / seconds, Sum: s.sum, Min: s.count ? s.min : 0, Max: s.count ? s.max : 0, Mean: mean, Stddev: deviation, Labels: labels };
    };
    const byName = (a: Record<string, unknown>, b: Record<string, unknown>): number => (String(a["Name"]) < String(b["Name"]) ? -1 : 1);
    return {
      Timestamp: `${new Date().toISOString().replace("T", " ").slice(0, 19)} +0000 UTC`,
      Gauges: this.#gauges().map((g) => ({ Name: `vault.${g.name}`, Value: g.value, Labels: g.labels })).sort(byName),
      Points: [],
      Counters: [...this.#counters.values()].map(({ name, labels, value }) => describe({ name, labels, value: { count: value, sum: value, min: 1, max: 1, squares: value } })).sort(byName),
      Samples: [...this.#samples.values()].map(describe).sort(byName),
    };
  }

  /** The text format Prometheus reads. */
  toPrometheus(): string {
    const lines: string[] = [];
    const plain = (name: string): string => `vault_${name.replace(/[^A-Za-z0-9_]/g, "_")}`;
    const tags = (labels: Labels): string => {
      const items = Object.entries(labels).map(([k, v]) => `${k.replace(/[^A-Za-z0-9_]/g, "_")}="${v.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n")}"`);
      return items.length > 0 ? `{${items.join(",")}}` : "";
    };
    const block = <T>(type: string, list: { name: string; labels: Labels; value: T }[], write: (name: string, labels: Labels, value: T) => void): void => {
      const names = new Map<string, typeof list>();
      for (const item of list) names.set(plain(item.name), [...(names.get(plain(item.name)) ?? []), item]);
      for (const name of [...names.keys()].sort()) {
        lines.push(`# HELP ${name} ${name}`, `# TYPE ${name} ${type}`);
        for (const item of names.get(name)!) write(name, item.labels, item.value);
      }
    };
    block("counter", [...this.#counters.values()], (name, labels, value) => lines.push(`${name}${tags(labels)} ${value}`));
    block("gauge", this.#gauges(), (name, labels, value) => lines.push(`${name}${tags(labels)} ${value}`));
    block("summary", [...this.#samples.values()], (name, labels, value) => lines.push(`${name}_sum${tags(labels)} ${value.sum}`, `${name}_count${tags(labels)} ${value.count}`));
    return `${lines.join("\n")}\n`;
  }
}
