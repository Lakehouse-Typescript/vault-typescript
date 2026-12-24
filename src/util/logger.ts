import { nowNs } from "./duration.ts";

export type LogLevel = "trace" | "debug" | "info" | "warn" | "error" | "off";
const ORDER: LogLevel[] = ["trace", "debug", "info", "warn", "error", "off"];

export interface LogSink {
  level: LogLevel;
  format: "standard" | "json";
  write(line: string): void;
}

/** Reads a level the way operators write it. */
export function parseLogLevel(text: string): LogLevel | undefined {
  const level = text.trim().toLowerCase();
  if (level === "warning") return "warn";
  if (level === "err") return "error";
  if (level === "notice" || level === "") return "info";
  return ORDER.includes(level as LogLevel) ? (level as LogLevel) : undefined;
}

interface Shared {
  readonly sink: LogSink;
  /** Levels set for single loggers. */
  readonly levels: Map<string, LogLevel>;
  readonly names: Set<string>;
  readonly listeners: Set<{ level: LogLevel; format: "standard" | "json"; write(line: string): void }>;
}

/** Log with a name per subsystem. Never pass secrets to it. */
export class Logger {
  readonly name: string;
  readonly #shared: Shared;

  constructor(name = "", sink?: Partial<LogSink>, shared?: Shared) {
    this.name = name;
    this.#shared = shared ?? { sink: { level: "info", format: "standard", write: (line) => process.stderr.write(line), ...sink }, levels: new Map(), names: new Set(), listeners: new Set() };
    if (name) this.#shared.names.add(name);
  }

  child(name: string): Logger {
    return new Logger(this.name ? `${this.name}.${name}` : name, undefined, this.#shared);
  }

  /** Level of every logger by name. */
  levels(): Record<string, LogLevel> {
    return Object.fromEntries([...this.#shared.names].sort().map((name) => [name, this.#shared.levels.get(name) ?? this.#shared.sink.level]));
  }

  /** Changes one logger, or all of them without a name. No level goes back to the configured one. */
  setLevel(level: LogLevel | undefined, name?: string): void {
    const names = name === undefined ? this.#shared.names : [name];
    for (const n of names) {
      if (level) this.#shared.levels.set(n, level);
      else this.#shared.levels.delete(n);
    }
  }

  /** Sends a copy of the log somewhere until the returned function is called. */
  listen(level: LogLevel, format: "standard" | "json", write: (line: string) => void): () => void {
    const listener = { level, format, write };
    this.#shared.listeners.add(listener);
    return () => this.#shared.listeners.delete(listener);
  }

  #log(level: LogLevel, message: string, fields?: Record<string, unknown>): void {
    const { sink, levels, listeners } = this.#shared;
    const rank = ORDER.indexOf(level);
    const wanted = rank >= ORDER.indexOf(levels.get(this.name) ?? sink.level);
    if (!wanted && listeners.size === 0) return;
    const time = new Date(Number(nowNs() / 1_000_000n)).toISOString();
    if (wanted) sink.write(this.#format(sink.format, time, level, message, fields));
    for (const listener of listeners) if (rank >= ORDER.indexOf(listener.level)) listener.write(this.#format(listener.format, time, level, message, fields));
  }

  #format(format: "standard" | "json", time: string, level: LogLevel, message: string, fields?: Record<string, unknown>): string {
    if (format === "json") return `${JSON.stringify({ "@level": level, "@message": message, "@module": this.name || undefined, "@timestamp": time, ...fields })}\n`;
    const extra = Object.entries(fields ?? {}).map(([k, v]) => {
      const text = v instanceof Error ? v.message : typeof v === "string" ? v : JSON.stringify(v);
      return ` ${k}=${/^[^\s"=]+$/.test(text ?? "") ? text : JSON.stringify(text)}`;
    }).join("");
    return `${time} ${`[${level.toUpperCase()}]`.padEnd(7)} ${this.name ? `${this.name}: ` : ""}${message.replace(/[\r\n]+/g, " ")}${extra}\n`;
  }

  trace(message: string, fields?: Record<string, unknown>): void { this.#log("trace", message, fields); }
  debug(message: string, fields?: Record<string, unknown>): void { this.#log("debug", message, fields); }
  info(message: string, fields?: Record<string, unknown>): void { this.#log("info", message, fields); }
  warn(message: string, fields?: Record<string, unknown>): void { this.#log("warn", message, fields); }
  error(message: string, fields?: Record<string, unknown>): void { this.#log("error", message, fields); }
}
