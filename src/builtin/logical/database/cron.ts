import { quote } from "../../../util/quote.ts";
/** A schedule with the five classic fields: minute, hour, day of month, month, day of week. All times are UTC. */
export interface Schedule {
  /** The first time after `after`, in milliseconds, or undefined when there is none within five years. */
  next(after: number): number | undefined;
}

interface FieldRange {
  readonly min: number;
  readonly max: number;
  readonly names?: readonly string[];
}

const FIELDS: readonly FieldRange[] = [
  { min: 0, max: 59 }, { min: 0, max: 23 }, { min: 1, max: 31 },
  { min: 1, max: 12, names: ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"] },
  { min: 0, max: 6, names: ["sun", "mon", "tue", "wed", "thu", "fri", "sat"] },
];

const DAY = 86_400_000;
const YEARS = 5;

export function parseSchedule(text: string): Schedule {
  if (text.trim() === "") throw new Error("empty spec string");
  if (/^(?:CRON_)?TZ=/.test(text)) throw new Error("time zones are not supported, schedules are in UTC");
  if (text.startsWith("@")) throw new Error(`parser does not accept descriptors: ${text}`);
  const parts = text.trim().split(/\s+/);
  if (parts.length !== 5) throw new Error(`expected exactly 5 fields, found ${parts.length}: [${parts.join(" ")}]`);
  const [minutes, hours, days, months, weekdays] = parts.map((part, i) => parseField(part, FIELDS[i]!)) as [Field, Field, Field, Field, Field];
  // With both a day of the month and a day of the week, either one is enough, as in every cron.
  const dayFits = (date: Date): boolean => {
    const byMonth = days.values.has(date.getUTCDate());
    const byWeek = weekdays.values.has(date.getUTCDay());
    return days.any || weekdays.any ? byMonth && byWeek : byMonth || byWeek;
  };
  const times = [...hours.values].sort((a, b) => a - b).flatMap((hour) => [...minutes.values].sort((a, b) => a - b).map((minute) => (hour * 60 + minute) * 60_000));
  return {
    next: (after) => {
      const today = Math.floor(after / DAY) * DAY;
      for (let day = today; day <= today + YEARS * 366 * DAY; day += DAY) {
        const date = new Date(day);
        if (!months.values.has(date.getUTCMonth() + 1) || !dayFits(date)) continue;
        const time = times.find((offset) => day + offset > after);
        if (time !== undefined) return day + time;
      }
      return undefined;
    },
  };
}

interface Field {
  readonly values: ReadonlySet<number>;
  /** The field begins with a star, so it puts no limit on the day. */
  readonly any: boolean;
}

function parseField(text: string, range: FieldRange): Field {
  const values = new Set<number>();
  let any = false;
  for (const part of text.split(",")) {
    const match = /^(\*|\?|[a-z0-9]+)(?:-([a-z0-9]+))?(?:\/(\d+))?$/i.exec(part);
    if (!match) throw new Error(part === "" ? "failed to parse int from : strconv.Atoi: parsing \"\": invalid syntax" : `failed to parse field: ${part}`);
    const star = match[1] === "*" || match[1] === "?";
    if (star && match[2] !== undefined) throw new Error(`too many hyphens: ${part}`);
    const step = match[3] === undefined ? 1 : Number(match[3]);
    if (step === 0) throw new Error(`step of range should be a positive number: ${part}`);
    const from = star ? range.min : numberOf(match[1]!, range);
    // "5/10" means from 5 to the end in steps of 10.
    const to = star ? range.max : match[2] !== undefined ? numberOf(match[2], range) : match[3] !== undefined ? range.max : from;
    if (from < range.min) throw new Error(`beginning of range (${from}) below minimum (${range.min}): ${part}`);
    if (to > range.max) throw new Error(`end of range (${to}) above maximum (${range.max}): ${part}`);
    if (from > to) throw new Error(`beginning of range (${from}) beyond end of range (${to}): ${part}`);
    for (let value = from; value <= to; value += step) values.add(value);
    if (star && step === 1) any = true;
  }
  return { values, any };
}

function numberOf(text: string, range: FieldRange): number {
  const named = range.names?.indexOf(text.toLowerCase()) ?? -1;
  if (named >= 0) return named + range.min;
  if (!/^\d{1,4}$/.test(text)) throw new Error(`failed to parse int from ${text}: strconv.Atoi: parsing ${quote(text)}: invalid syntax`);
  return Number(text);
}
