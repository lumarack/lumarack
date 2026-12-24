// The simple schedule form and the line it makes (R0.15). Only schedules the
// form can say exactly open in it; all others are written by hand.

export type Every = 'minutes' | 'hourly' | 'daily' | 'weekly' | 'monthly' | 'reboot';

export interface ScheduleForm {
  every: Every;
  /** Every n minutes. */
  step: number;
  minute: number;
  hour: number;
  /** Weekdays, 0 (Sunday) to 6. */
  days: number[];
  /** Day of the month. */
  day: number;
}

// 04:00 is quiet, and outside the hours in which clocks change.
export const defaultForm = (): ScheduleForm => ({ every: 'daily', step: 5, minute: 0, hour: 4, days: [1], day: 1 });

export const weekdays = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

const inRange = (n: number, lo: number, hi: number) => Number.isInteger(n) && n >= lo && n <= hi;

/** The time part the form says, or '' while a value is missing or out of range. */
export function specOf(f: ScheduleForm): string {
  const time = inRange(f.minute, 0, 59) && inRange(f.hour, 0, 23);
  switch (f.every) {
    case 'reboot':
      return '@reboot';
    case 'minutes':
      return !inRange(f.step, 1, 59) ? '' : f.step === 1 ? '* * * * *' : `*/${f.step} * * * *`;
    case 'hourly':
      return inRange(f.minute, 0, 59) ? `${f.minute} * * * *` : '';
    case 'daily':
      return time ? `${f.minute} ${f.hour} * * *` : '';
    case 'weekly':
      return time && f.days.length > 0 ? `${f.minute} ${f.hour} * * ${[...f.days].sort((a, b) => a - b).join(',')}` : '';
    case 'monthly':
      return time && inRange(f.day, 1, 31) ? `${f.minute} ${f.hour} ${f.day} * *` : '';
  }
}

const num = (s: string, lo: number, hi: number) => (/^\d{1,2}$/.test(s) && inRange(Number(s), lo, hi) ? Number(s) : null);

const shortNames = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];

function daysOf(field: string): number[] | null {
  const out = new Set<number>();
  const day = (s: string) => {
    const name = shortNames.indexOf(s.toLowerCase());
    return name >= 0 ? name : num(s, 0, 7);
  };
  for (const part of field.split(',')) {
    const [from, to, more] = part.split('-');
    const lo = day(from);
    const hi = to === undefined ? lo : day(to);
    if (more !== undefined || lo === null || hi === null || hi < lo) return null;
    for (let d = lo; d <= hi; d++) out.add(d % 7);
  }
  return [...out].sort((a, b) => a - b);
}

/** The form that says this time part, or null when the form cannot. */
export function formOf(spec: string): ScheduleForm | null {
  const f = defaultForm();
  const s = spec.trim().toLowerCase();
  if (s === '@reboot') return { ...f, every: 'reboot' };
  if (s === '@hourly') return { ...f, every: 'hourly', minute: 0 };
  if (s === '@daily' || s === '@midnight') return { ...f, every: 'daily', hour: 0, minute: 0 };
  if (s === '@weekly') return { ...f, every: 'weekly', hour: 0, minute: 0, days: [0] };
  if (s === '@monthly') return { ...f, every: 'monthly', hour: 0, minute: 0, day: 1 };
  const parts = s.split(/\s+/);
  if (parts.length !== 5 || parts[3] !== '*') return null;
  const [mi, h, dom, , dow] = parts;
  if (h === '*' && dom === '*' && dow === '*') {
    if (mi === '*') return { ...f, every: 'minutes', step: 1 };
    const step = mi.startsWith('*/') ? num(mi.slice(2), 2, 59) : null;
    if (step !== null) return { ...f, every: 'minutes', step };
  }
  const minute = num(mi, 0, 59);
  if (minute === null) return null;
  if (h === '*') return dom === '*' && dow === '*' ? { ...f, every: 'hourly', minute } : null;
  const hour = num(h, 0, 23);
  if (hour === null) return null;
  if (dom === '*' && dow === '*') return { ...f, every: 'daily', minute, hour };
  if (dom === '*') {
    const days = daysOf(dow);
    return days ? { ...f, every: 'weekly', minute, hour, days } : null;
  }
  const day = num(dom, 1, 31);
  return day !== null && dow === '*' ? { ...f, every: 'monthly', minute, hour, day } : null;
}

/** A job's line cut into its time part and its command, as cron cuts it. */
export function splitLine(line: string): { spec: string; command: string } {
  let rest = line.replace(/^[ \t]+/, '');
  const parts: string[] = [];
  const count = rest.startsWith('@') ? 1 : 5;
  while (parts.length < count && rest !== '') {
    const m = /^([^ \t]*)[ \t]*/.exec(rest)!;
    parts.push(m[1]);
    rest = rest.slice(m[0].length);
  }
  return { spec: parts.join(' '), command: rest };
}

export const joinLine = (spec: string, command: string) => (command === '' ? spec : `${spec} ${command}`);

/** Every "%" without a backslash gets one, so cron passes it on. */
export const escapePercent = (command: string) => command.replace(/\\%|%/g, '\\%');

/** A turned-off line without its comment signs: the job it holds. */
export function turnedOn(raw: string): string {
  const plain = raw.replace(/^# /, '');
  return plain.startsWith('#') || /^[ \t]/.test(plain) ? raw.replace(/^[# \t]+/, '') : plain;
}
