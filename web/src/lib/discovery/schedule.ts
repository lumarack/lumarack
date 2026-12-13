// Local and UTC times of a discovery schedule (T9.8 Decision 3). The
// server stores a UTC time of day and, for weekly schedules, a UTC weekday
// (0 is Sunday); the page shows and takes them in the browser's local time,
// converted with the offset of the moment given. A schedule keeps its UTC
// time, so its local time moves by an hour across daylight saving time.

export const weekdays = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'] as const;

const day = 24 * 60;
const pad = (n: number) => String(n).padStart(2, '0');

/** Reads "HH:MM" as minutes of the day, or null. */
export function minutesOf(t: string): number | null {
  const m = /^([01]\d|2[0-3]):([0-5]\d)$/.exec(t);
  return m ? Number(m[1]) * 60 + Number(m[2]) : null;
}

const hhmm = (minutes: number) => `${pad(Math.floor(minutes / 60))}:${pad(minutes % 60)}`;

/** Moves a time and weekday by offset minutes, wrapping the day and week. */
function shift(minutes: number, weekday: number, offset: number) {
  const total = minutes + offset;
  const days = Math.floor(total / day);
  return { time: hhmm(((total % day) + day) % day), weekday: (((weekday + days) % 7) + 7) % 7 };
}

/** The local offset east of UTC, in minutes, at the moment given. */
const offsetAt = (at: Date) => -at.getTimezoneOffset();

/** A local time and weekday as the UTC ones the server stores; null for a bad time. */
export function toUtc(local: string, weekday: number, at: Date = new Date()) {
  const m = minutesOf(local);
  return m === null ? null : shift(m, weekday, -offsetAt(at));
}

/** A stored UTC time and weekday in local time. */
export function toLocal(utc: string, weekday: number, at: Date = new Date()) {
  const m = minutesOf(utc);
  return m === null ? null : shift(m, weekday, offsetAt(at));
}

/** "Daily at 03:30" or "Weekly on Monday at 03:30", in local time, with the UTC time after it. */
export function describeSchedule(s: { frequency: 'daily' | 'weekly'; weekday: number; time: string }, at: Date = new Date()) {
  const l = toLocal(s.time, s.weekday, at);
  if (!l) return '';
  const utc = s.frequency === 'weekly' ? `${weekdays[s.weekday]} ${s.time} UTC` : `${s.time} UTC`;
  return s.frequency === 'weekly' ? `Weekly on ${weekdays[l.weekday]} at ${l.time} (${utc})` : `Daily at ${l.time} (${utc})`;
}
