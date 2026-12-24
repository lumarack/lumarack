// How the server tools say times, priorities and sizes.

/** A time of a log, in this computer's zone, with milliseconds left out. */
export function localTime(iso: string): string {
  const d = new Date(iso);
  if (!iso || Number.isNaN(d.getTime())) return '';
  return new Intl.DateTimeFormat(undefined, { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }).format(d);
}

export const localZone = () => new Intl.DateTimeFormat().resolvedOptions().timeZone;

/**
 * A run of a cron job on the server's own clock: the wall time written in
 * the answer, whatever zone this computer is in.
 */
export function serverTime(at: string): string {
  const m = /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d)/.exec(at);
  if (!m) return at;
  const [, y, mo, d, h, mi] = m.map(Number);
  return new Intl.DateTimeFormat(undefined, {
    timeZone: 'UTC',
    weekday: 'short',
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  }).format(new Date(Date.UTC(y, mo - 1, d, h, mi)));
}

const priorities = ['Emergency', 'Alert', 'Critical', 'Error', 'Warning', 'Notice', 'Info', 'Debug'];
export const priorityWord = (p: number) => priorities[p] ?? '';
export const priorityClass = (p: number) => (p < 0 ? '' : p <= 3 ? 'crit' : p === 4 ? 'warn' : 'info');

export function bytes(n: number): string {
  if (n < 0) return 'unknown';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) ((n /= 1024), i++);
  return `${new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(n)} ${units[i]}`;
}
