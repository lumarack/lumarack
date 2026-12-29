// How a table is sorted by its column headers.

export interface Sort<K extends string> {
  key: K;
  asc: boolean;
}

/** A click on a header: the same column turns around, another starts at its own first direction. */
export function nextSort<K extends string>(now: Sort<K> | null, key: K, firstAsc = true): Sort<K> {
  return { key, asc: now?.key === key ? !now.asc : firstAsc };
}

/** Rows sorted by one comparison, turned around when descending; tie always stays ascending. */
export function sorted<T>(rows: T[], by: (a: T, b: T) => number, asc: boolean, tie: (a: T, b: T) => number = () => 0): T[] {
  return rows.toSorted((a, b) => (asc ? by(a, b) : by(b, a)) || tie(a, b));
}

export const byText = (a: string, b: string) => a.localeCompare(b, undefined, { numeric: true });

/** An IP address as text that sorts by its number, or null for any other name. */
function addressKey(name: string): string | null {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(name)) {
    const parts = name.split('.');
    // As the server reads them: no leading zeros, no more than 255.
    return parts.every((p) => String(Number(p)) === p && Number(p) < 256) ? '1' + parts.map((p) => p.padStart(3, '0')).join('') : null;
  }
  if (!name.includes(':') || !/^[0-9a-f:]+$/i.test(name)) return null;
  const halves = name.split('::');
  const groups = halves.map((h) => (h ? h.split(':') : []));
  const count = groups.flat().length;
  if (halves.length > 2 || (halves.length === 2 ? count > 7 : count !== 8) || groups.flat().some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return null;
  const all = [...groups[0], ...Array<string>(8 - count).fill('0'), ...(groups[1] ?? [])];
  return '2' + all.map((g) => g.toLowerCase().padStart(4, '0')).join('');
}

/** Hosts by name, as the server lists them: names first, then IPv4 and IPv6 addresses by number (R0.19). */
export function byHostName(a: string, b: string): number {
  const [x, y] = [addressKey(a), addressKey(b)];
  if (x !== null && y !== null) return x < y ? -1 : x > y ? 1 : 0;
  if (x !== null || y !== null) return x === null ? -1 : 1;
  return a.localeCompare(b, undefined, { sensitivity: 'base' }) || a.localeCompare(b);
}
