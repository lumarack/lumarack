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
