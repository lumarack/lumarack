import type { Environment } from '../types';

/** One open tab, as the list of all tabs shows it. */
export interface TabEntry {
  id: number;
  label: string;
  /** More words about it, searched too: kinds, marks, an address. */
  detail?: string;
  /** Its environments; none for a tab that is on no host. */
  environments?: (Environment | null)[];
}

/** The entries that hold every word of the query, in their order. */
export function matchTabs(entries: TabEntry[], query: string): TabEntry[] {
  const words = query.toLocaleLowerCase().split(/\s+/).filter(Boolean);
  return entries.filter((e) => {
    const text = [e.label, e.detail ?? '', ...(e.environments ?? []).map((v) => v ?? 'no env')].join(' ').toLocaleLowerCase();
    return words.every((w) => text.includes(w));
  });
}
