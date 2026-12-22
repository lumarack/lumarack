// The ready-made split layouts (R0.10): 2, 4, 6 and 8 panes in a grid.
import type { Layout } from './tabs.svelte';

export const gridSizes = [2, 4, 6, 8] as const;
export type GridSize = (typeof gridSizes)[number];

const landscape: Record<GridSize, number> = { 2: 2, 4: 2, 6: 3, 8: 4 };

/** How many columns n panes take in a w by h area: a tall area turns the grid on its side. */
export function columnsFor(n: GridSize, w: number, h: number): number {
  return h > w && w > 0 ? n / landscape[n] : landscape[n];
}

/** Equal parts side by side or above each other, as nested splits. */
function join(parts: Layout[], dir: 'row' | 'column'): Layout {
  if (parts.length === 1) return parts[0];
  const first = Math.ceil(parts.length / 2);
  return { dir, ratio: first / parts.length, a: join(parts.slice(0, first), dir), b: join(parts.slice(first), dir) };
}

/** The panes, row by row, in a grid of cols columns. */
export function gridLayout(ids: number[], cols: number): Layout {
  const rows: Layout[] = [];
  for (let i = 0; i < ids.length; i += cols) rows.push(join(ids.slice(i, i + cols).map((pane) => ({ pane })), 'row'));
  return join(rows, 'column');
}
