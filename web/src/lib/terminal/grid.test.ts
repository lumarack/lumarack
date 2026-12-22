import { describe, expect, it } from 'vitest';
import { columnsFor, gridLayout, gridSizes } from './grid';
import { snapshot } from './layouts';
import { maxRatio, minRatio, paneIds, place, TerminalTabs, type TerminalTarget } from './tabs.svelte';

const target = (id: string): TerminalTarget => ({
  workspace: 'w1',
  hostId: id,
  hostName: id,
  environment: null,
  endpointId: 'e1',
  endpoint: '10.0.0.1:22',
});

describe('grid layouts (R0.10)', () => {
  it('turns the grid on its side in a tall area', () => {
    expect(gridSizes.map((n) => columnsFor(n, 1000, 600))).toEqual([2, 2, 3, 4]);
    expect(gridSizes.map((n) => columnsFor(n, 400, 900))).toEqual([1, 2, 2, 2]);
  });

  it('gives every pane an equal box within the ratio bounds', () => {
    for (const n of gridSizes) {
      const ids = Array.from({ length: n }, (_, i) => i + 1);
      const layout = gridLayout(ids, columnsFor(n, 1000, 600));
      const { panes, dividers } = place(layout);
      expect(paneIds(layout)).toEqual(ids);
      for (const b of panes.values()) expect(b.w * b.h).toBeCloseTo(1 / n);
      for (const d of dividers) expect(d.ratio >= minRatio && d.ratio <= maxRatio).toBe(true);
    }
  });

  it('moves open panes without new ones, fills empty panes and never saves them', () => {
    const tabs = new TerminalTabs();
    const first = tabs.open(target('a')).focused;
    tabs.open(target('b'));
    const kept = tabs.panes[0];
    const tab = tabs.openGrid([{ pane: first }, { target: target('c'), kind: 'terminal' }, null, null], 2)!;
    expect(tabs.tabs).toHaveLength(2);
    expect(tabs.panes[0]).toBe(kept);
    expect(tabs.panesOf(tab).map((p) => p.kind)).toEqual(['terminal', 'terminal', 'empty', 'empty']);
    expect(snapshot(tabs, 'w1')[1].root).toMatchObject({ dir: 'row', a: { pane: { host: 'a' } }, b: { pane: { host: 'c' } } });
    const empty = tabs.panesOf(tab)[2].id;
    expect(tabs.fill(empty, target('d'))).not.toBeNull();
    expect(tabs.panesOf(tab).map((p) => p.hostId)).toEqual(['a', 'c', 'd', '']);
    expect(tabs.fill(first, target('e'))).toBeNull();
  });
});
