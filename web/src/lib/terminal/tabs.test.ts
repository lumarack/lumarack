import { describe, expect, it } from 'vitest';
import { maxPanes, paneIds, place, TerminalTabs, type TerminalTarget } from './tabs.svelte';

const target = (name: string, environment: TerminalTarget['environment'] = 'lab'): TerminalTarget => ({
  workspace: 'w1',
  hostId: name,
  hostName: name,
  environment,
  endpointId: `e-${name}`,
  endpoint: '10.0.0.1:22',
});

describe('terminal panes', () => {
  it('splits right and down, and places panes and dividers', () => {
    const tabs = new TerminalTabs();
    const tab = tabs.open(target('a'));
    const a = tab.focused;
    const b = tabs.split(a, 'right', target('b', 'prod'))!;
    const c = tabs.split(b.id, 'bottom', target('c'))!;
    const d = tabs.split(a, 'left', target('d'))!;
    expect(paneIds(tab.layout)).toEqual([d.id, a, b.id, c.id]);
    expect(tab.focused).toBe(d.id);
    expect(tabs.panesOf(tab).map((p) => p.environment)).toEqual(['lab', 'lab', 'prod', 'lab']);

    const { panes, dividers } = place(tab.layout);
    expect(panes.get(d.id)).toEqual({ x: 0, y: 0, w: 0.25, h: 1 });
    expect(panes.get(a)).toEqual({ x: 0.25, y: 0, w: 0.25, h: 1 });
    expect(panes.get(b.id)).toEqual({ x: 0.5, y: 0, w: 0.5, h: 0.5 });
    expect(panes.get(c.id)).toEqual({ x: 0.5, y: 0.5, w: 0.5, h: 0.5 });
    expect(dividers.map((v) => [v.path, v.dir])).toEqual([
      ['', 'row'],
      ['a', 'row'],
      ['b', 'column'],
    ]);
  });

  it('holds at most eight panes per tab', () => {
    const tabs = new TerminalTabs();
    const tab = tabs.open(target('a'));
    for (let i = 1; i < maxPanes; i++) expect(tabs.split(tab.focused, 'right', target(`h${i}`))).not.toBeNull();
    expect(tabs.canSplit(tab)).toBe(false);
    expect(tabs.split(tab.focused, 'bottom', target('x'))).toBeNull();
    expect(tabs.panes).toHaveLength(maxPanes);
  });

  it('closes one pane, gives its neighbour the space and the focus, and the tab with its last pane', () => {
    const tabs = new TerminalTabs();
    const other = tabs.open(target('o'));
    const tab = tabs.open(target('a'));
    const a = tab.focused;
    const b = tabs.split(a, 'right', target('b'))!;
    const c = tabs.split(b.id, 'bottom', target('c'))!;
    tabs.closePane(c.id);
    expect(tab.layout).toEqual({ dir: 'row', ratio: 0.5, a: { pane: a }, b: { pane: b.id } });
    expect(tab.focused).toBe(b.id);
    tabs.closePane(b.id);
    expect(tab.layout).toEqual({ pane: a });
    expect(tab.focused).toBe(a);
    tabs.closePane(a);
    expect(tabs.tabs.map((t) => t.id)).toEqual([other.id]);
    expect(tabs.active).toBe(other.id);
    expect(tabs.panes.map((p) => p.hostName)).toEqual(['o']);
  });

  it('closes a tab with all its panes', () => {
    const tabs = new TerminalTabs();
    const tab = tabs.open(target('a'));
    tabs.split(tab.focused, 'right', target('b'));
    tabs.close(tab.id);
    expect(tabs.panes).toEqual([]);
    expect(tabs.active).toBeNull();
  });

  it('moves the focus between panes, wrapping', () => {
    const tabs = new TerminalTabs();
    const tab = tabs.open(target('a'));
    const a = tab.focused;
    const b = tabs.split(a, 'right', target('b'))!.id;
    const c = tabs.split(b, 'bottom', target('c'))!.id;
    tabs.focusNext(1);
    expect(tab.focused).toBe(a);
    tabs.focusNext(1);
    expect(tab.focused).toBe(b);
    tabs.focusNext(-1);
    tabs.focusNext(-1);
    expect(tab.focused).toBe(c);
  });

  it('resizes a split by path, within limits', () => {
    const tabs = new TerminalTabs();
    const tab = tabs.open(target('a'));
    const b = tabs.split(tab.focused, 'right', target('b'))!;
    tabs.split(b.id, 'bottom', target('c'));
    tabs.resize(tab.id, 'b', 0.7);
    tabs.resize(tab.id, '', 0.01);
    tabs.resize(tab.id, 'ab', 0.6); // a pane, not a split: ignored
    const { dividers } = place(tab.layout);
    expect(dividers.map((d) => d.ratio)).toEqual([0.2, 0.7]);
    tabs.resize(tab.id, '', 2);
    expect(place(tab.layout).dividers[0].ratio).toBe(0.8);
  });

  it('moves a one-pane tab into another tab, keeping the pane', () => {
    const tabs = new TerminalTabs();
    const src = tabs.open(target('a', 'prod'));
    const moved = src.focused;
    const dst = tabs.open(target('b'));
    const at = dst.focused;
    tabs.active = src.id;
    expect(tabs.moveTab(src.id, at, 'top')).toBe(true);
    expect(tabs.tabs.map((t) => t.id)).toEqual([dst.id]);
    expect(dst.layout).toEqual({ dir: 'column', ratio: 0.5, a: { pane: moved }, b: { pane: at } });
    expect(tabs.active).toBe(dst.id);
    expect(tabs.pane(moved)?.generation).toBe(0);
    // Not onto itself, not a split tab, not past the limit.
    expect(tabs.moveTab(dst.id, at, 'right')).toBe(false);
    const third = tabs.open(target('c'));
    tabs.split(third.focused, 'right', target('d'));
    expect(tabs.moveTab(third.id, at, 'right')).toBe(false);
    for (let i = 0; i < maxPanes - 2; i++) tabs.split(at, 'right', target(`e${i}`));
    const fourth = tabs.open(target('g'));
    expect(tabs.moveTab(fourth.id, at, 'right')).toBe(false);
  });

  it('reconnects one pane only', () => {
    const tabs = new TerminalTabs();
    const tab = tabs.open(target('a'));
    const b = tabs.split(tab.focused, 'right', target('b'))!;
    tabs.reconnect(b.id);
    expect(tabs.panes.map((p) => p.generation)).toEqual([0, 1]);
  });
});

describe('pane kinds', () => {
  it('opens files panes, splits them with terminals, and moves a files tab onto a terminal pane', () => {
    const tabs = new TerminalTabs();
    const files = tabs.open(target('a'), 'sftp');
    const fp = tabs.panesOf(files)[0];
    expect(fp.kind).toBe('sftp');
    // A split beside a files pane is a terminal, even from the files pane's own target.
    expect(tabs.split(fp.id, 'right', { ...fp })!.kind).toBe('terminal');
    expect(tabs.open(target('b')).layout).toBeDefined();
    const term = tabs.tabs[1];
    const other = tabs.open(target('c'), 'sftp');
    expect(tabs.moveTab(other.id, term.focused, 'left')).toBe(true);
    expect(tabs.panesOf(term).map((p) => p.kind)).toEqual(['sftp', 'terminal']);
  });
});

describe('TerminalTabs.openCopy', () => {
  it('leaves a pane out and closes up its split', () => {
    const tabs = new TerminalTabs();
    const target = { workspace: 'w1', hostId: 'h1', hostName: 'db-01', environment: 'lab' as const, endpointId: 'e1', endpoint: '10.0.0.5:22' };
    const tab = tabs.open(target);
    const first = tab.focused;
    const serial = tabs.split(first, 'right', target)!;
    const copy = tabs.openCopy(tab.layout, serial.id, new Map([[first, { ...target, kind: 'terminal' as const }], [serial.id, null]]))!;
    expect(tabs.panesOf(copy).map((p) => [p.kind, p.disconnected])).toEqual([['terminal', false]]);
    expect(copy.focused).not.toBe(first);
    expect(tabs.openCopy(tab.layout, first, new Map())).toBeNull();
  });
});
