import { describe, expect, it } from 'vitest';
import { savedLayoutOf, savedTabsOf, snapshot, validLayoutName } from './layouts';
import { TerminalTabs } from './tabs.svelte';
import { channelMessageOf } from './windows';

const p = (host = 'h1', kind = 'terminal') => ({ pane: { host, endpoint: 'e1', kind } });
const split = (a: unknown, b: unknown, ratio = 0.5) => ({ dir: 'row', ratio, a, b });
const w = 'abcdefgh01234567';

describe('saved layout shapes (T9.2d)', () => {
  it('takes only exact, bounded documents', () => {
    expect(savedLayoutOf({ windows: [{ tabs: [{ root: split(p(), p('h2', 'sftp')) }] }] })).not.toBeNull();
    expect(
      savedLayoutOf({ windows: [{ tabs: [] }, { place: { screen: 1, x: 0, y: 0, width: 960, height: 600 }, tabs: [{ root: p() }] }] }),
    ).not.toBeNull();
    for (const bad of [
      null,
      { windows: [] },
      { windows: [{ tabs: [{ root: { pane: { host: 'h1', endpoint: 'e1', kind: 'terminal', ticket: 'x' } } }] }] },
      { windows: [{ tabs: [{ root: { ...p(), hostName: 'db-01' } }] }] },
      { windows: [{ tabs: [{ root: p('../x') }] }] },
      { windows: [{ tabs: [{ root: p('h1', 'kvm') }] }] },
      { windows: [{ tabs: [{ root: split(p(), p(), 0.1) }] }] },
      { windows: [{ tabs: [{ root: split(split(split(p(), p()), split(p(), p())), split(split(p(), p()), split(p(), split(p(), p())))) }] }] },
      { windows: [{ tabs: [{ root: p() }], extra: 1 }] },
      { windows: [{ place: { screen: 16, x: 0, y: 0, width: 1, height: 1 }, tabs: [] }] },
      { windows: Array.from({ length: 9 }, () => ({ tabs: [{ root: p() }] })) },
    ])
      expect(savedLayoutOf(bad)).toBeNull();
    expect(savedTabsOf(Array.from({ length: 33 }, () => ({ root: p() })))).toBeNull();
  });

  it('checks names as the server does', () => {
    expect(validLayoutName('Two screens')).toBe(true);
    expect(validLayoutName('ä'.repeat(64))).toBe(true);
    for (const bad of ['', ' x', 'x ', 'a'.repeat(65), 'a\nb', 'a\u202eb']) expect(validLayoutName(bad)).toBe(false);
  });

  it('keeps only the workspace’s panes in a snapshot, with the split', () => {
    const tabs = new TerminalTabs();
    const t = (ws: string, host: string) => ({ workspace: ws, hostId: host, hostName: host, environment: null, endpointId: 'e1', endpoint: '10.0.0.1:22' });
    const first = tabs.open(t('w1', 'h1'));
    tabs.split(first.focused, 'right', t('w1', 'h2'));
    tabs.resize(first.id, '', 0.7);
    const mixed = tabs.open(t('w2', 'h3'));
    tabs.split(mixed.focused, 'bottom', t('w1', 'h4'));
    tabs.open(t('w2', 'h5'), 'sftp');
    expect(snapshot(tabs, 'w1')).toEqual([{ root: split(p('h1'), p('h2'), 0.7) }, { root: p('h4') }]);
  });

  it('leaves serial panes out of a snapshot (T10.5b2)', () => {
    const tabs = new TerminalTabs();
    const t = (hostId: string, endpointId: string) => ({ workspace: 'w1', hostId, hostName: 'x', environment: null, endpointId, endpoint: 'x' });
    tabs.open(t('h1', 'e1'));
    const serial = { portId: 'p1', label: 'COM3', settings: { baud: 9600, data_bits: 8, parity: 'none', stop_bits: 1, flow: 'none' } as const, hostTied: false, confirmProd: false, target: '' };
    tabs.open(t('', 'p1'), 'serial', { serial });
    tabs.open(t('h2', 'p2'), 'serial', { serial: { ...serial, hostTied: true } });
    expect(snapshot(tabs, 'w1')).toEqual([{ root: p('h1') }]);
  });

  it('leaves Telnet panes out of a snapshot (T9.7)', () => {
    const tabs = new TerminalTabs();
    const t = (host: string) => ({ workspace: 'w1', hostId: host, hostName: host, environment: null, endpointId: 'e1', endpoint: '10.0.0.1:22' });
    const first = tabs.open(t('h1'));
    // A split of a Telnet pane stays Telnet.
    const tel = tabs.open({ ...t('h2'), endpointId: 't1', endpoint: '10.0.0.9:23' }, 'telnet');
    expect(tabs.split(tel.focused, 'right', { ...t('h2'), endpointId: 't1', endpoint: '10.0.0.9:23' }, 'telnet')?.kind).toBe('telnet');
    tabs.split(first.focused, 'right', { ...t('h3'), endpointId: 't3', endpoint: '10.0.0.8:23' }, 'telnet');
    expect(snapshot(tabs, 'w1')).toEqual([{ root: p('h1') }]);
  });

  it('checks the channel’s layout messages by exact shape', () => {
    const tabs = [{ root: p() }];
    expect(channelMessageOf({ type: 'layout-query', workspace: 'w1' })).toEqual({ type: 'layout-query', workspace: 'w1' });
    expect(channelMessageOf({ type: 'layout', window: w, tabs })).toEqual({ type: 'layout', window: w, tabs });
    expect(channelMessageOf({ type: 'restore-ask', window: w })).toEqual({ type: 'restore-ask', window: w });
    expect(channelMessageOf({ type: 'restore', window: w, workspace: 'w1', tabs })).toEqual({ type: 'restore', window: w, workspace: 'w1', tabs });
    for (const bad of [
      { type: 'layout-query', workspace: '../x' },
      { type: 'layout', window: w, tabs, ticket: 'x' },
      { type: 'layout', window: 'main', tabs },
      { type: 'restore-ask', window: w, tabs },
      { type: 'restore', window: w, workspace: 'w1', tabs: [{ root: { pane: { host: 'h1', endpoint: 'e1', kind: 'terminal', ticket: 'x' } } }] },
      { type: 'restore', window: w, tabs },
    ])
      expect(channelMessageOf(bad)).toBeNull();
  });

  it('restores a tree disconnected, with its ratios', () => {
    const tabs = new TerminalTabs();
    const t = (host: string, kind: 'terminal' | 'sftp') => ({
      workspace: 'w1',
      hostId: host,
      hostName: host,
      environment: null,
      endpointId: 'e1',
      endpoint: '10.0.0.1:22',
      kind,
    });
    const tab = tabs.restore({ dir: 'column', ratio: 0.3, a: { pane: t('h1', 'terminal') }, b: { pane: t('h2', 'sftp') } });
    expect(tabs.panes.every((x) => x.disconnected && x.restored)).toBe(true);
    expect(tabs.panes.map((x) => x.kind)).toEqual(['terminal', 'sftp']);
    expect(tab.layout).toMatchObject({ dir: 'column', ratio: 0.3 });
    expect(tabs.active).toBe(tab.id);
    expect(tabs.takeTicket(tabs.panes[0].id)).toBeUndefined();
  });
});
