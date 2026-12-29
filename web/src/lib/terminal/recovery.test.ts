import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { UserSettings } from '../settings/store.svelte';
import { lastSessionOf, sessionDocument, sessionTabs } from './last-session';
import { Recovery, saveDelayMs } from './recovery.svelte';
import { TerminalTabs, type TerminalTarget } from './tabs.svelte';
import { channelMessageOf } from './windows';

const ws = '/api/workspaces/w1';
const target = (hostId: string, endpointId = 'e1'): TerminalTarget => ({
  workspace: 'w1',
  hostId,
  hostName: 'secret-name',
  environment: null,
  endpointId,
  endpoint: '10.9.9.9:22',
});
const pane = (host: string, kind = 'terminal', endpoint = 'e1') => ({ pane: { workspace: 'w1', host, endpoint, kind } });
const unset = { value: null, source: 'default' };
const settingsReply = (env: string): Reply => ({
  status: 200,
  body: {
    settings: {},
    resolved: {
      environment: { value: env, source: 'host' },
      ssh_credential_profile: { ...unset, name: null },
      bmc_credential_profile: { ...unset, name: null },
      jump_host: unset,
      ssh_user: unset,
      ssh_port: unset,
      terminal_font_size: unset,
      default_tags: unset,
      host_stats: unset,
      shell_prompt: unset,
      bmc_actions: unset,
    },
  },
});
const detail = (id: string, name: string): Reply => ({
  status: 200,
  body: {
    host: { id, folderId: null, name, notes: '', environment: unset, tags: { own: [], inherited: { value: [], source: 'default' } } },
    endpoints: [{ id: 'e1', hostId: id, kind: 'ssh', address: '10.0.0.5', port: 22, driver: '' }],
  },
});

async function setup(session: unknown, settings: Record<string, unknown> = {}) {
  const server = fakeServer({
    'GET /api/session': { status: 200, body: operator },
    'GET /api/prefs/settings': { status: 200, body: { settings } },
    'GET /api/prefs/last-session': { status: 200, body: { session } },
    'PUT /api/prefs/last-session': { status: 204 },
    'DELETE /api/prefs/last-session': { status: 204 },
    'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'A', color: '', role: 'operator' }] } },
    [`GET ${ws}/hosts/h1`]: detail('h1', 'db-01'),
    [`GET ${ws}/hosts/h1/settings`]: settingsReply('prod'),
    [`GET ${ws}/hosts/h2`]: { status: 404, body: { error: 'no such host' } },
    [`GET ${ws}/hosts/h2/settings`]: { status: 404, body: { error: 'no such host' } },
    [`GET ${ws}/hosts/h1/telnet`]: {
      status: 200,
      body: [{ id: 't1', hostId: 'h1', address: '10.0.0.9', port: 23, createdAt: '2026-12-01T00:00:00Z' }],
    },
  });
  const api = new Api(() => {});
  await api.session();
  const tabs = new TerminalTabs();
  const host = {
    desktop: false,
    tabs,
    reconnectTelnet: vi.fn(),
    reconnectSerial: vi.fn(),
    openWindows: vi.fn(),
    placements: async () => new Map(),
  };
  const recovery = new Recovery(api, new UserSettings(api), host);
  const sessionWrites = () => server.writes().filter((c) => c.path === '/api/prefs/last-session');
  /** What the workspace's effect does after a change. */
  const changed = async () => {
    recovery.changed(sessionTabs(tabs), [], tabs.panes.length > 0);
    await vi.advanceTimersByTimeAsync(saveDelayMs + 10);
  };
  return { server, tabs, host, recovery, sessionWrites, changed };
}

const stored = {
  windows: [
    { tabs: [{ root: { dir: 'row', ratio: 0.5, a: pane('h1'), b: pane('h2') } }, { root: pane('h1', 'telnet', 't1') }] },
    { tabs: [{ root: pane('h1') }] },
  ],
};

describe('last session (T103)', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it('holds IDs and arrangement only, without empty panes', () => {
    const tabs = new TerminalTabs();
    tabs.openGrid([{ target: target('h1'), kind: 'terminal' }, null], 2);
    const doc = sessionDocument(sessionTabs(tabs), [])!;
    expect(doc).toEqual({ windows: [{ tabs: [{ root: pane('h1') }] }] });
    expect(JSON.stringify(doc)).not.toMatch(/secret-name|10\.9/);
    expect(sessionDocument([], [])).toBeNull();
  });

  it('refuses anything else from the server or another window', () => {
    expect(lastSessionOf(stored)).not.toBeNull();
    for (const bad of [
      { windows: [] },
      { windows: [{ tabs: [{ root: { pane: { ...pane('h1').pane, ticket: 'x' } } }] }] },
      { windows: [{ tabs: [{ root: pane('../x') }] }] },
      { windows: [{ tabs: [{ root: { pane: { workspace: 'w1', kind: 'serial', port: 'a\nb' } } }] }] },
    ])
      expect(lastSessionOf(bad)).toBeNull();
    const w = 'abcdefgh12345678';
    expect(channelMessageOf({ type: 'session', window: w, tabs: [{ root: pane('h1') }] })).not.toBeNull();
    expect(channelMessageOf({ type: 'session', window: w, tabs: [{ root: { pane: { ...pane('h1').pane, name: 'x' } } }] })).toBeNull();
  });

  it('offers without connecting or overwriting, then reopens what may still be opened', async () => {
    const { recovery, tabs, host, sessionWrites, changed } = await setup(stored);
    await recovery.check();
    await changed();
    expect(recovery.offer!.panes.map((p) => [p.name, p.environment])).toEqual([
      ['db-01', 'prod'],
      ['db-01', 'prod'],
      ['db-01', 'prod'],
    ]);
    expect(recovery.offer!.dropped).toHaveLength(1);
    expect(tabs.panes).toHaveLength(0);
    expect(sessionWrites()).toHaveLength(0);

    await recovery.recover();
    expect(tabs.panes.map((p) => [p.kind, p.disconnected, p.generation])).toEqual([
      ['terminal', false, 1],
      // Telnet on prod waits for Reconnect and its typed confirmation.
      ['telnet', true, 0],
    ]);
    expect(host.reconnectTelnet).not.toHaveBeenCalled();
    expect(host.openWindows).toHaveBeenCalledWith([{ workspace: 'w1', tabs: [{ root: { pane: { host: 'h1', endpoint: 'e1', kind: 'terminal' } } }], place: undefined }]);
  });

  it('saves as panes change and deletes when the last one closes', async () => {
    const { recovery, tabs, sessionWrites, changed, server } = await setup(null);
    await recovery.check();
    await changed();
    expect(sessionWrites()).toHaveLength(0);
    tabs.open(target('h1'));
    await changed();
    await changed();
    expect(sessionWrites().map((c) => c.method)).toEqual(['PUT']);
    expect(server.bodyOf('PUT', '/api/prefs/last-session')).toEqual({ windows: [{ tabs: [{ root: pane('h1') }] }] });
    tabs.close(tabs.tabs[0].id);
    await changed();
    expect(sessionWrites().map((c) => c.method)).toEqual(['PUT', 'DELETE']);
  });

  it('writes nothing after the screen is gone, and deletes when recovery is off', async () => {
    const a = await setup(stored);
    await a.recovery.check();
    a.recovery.stop();
    await a.changed();
    expect(a.sessionWrites()).toHaveLength(0);

    const off = await setup(stored, { recover: false });
    await off.recovery.check();
    off.tabs.open(target('h1'));
    await off.changed();
    expect(off.recovery.offer).toBeNull();
    expect(off.sessionWrites().map((c) => c.method)).toEqual(['DELETE']);
  });
});
