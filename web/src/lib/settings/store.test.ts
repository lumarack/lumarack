import { describe, expect, it } from 'vitest';
import { Api } from '../api';
import { fakeServer, operator } from '../fake-server.test-util';
import { settingsOf, UserSettings } from './store.svelte';

describe('user settings', () => {
  it('drops unknown fields and values outside the bounds', () => {
    expect(settingsOf({ fontSize: 40, scrollback: 100, bell: 'loud', recover: false, evil: 1, newHostFolders: { w1: '../x' } })).toEqual({
      scrollback: 100,
      recover: false,
    });
  });

  it('keeps the defaults without a server', async () => {
    const s = new UserSettings(null);
    await s.load();
    expect([s.macroBar, s.recover, s.reconnect, s.scrollback]).toEqual([true, true, true, 5000]);
  });

  it('copies on select, pastes on right click and shows details on a click until told otherwise', () => {
    const s = new UserSettings(null);
    expect([s.copyOnSelect, s.rightClickPaste, s.hostClick]).toEqual([true, true, 'details']);
    s.values = settingsOf({ copyOnSelect: false, rightClickPaste: false, hostClick: 'terminal' });
    expect([s.copyOnSelect, s.rightClickPaste, s.hostClick]).toEqual([false, false, 'terminal']);
  });

  it('keeps the mouse off the clipboard until the saved choice was read', async () => {
    fakeServer({ 'GET /api/prefs/settings': [{ status: 500, body: { error: 'x' } }, { status: 200, body: { settings: {} } }] });
    const s = new UserSettings(new Api(() => {}));
    expect([s.copyOnSelect, s.rightClickPaste]).toEqual([false, false]);
    await s.load();
    expect([s.copyOnSelect, s.rightClickPaste]).toEqual([false, false]);
    s.forget();
    await s.load();
    expect([s.copyOnSelect, s.rightClickPaste]).toEqual([true, true]);
  });

  it('writes the whole merged object, and forgets it at sign-out', async () => {
    const server = fakeServer({
      'GET /api/session': { status: 200, body: operator },
      'GET /api/prefs/settings': { status: 200, body: { settings: { copyOnSelect: true, fontSize: 16 } } },
      'PUT /api/prefs/settings': { status: 204 },
    });
    const api = new Api(() => {});
    await api.session();
    const s = new UserSettings(api);
    expect(await s.update({ macroBar: false })).toBe('');
    expect(server.bodyOf('PUT', '/api/prefs/settings')).toEqual({ copyOnSelect: true, fontSize: 16, macroBar: false });
    s.forget();
    expect(s.values).toEqual({});
  });
});
