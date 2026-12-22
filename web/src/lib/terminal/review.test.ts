// Regressions from the R0.10 security review of the web code.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { sessionChannel } from '../auth/session-channel';
import { Api } from '../api';
import { fakeServer } from '../fake-server.test-util';
import { UserSettings } from '../settings/store.svelte';
import { linksAt } from './links';
import { openChannel, setChannelUser } from './windows';

afterEach(() => {
  setChannelUser('');
  vi.unstubAllGlobals();
});

describe('windows of different users', () => {
  it('do not hear each other', async () => {
    setChannelUser('ann');
    const mine = openChannel()!;
    setChannelUser('bo');
    const other = openChannel()!;
    const same = openChannel()!;
    const heard = vi.fn();
    mine.onmessage = heard;
    const got = new Promise((resolve) => (same.onmessage = resolve));
    other.postMessage({ type: 'query' });
    await got;
    expect(heard).not.toHaveBeenCalled();
    for (const c of [mine, other, same]) c.close();
  });

  it('a Lock or sign-out is told to the other windows', async () => {
    const heard: string[] = [];
    const a = sessionChannel(() => {});
    let done: () => void;
    const got = new Promise<void>((resolve) => (done = resolve));
    const b = sessionChannel((m) => {
      heard.push(m);
      done();
    });
    a.say('lock');
    await got;
    expect(heard).toEqual(['lock']);
    a.close();
    b.close();
  });
});

it('finds a link in a long run of punctuation without backtracking over it', () => {
  const line = `see http://example.com/a). and http://${')'.repeat(60000)}a`;
  const rows = { length: 1, getLine: () => ({ isWrapped: false, translateToString: () => line }) };
  const before = performance.now();
  expect(linksAt(rows, 0, line.length).map((l) => l.url)).toEqual(['http://example.com/a']);
  expect(performance.now() - before).toBeLessThan(500);
});

it('a setting given as undefined goes back to its default', async () => {
  const server = fakeServer({
    'GET /api/prefs/settings': { status: 200, body: { settings: { newHostEnvironment: 'lab', scrollback: 200 } } },
    'PUT /api/prefs/settings': { status: 204 },
  });
  const settings = new UserSettings(new Api(() => {}));
  await settings.load();
  await settings.update({ newHostEnvironment: undefined });
  expect(server.bodyOf('PUT', '/api/prefs/settings')).toEqual({ scrollback: 200 });
});
