import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api } from '../api';
import { fakeServer } from '../fake-server.test-util';
import { enc } from './api';
import { TreeModel } from './tree-model.svelte';

afterEach(() => vi.unstubAllGlobals());

const ws = '/api/workspaces/w%2F1';

describe('TreeModel', () => {
  it('encodes IDs in paths and bounds a cyclic folder path', async () => {
    const server = fakeServer({
      [`GET ${ws}/folders`]: {
        status: 200,
        body: {
          folders: [
            { id: 'a', parentId: 'b', name: 'A', sortOrder: 0 },
            { id: 'b', parentId: 'a', name: 'B', sortOrder: 0 },
          ],
        },
      },
      [`GET ${ws}/smart-folders`]: { status: 200, body: { smartFolders: [] } },
      [`GET ${ws}/hosts?folder=a%26x&limit=500`]: { status: 200, body: { hosts: [], next: null } },
    });
    const m = new TreeModel(new Api(() => {}), 'w/1');
    expect(await m.load()).toBe('');
    expect(m.pathOf('a')).toEqual(['B', 'A']);
    // Folders in a cycle are not reachable from the top level.
    expect(m.rows.map((r) => r.key)).toEqual(['unfiled']);
    await m.loadHosts('folder:a&x');
    expect(server.calls.map((c) => c.path)).toContain(`${ws}/hosts?folder=a%26x&limit=500`);
  });

  it('reports a failed load without keeping partial data', async () => {
    fakeServer({
      [`GET ${ws}/folders`]: { status: 200, body: { folders: [] } },
      [`GET ${ws}/smart-folders`]: { status: 403, body: { error: 'You do not have permission to do that.' } },
    });
    const m = new TreeModel(new Api(() => {}), 'w/1');
    expect(await m.load()).toBe('You do not have permission to do that.');
    expect(m.folders).toEqual([]);
  });
});

describe('paths', () => {
  it('refuses IDs that would change the path', () => {
    for (const id of ['', '.', '..']) expect(() => enc(id)).toThrow();
    expect(enc('a/b?c')).toBe('a%2Fb%3Fc');
  });

  it('sends only to the server API', async () => {
    const api = new Api(() => {});
    await expect(api.send('POST', '//evil.example/api/x')).rejects.toThrow();
    await expect(api.send('POST', 'https://evil.example/api/x')).rejects.toThrow();
  });
});
