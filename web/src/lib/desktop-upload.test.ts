// The desktop webview drops the body of a File, so there the bytes are sent.
import { afterEach, expect, it, vi } from 'vitest';
import { Api, maxDesktopFile } from './api';

const answers = (bodies: unknown[]) =>
  (async (_url: unknown, init?: RequestInit) => {
    bodies.push(init?.body);
    const session = { csrfToken: 'c', passwordChangeRequired: false, user: { id: 'u', username: 'local', instanceAdmin: true } };
    return new Response(JSON.stringify(session), { status: 200, headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;

afterEach(() => vi.unstubAllGlobals());

it('sends a file as bytes in the desktop page, and as a file in a browser', async () => {
  const bodies: unknown[] = [];
  const api = new Api(() => {}, answers(bodies));
  await api.session();
  const file = new File(['abc'], 'a.txt');
  await api.postFile('/api/x', file);
  expect(bodies.at(-1)).toBe(file);
  vi.stubGlobal('location', { protocol: 'http:', hostname: 'wails.localhost', href: 'http://wails.localhost/' });
  await api.postFile('/api/x', file);
  expect(Object.prototype.toString.call(bodies.at(-1))).toBe('[object ArrayBuffer]');
  const sent = bodies.length;
  const big = Object.defineProperty(new File([], 'big'), 'size', { value: maxDesktopFile + 1 });
  expect((await api.postFile('/api/x', big)).ok).toBe(false);
  expect(bodies).toHaveLength(sent);
});
