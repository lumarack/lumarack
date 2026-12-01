import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, errorText, formatWait } from './api';
import { fakeServer } from './fake-server.test-util';

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('Api', () => {
  it('sends JSON with the same-origin cookie on every write, and no body on reads', async () => {
    const srv = fakeServer({
      'GET /api/session': { status: 401, body: { error: 'Sign in.' } },
      'POST /api/login': { status: 401, body: { error: 'wrong' } },
      'POST /api/logout': { status: 204 },
    });
    const api = new Api(() => {});
    await api.session();
    await api.login('u', 'p');
    await api.logout();

    expect(srv.writes().map((c) => c.path)).toEqual(['/api/login', '/api/logout']);
    for (const call of srv.calls) expect(call.init.credentials).toBe('same-origin');
    for (const call of srv.writes()) {
      expect(new Headers(call.init.headers).get('Content-Type')).toBe('application/json');
      expect(() => JSON.parse(String(call.init.body))).not.toThrow();
    }
    const read = srv.calls.find((c) => c.method === 'GET')!;
    expect(read.init.body).toBeUndefined();
    expect(srv.bodyOf('POST', '/api/logout')).toEqual({});
    expect(srv.bodyOf('POST', '/api/login')).toEqual({ username: 'u', password: 'p' });
  });

  it('reads 404 from GET /api/setup as setup complete', async () => {
    fakeServer({ 'GET /api/setup': { status: 404 } });
    const res = await new Api(() => {}).setupStatus();
    expect(res).toMatchObject({ ok: true, data: { setupRequired: false } });
  });

  it('maps 429 with Retry-After to a throttled result', async () => {
    fakeServer({
      'POST /api/login': {
        status: 429,
        body: { error: 'Too many attempts. Wait and try again.' },
        headers: { 'Retry-After': '30' },
      },
    });
    const res = await new Api(() => {}).login('u', 'p');
    expect(res).toMatchObject({ ok: false, kind: 'throttled', retryAfter: 30 });
    if (!res.ok) expect(errorText(res)).toBe('Too many attempts. Wait and try again. You can try again in 30 seconds.');
  });

  it('ignores a malformed Retry-After', async () => {
    fakeServer({ 'POST /api/login': { status: 429, body: { error: 'Slow down.' }, headers: { 'Retry-After': 'soon' } } });
    const res = await new Api(() => {}).login('u', 'p');
    expect(res).toMatchObject({ kind: 'throttled', retryAfter: null });
    if (!res.ok) expect(errorText(res)).toBe('Slow down.');
  });

  it('calls onUnauthorized only for 401 on calls that need a session', async () => {
    fakeServer({
      'POST /api/login': { status: 401, body: { error: 'wrong' } },
      'GET /api/session': { status: 401, body: { error: 'no session' } },
      'GET /api/vault/status': { status: 401, body: { error: 'expired' } },
    });
    const onUnauthorized = vi.fn();
    const api = new Api(onUnauthorized);
    expect(await api.login('u', 'p')).toMatchObject({ ok: false, kind: 'unauthorized', message: 'wrong' });
    await api.session();
    expect(onUnauthorized).not.toHaveBeenCalled();
    await api.vaultStatus();
    expect(onUnauthorized).toHaveBeenCalledOnce();
  });

  it('describes errors without a JSON body and unreachable servers', async () => {
    fakeServer({ 'GET /api/vault/status': { status: 502 } });
    expect(await new Api(() => {}).vaultStatus()).toMatchObject({
      ok: false,
      kind: 'error',
      message: 'The request failed (HTTP 502).',
    });
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('offline')));
    const res = await new Api(() => {}).vaultStatus();
    expect(res).toMatchObject({ ok: false, status: 0 });
    if (!res.ok) expect(res.message).toMatch(/cannot be reached/);
  });
});

describe('Api answers it does not trust', () => {
  it('refuses redirects and sets a timeout on every request', async () => {
    const srv = fakeServer({ 'POST /api/login': { status: 307, headers: { Location: 'https://elsewhere.example/' } } });
    const res = await new Api(() => {}).login('u', 'p');
    expect(res).toMatchObject({ ok: false, kind: 'error', status: 307 });
    expect(srv.calls).toHaveLength(1);
    expect(srv.calls[0].init.redirect).toBe('error');
    expect(srv.calls[0].init.signal).toBeInstanceOf(AbortSignal);
  });

  it.each([
    ['no body', undefined],
    ['no user', { expiresAt: 'x' }],
    ['a user without a name', { user: { id: 'u1', instanceAdmin: false } }],
  ])('treats a 200 session with %s as an error', async (_, body) => {
    fakeServer({
      'POST /api/login': { status: 200, body },
      'GET /api/session': { status: 200, body },
    });
    const api = new Api(() => {});
    expect(await api.login('u', 'p')).toMatchObject({ ok: false, kind: 'error' });
    expect(await api.session()).toMatchObject({ ok: false, kind: 'error' });
  });
});

describe('formatWait', () => {
  it.each([
    [1, '1 second'],
    [45, '45 seconds'],
    [119, '119 seconds'],
    [900, '15 minutes'],
    [901, '16 minutes'],
  ])('%i → %s', (seconds, text) => {
    expect(formatWait(seconds)).toBe(text);
  });
});
